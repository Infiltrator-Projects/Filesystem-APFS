/* SPDX-License-Identifier: GPL-3.0-or-later
 * Native Common V2 APFS media probe. No legacy callbacks, path or fd I/O.
 * Mutations require a fully reconstructed single-volume checkpoint.
 */
#include <infiltratr/filesystem_module_v2.h>
#include "filesystem_partition_provider_v2.h"
#include "apfs_native.h"
#include "apfs_disk.h"
#include "apfs_v2_reader.h"
#include <stdint.h>
#include <stdatomic.h>

/* Protect the native reader and session registry against concurrent and
 * reentrant host callbacks. Return BUSY rather than waiting inside host
 * I/O or freeing a live reader. This is an exclusion gate, not a claim
 * of parallel I/O across mounted volumes. */
extern void fs_bind_allocator(const IfsFsHostRuntimeV2 *);
static atomic_flag operation_gate=ATOMIC_FLAG_INIT;
static int enter_operation(void)
{
    return !atomic_flag_test_and_set_explicit(&operation_gate,memory_order_acquire);
}
static int leave_operation(int rc)
{
    atomic_flag_clear_explicit(&operation_gate,memory_order_release);
    return rc;
}

#include <string.h>
/* The host-backed mount invokes the same complete checkpoint, spaceman
 * and catalogue validator used by the APFS native engine. The mounted state
 * reports verified allocation totals; no unimplemented path or writer API
 * is exposed as a successful callback. */
typedef struct {
    IfsFsHostRuntimeV2 host;
    ApfsAnalysis media;
    IfsApfsReader *reader;
    const IfsFsHostRuntimeV2 *h;
    void *state,*image,*plan;
    unsigned dirty;
} MountedApfs;

/* The native APFS state is heap allocated but an ABI handle is an opaque,
 * monotonic token. Never dereference a stale pointer after its unmount. */
#define APFS_V2_MAX_SESSIONS 32u
static struct {
    uintptr_t token;
    MountedApfs *volume;
} sessions[APFS_V2_MAX_SESSIONS];
static uintptr_t token_sequence;
static MountedApfs *find_session(void *handle)
{
    const uintptr_t token=(uintptr_t)handle;
    if (!token) return NULL;
    for (size_t i=0;i<APFS_V2_MAX_SESSIONS;++i)
        if (sessions[i].token==token) return sessions[i].volume;
    return NULL;
}
static size_t unused_session(void)
{
    for (size_t i=0;i<APFS_V2_MAX_SESSIONS;++i)
        if (!sessions[i].token) return i;
    return APFS_V2_MAX_SESSIONS;
}

static int mounted_valid(const MountedApfs *volume)
{
    return volume && volume->media.block_size &&
        ifs_fs_host_v2_valid(&volume->host);
}

static int volume_fill(const MountedApfs *volume, IfsFsVolumeInfoV2 *info)
{
    if (!mounted_valid(volume) || !info ||
        info->structure_bytes < sizeof(*info))
        return IFS_FS_INVALID;
    info->variant = 1u;
    info->max_name_bytes = 255u;
    info->block_bytes = volume->media.block_size;
    info->total_bytes = volume->media.block_count *
                        (uint64_t)volume->media.block_size;
    info->free_bytes = volume->media.free_blocks *
                       (uint64_t)volume->media.block_size;
    return IFS_FS_OK;
}

static int inspect(MountedApfs *v);
static int geometry_ok(uint64_t bytes);
static int native_mount_impl(const IfsFsHostRuntimeV2 *host, void **output,
                        IfsFsVolumeInfoV2 *info)
{
    MountedApfs *volume;
    char error[256] = {0};
    uint32_t variant = 0u;
    if (!output || !info || info->structure_bytes < sizeof(*info) ||
        !ifs_fs_host_v2_valid(host))
        return IFS_FS_INVALID;
    *output = NULL;
    int writer=!(host->capabilities&IFS_FS_HOST_READ_ONLY);
    if(writer&&(!geometry_ok(host->volume_bytes)||host->logical_sector_bytes>4096))return IFS_FS_ACCESS;
    for(unsigned i=0;i<APFS_V2_MAX_SESSIONS;i++)
        if(sessions[i].token&&(writer||!(sessions[i].volume->host.capabilities&IFS_FS_HOST_READ_ONLY)))
            return IFS_FS_BUSY;
    const size_t slot=unused_session();
    if (slot==APFS_V2_MAX_SESSIONS || token_sequence==UINTPTR_MAX)
        return IFS_FS_BUSY;
    int result = apfs_v2_probe(host, &variant);
    if (result != IFS_FS_OK) return result;
    volume = host->allocate(host->context, sizeof(*volume));
    if (!volume) return IFS_FS_NO_MEMORY;
    memset(volume, 0, sizeof(*volume));
    /* Earlier V2 hosts do not allocate later optional fields. Retain only
     * the prefix they supplied, bounded by this volume's storage. */
    const size_t host_bytes = host->structure_bytes < sizeof(volume->host) ?
        host->structure_bytes : sizeof(volume->host);
    memcpy(&volume->host, host, host_bytes);
    volume->host.structure_bytes = (uint32_t)host_bytes;
    volume->h=&volume->host;
    result=inspect(volume);
    if(!result)goto publish;
    if(result!=IFS_FS_UNSUPPORTED||writer){
        host->release(host->context,volume);
        return result==IFS_FS_UNSUPPORTED?IFS_FS_ACCESS:result;
    }
    fs_bind_allocator(&volume->host);
    const int analysis_status =
        apfs_analyse_host_v2(host, &volume->media, error, sizeof(error));
    fs_bind_allocator(NULL);
    if (analysis_status != IFS_FS_OK) {
        host->release(host->context, volume);
        return analysis_status;
    }
    uint32_t reader_block = 0u;
    uint64_t reader_bytes = 0u;
    result = ifs_apfs_reader_open(&volume->host, &volume->reader,
                                  &reader_block, &reader_bytes);
    if (result != IFS_FS_OK) {
        apfs_analysis_free(&volume->media);
        host->release(host->context, volume);
        return result;
    }
    /* The namespace must see exactly the geometry already validated by
     * the hosted checkpoint/spaceman analyser. */
    if (reader_block != volume->media.block_size ||
        reader_bytes != volume->media.block_count *
                        (uint64_t)volume->media.block_size) {
        ifs_apfs_reader_close(volume->reader);
        apfs_analysis_free(&volume->media);
        host->release(host->context, volume);
        return IFS_FS_CORRUPT;
    }
publish:
    result = volume_fill(volume, info);
    if (result != IFS_FS_OK) {
        ifs_apfs_reader_close(volume->reader);
        apfs_analysis_free(&volume->media);
        host->release(host->context, volume);
        return result;
    }
    const uintptr_t token=++token_sequence;
    sessions[slot].token=token;
    sessions[slot].volume=volume;
    *output=(void *)token;
    return IFS_FS_OK;
}
static int native_mount(const IfsFsHostRuntimeV2 *host, void **output, IfsFsVolumeInfoV2 *info)
{
    if (output) *output=NULL;
    if (!enter_operation()) return IFS_FS_BUSY;
    return leave_operation(native_mount_impl(host,output,info));
}

static int native_unmount_impl(void *handle)
{
    MountedApfs *volume=find_session(handle);
    if (!mounted_valid(volume)) return IFS_FS_INVALID;
    for (size_t i=0;i<APFS_V2_MAX_SESSIONS;++i) {
        if (sessions[i].token==(uintptr_t)handle) {
            sessions[i].token=0u;
            sessions[i].volume=NULL;
            break;
        }
    }
    IfsFsHostRuntimeV2 host=volume->host;
    ifs_apfs_reader_close(volume->reader);
    apfs_analysis_free(&volume->media);
    if(volume->state)host.release(host.context,volume->state);
    if(volume->image)host.release(host.context,volume->image);
    if(volume->plan)host.release(host.context,volume->plan);
    host.release(host.context, volume);
    return IFS_FS_OK;
}
static int native_unmount(void *handle)
{
    if (!enter_operation()) return IFS_FS_BUSY;
    return leave_operation(native_unmount_impl(handle));
}

static int volume_query_impl(void *handle, IfsFsVolumeInfoV2 *info)
{
    return volume_fill(find_session(handle), info);
}
static int volume_query(void *handle,IfsFsVolumeInfoV2 *info)
{
    if (!enter_operation()) return IFS_FS_BUSY;
    return leave_operation(volume_query_impl(handle,info));
}

/* Hosted, single-device, unencrypted APFS v2 creation. The initial
 * profile is case- and normalization-sensitive, with 4 KiB blocks and
 * one volume. On-disk structures follow the Apple APFS reference and
 * the independently documented apfsprogs layout (including spaceman
 * internal-pool accounting and the two reserved directory records).
 * Formatting is not a writable mount or a general CoW transaction API.
 * The descriptor is published only after independent apfsck qualification.
 */
enum { F_BLOCK=4096u,F_CHUNK=32768u,F_DESC=8u,F_DATA=9u,
       F_SM=1024u,F_REAPER=1025u,F_VOL=1026u,F_CAT=1027u,
       F_IPQ=1028u,F_MAINQ=1029u };
#define F_PHYS UINT32_C(0x40000000)
#define F_EPH UINT32_C(0x80000000)
static void f16(uint8_t *p,uint32_t x)
{p[0]=(uint8_t)x;p[1]=(uint8_t)(x>>8);}
static void f32(uint8_t *p,uint32_t x)
{f16(p,x);f16(p+2,x>>16);}
static void f64(uint8_t *p,uint64_t x)
{f32(p,(uint32_t)x);f32(p+4,(uint32_t)(x>>32));}
static void fmt_object(uint8_t *p,uint64_t oid,uint32_t type,uint32_t subtype)
{
    memset(p,0,F_BLOCK);f64(p+8,oid);f64(p+16,1u);
    f32(p+24,type);f32(p+28,subtype);
}
typedef struct {
    uint8_t raw[F_BLOCK];
    uint16_t toc,keys,values,count,maxkey,maxval;
    int fixed;
} FormatNode;
static void node_begin(FormatNode *n,uint64_t oid,uint32_t storage,uint32_t subtype,
                       uint32_t flags,uint16_t keysize,uint16_t valsize)
{
    memset(n,0,sizeof(*n));fmt_object(n->raw,oid,storage|2u,subtype);
    n->fixed=keysize!=0u;
    n->toc=n->fixed?(uint16_t)(4u*((F_BLOCK-56u)/(4u+keysize+valsize))):128u;
    f16(n->raw+32,n->fixed?7u:3u);f16(n->raw+42,n->toc);
    f16(n->raw+48,0xffffu);f16(n->raw+52,0xffffu);
    uint8_t *footer=n->raw+F_BLOCK-40u;
    f32(footer,flags);f32(footer+4,F_BLOCK);
    f32(footer+8,keysize);f32(footer+12,valsize);
    n->maxkey=keysize;n->maxval=valsize;f64(footer+32,1u);
}
static int node_add(FormatNode *n,const uint8_t *key,uint16_t kl,const uint8_t *value,uint16_t vl)
{
    const uint32_t es=n->fixed?4u:8u,base=56u+n->toc,end=F_BLOCK-40u;
    if((n->count+1u)*es>n->toc || base+n->keys+kl+n->values+vl>end)
        return IFS_FS_CORRUPT;
    uint8_t *slot=n->raw+56u+es*n->count++;
    f16(slot,n->keys);memcpy(n->raw+base+n->keys,key,kl);n->keys+=kl;
    n->values+=vl;memcpy(n->raw+end-n->values,value,vl);
    if(n->fixed)f16(slot+2,n->values);
    else {f16(slot+2,kl);f16(slot+4,n->values);f16(slot+6,vl);}
    if(kl>n->maxkey)n->maxkey=kl;
    if(vl>n->maxval)n->maxval=vl;
    return IFS_FS_OK;
}
#include "checkpoint.h"
#include "catalogue.h"
#include "transaction.h"
#include "inspect.h"
#include "update.h"
#include "relocate.h"
static int format_apfs_impl(const IfsFsHostRuntimeV2 *h,uint32_t variant,
                            const char *label,uint32_t flags)
{
    if(!ifs_fs_host_v2_valid(h))return IFS_FS_INVALID;
    if((h->capabilities&IFS_FS_HOST_READ_ONLY) ||
       !(h->capabilities&IFS_FS_HOST_EXCLUSIVE) ||
       !(h->capabilities&IFS_FS_HOST_DURABLE))return IFS_FS_ACCESS;
    if(variant!=1u || flags || h->logical_sector_bytes>F_BLOCK ||
       !geometry_ok(h->volume_bytes))return IFS_FS_UNSUPPORTED;
    for(unsigned i=0;i<APFS_V2_MAX_SESSIONS;++i)
        if(sessions[i].token)return IFS_FS_BUSY;
    if(!label || !*label)label="Untitled";
    if(strlen(label)>127u)return IFS_FS_INVALID;
    for(const char *p=label;*p;++p)
        if((unsigned char)*p<32u || (unsigned char)*p>126u ||
           *p=='/' || *p==':')return IFS_FS_INVALID;
    Volume volume={.h=h};Volume *v=&volume;
    State *s=reserve(v,sizeof(*s));if(!s)return IFS_FS_NO_MEMORY;
    memset(s,0,sizeof(*s));s->end=(unsigned)(h->volume_bytes/B);
    s->xid=1;s->next=16;s->created=now(v);
    memcpy(s->label,label,strlen(label));
    int rc=ifs_fs_host_random_bytes_v2(h,s->uuid,sizeof(s->uuid));
    Image *m=new_image(v);if(!m)rc=IFS_FS_NO_MEMORY;
    if(!rc){
        for(unsigned i=0;i<2;i++){
            s->uuid[i*16+6]=(s->uuid[i*16+6]&15u)|64u;
            s->uuid[i*16+8]=(s->uuid[i*16+8]&63u)|128u;
        }
        rc=prepare(s,m);
    }
    uint8_t zero[B]={0};
    if(!rc)rc=page_io(v,0,zero,0);
    if(!rc)rc=barrier(v);
    for(unsigned i=1;!rc&&i<s->first;i++)rc=page_io(v,i,zero,0);
    if(!rc)rc=transfer(v,s,m,0);
    unsigned free_blocks=s->free;
    release(v,m);release(v,s);if(rc)return rc;
    /* Use the same production analyser and namespace reader, without
     * dropping optional host callbacks/capabilities. */
    IfsFsHostRuntimeV2 ro={0};
    const size_t host_bytes=h->structure_bytes<sizeof(ro)?h->structure_bytes:sizeof(ro);
    memcpy(&ro,h,host_bytes);ro.structure_bytes=(uint32_t)host_bytes;
    ro.capabilities=(h->capabilities&~(IFS_FS_HOST_EXCLUSIVE|IFS_FS_HOST_DURABLE|
                      IFS_FS_HOST_DISCARD))|IFS_FS_HOST_READ_ONLY;
    ro.write_at=NULL;ro.flush=NULL;ro.discard=NULL;
    void *mounted=NULL;IfsFsVolumeInfoV2 info={.structure_bytes=sizeof(info)};
    rc=native_mount_impl(&ro,&mounted,&info);
    if(rc==IFS_FS_OK) {
        const int urc=native_unmount_impl(mounted);
        rc=urc!=IFS_FS_OK?urc:info.free_bytes!=(uint64_t)free_blocks*F_BLOCK?
           IFS_FS_CORRUPT:IFS_FS_OK;
    }
    return rc;
}
static int format_volume(const IfsFsHostRuntimeV2 *h,uint32_t variant,
                          const char *label,uint32_t flags)
{
    if(!enter_operation())return IFS_FS_BUSY;
    return leave_operation(format_apfs_impl(h,variant,label,flags));
}

static int volume_label(void *handle,char *out,uint32_t cap,uint32_t *bytes)
{
    if(!bytes)return IFS_FS_INVALID;
    *bytes=0u;
    if(!enter_operation())return IFS_FS_BUSY;
    MountedApfs *v=find_session(handle);
    return leave_operation(v?ifs_apfs_reader_label(v->reader,out,cap,bytes):IFS_FS_INVALID);
}
static int metadata_get(void *handle,const char *path,IfsFsMetadataV2 *out)
{
    if(!enter_operation())return IFS_FS_BUSY;
    MountedApfs *v=find_session(handle);
    return leave_operation(v?ifs_apfs_reader_metadata(v->reader,path,out):IFS_FS_INVALID);
}
static const IfsFsMetadataOpsV2 metadata_ops={
    .header={IFS_FS_GROUP_ABI_V2,sizeof(metadata_ops),IFS_FS_GROUP_METADATA,0u,IFS_FS_META_GET_MODE},
    .get=metadata_get
};
/* Describe the canonical hosted format. Formatting still checks
 * the actual host layout, sector size, alignment and write lease. */
static int default_format_profile(IfsFsFormatProfileV2 *p)
{
    if(!p || p->structure_bytes<sizeof(*p))return IFS_FS_INVALID;
    *p=(IfsFsFormatProfileV2){
        .structure_bytes=sizeof(*p),.flags=IFS_FS_FORMAT_ACCEPTS_LABEL|IFS_FS_FORMAT_REQUIRE_CHECK,
        .format_variant=1u,.probe_variant=1u,
        .exact_block_bytes=F_BLOCK,.layout=IFS_FS_LAYOUT_MULTI_EXTENT,
        .minimum_bytes=smallest_container(),
        .recommended_bytes=UINT64_C(128)*1024u*1024u,
        .maximum_bytes=largest_container()
    };
    return IFS_FS_OK;
}
static const IfsFsFormatProfileOpsV2 format_profile_group={
    .header={IFS_FS_GROUP_ABI_V2,sizeof(IfsFsFormatProfileOpsV2),
             IFS_FS_GROUP_FORMAT_PROFILE,0u,IFS_FS_FORMAT_PROFILE_DEFAULT},
    .get_default=default_format_profile
};

static const IfsFsVolumeOpsV2 volume_ops = {
    .header = {IFS_FS_GROUP_ABI_V2, sizeof(IfsFsVolumeOpsV2),
               IFS_FS_GROUP_VOLUME, 0u, IFS_FS_VOLUME_QUERY|IFS_FS_VOLUME_FORMAT|IFS_FS_VOLUME_LABEL_GET|
               IFS_FS_VOLUME_CHECK|IFS_FS_VOLUME_REPAIR|IFS_FS_VOLUME_SYNC},
    .check=check_volume,.repair=recover_volume,.sync=sync_volume,
    .query = volume_query,.label=volume_label,
    .format = format_volume
};

static int native_stat_impl(void *handle,const char *path,IfsFsEntryV2 *entry)
{
    MountedApfs *v=find_session(handle);
    return v ? ifs_apfs_reader_stat(v->reader,path,entry):IFS_FS_INVALID;
}
static int native_stat(void *handle,const char *path,IfsFsEntryV2 *entry)
{
    if (!enter_operation()) return IFS_FS_BUSY;
    return leave_operation(native_stat_impl(handle,path,entry));
}
static int native_list_impl(void *handle,const char *path,uint32_t index,IfsFsEntryV2 *entry)
{
    MountedApfs *v=find_session(handle);
    return v ? ifs_apfs_reader_list(v->reader,path,index,entry):IFS_FS_INVALID;
}
static int native_list(void *handle,const char *path,uint32_t index,IfsFsEntryV2 *entry)
{
    if (!enter_operation()) return IFS_FS_BUSY;
    return leave_operation(native_list_impl(handle,path,index,entry));
}
static int native_read_impl(void *handle,const char *path,uint64_t at,void *data,uint32_t bytes)
{
    MountedApfs *v=find_session(handle);
    return v ? ifs_apfs_reader_read(v->reader,path,at,data,bytes):IFS_FS_INVALID;
}
static int native_read(void *handle,const char *path,uint64_t offset,void *data,uint32_t length)
{
    if (!enter_operation()) return IFS_FS_BUSY;
    return leave_operation(native_read_impl(handle,path,offset,data,length));
}
/* File maps and reads share the same validated catalogue pages. */
static int native_map(void *handle,const char *path,uint64_t first,
                      IfsFsExtentV2 *out,uint32_t capacity,uint32_t *written)
{
    if(!written)return IFS_FS_INVALID;
    *written=0u;
    if(!enter_operation())return IFS_FS_BUSY;
    MountedApfs *v=find_session(handle);
    return leave_operation(v?ifs_apfs_reader_map(v->reader,path,first,out,
                            capacity,written):IFS_FS_INVALID);
}
static const IfsFsDefragOpsV2 defrag_ops={
    .header={IFS_FS_GROUP_ABI_V2,sizeof(defrag_ops),IFS_FS_GROUP_DEFRAG,0u,
             IFS_FS_DEFRAG_ALL},
    .map=native_map,.plan=file_plan,.execute=file_execute,.verify=file_verify,
    .recover=recover_volume,.release_plan=file_release
};
#include "filesystem_identity_v2.h"

static int identify_format_v2(const IfsFsHostRuntimeV2 *h)
{
    uint8_t b[4];
    int rc = ifs_id_read(h, 32u, b, sizeof b);
    if (rc) return rc;
    return ifs_id_bytes(b, "NXSB", 4) ? IFS_FS_OK : IFS_FS_NOT_FOUND;
}

static const IfsFsIdentityCoreV2 core = {
    {
        .header = { IFS_FS_GROUP_ABI_V2, sizeof(IfsFsIdentityCoreV2),
                    IFS_FS_GROUP_CORE, 0, IFS_FS_CORE_ALL },
        .create=create_file,.write=write_file,.truncate=truncate_file,.remove=remove_file,.rename=rename_file,
        .probe = apfs_v2_probe,
        .mount = native_mount,
        .unmount = native_unmount,
        .stat = native_stat,
        .directory_entry = native_list,
        .read = native_read
    },
    IFS_FS_IDENTITY_TAG_V2, identify_format_v2
};
static const IfsFsGroupHeaderV2 *query(uint32_t id, uint32_t lo, uint32_t hi) {
    if (lo > IFS_FS_GROUP_ABI_V2 || hi < IFS_FS_GROUP_ABI_V2)
        return NULL;
    if (id == IFS_FS_GROUP_ALLOCATION) return &allocation_ops.header;
    if (id == IFS_FS_GROUP_CORE) return &core.base.header;
    if (id == IFS_FS_GROUP_FORMAT_PROFILE) return &format_profile_group.header;
    if (id == IFS_FS_GROUP_VOLUME) return &volume_ops.header;
    if (id == IFS_FS_GROUP_METADATA) return &metadata_ops.header;
    if (id == IFS_FS_GROUP_DEFRAG) return &defrag_ops.header;
    return NULL;
}
static const IfsPartitionModuleV2 api = {
    {
    IFS_FS_COMMON_ABI_V2, sizeof(IfsPartitionModuleV2), "apfs",
    (IFS_FS_PROFILE_HOSTED | IFS_FS_PROFILE_FREESTANDING | IFS_FS_PROFILE_FIRMWARE), IFS_FS_GROUP_BIT(IFS_FS_GROUP_CORE) |
        IFS_FS_GROUP_BIT(IFS_FS_GROUP_VOLUME)
        | IFS_FS_GROUP_BIT(IFS_FS_GROUP_FORMAT_PROFILE)|IFS_FS_GROUP_BIT(IFS_FS_GROUP_METADATA)|
        IFS_FS_GROUP_BIT(IFS_FS_GROUP_DEFRAG)|IFS_FS_GROUP_BIT(IFS_FS_GROUP_ALLOCATION), query
},
    IFS_PARTITION_PROVIDER_V2
};
__attribute__((visibility("default")))
const IfsFsModuleApiV2 *infiltrator_filesystem_api_v2(void) { return &api.base; }
