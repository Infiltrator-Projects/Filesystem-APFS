/* SPDX-License-Identifier: GPL-3.0-or-later
 * Read-only APFS namespace for the Common V2 host and UEFI ABI.
 *
 * A mounted volume is a single unencrypted volume whose active checkpoint,
 * physical object maps, and filesystem catalogue can be represented by
 * checksum-valid flat root/leaf B-trees. All I/O is partition-relative and
 * performed solely through the supplied Common V2 host; no Linux VFS or
 * POSIX calls, firmware services, global allocator, or legacy filesystem ABI.
 * Unsupported tree heights and encrypted/snapshot/cloned/compressed layouts
 * fail closed, never exposing imaginary file contents.
 */
#include "apfs_v2_reader.h"
#include "apfs_disk.h"
#include <infiltratr/endian.h>
#include <stdint.h>
#include <stddef.h>
#include <string.h>
#include "apfs_unicode.h"
#define LE16 infiltratr_load_le16
#define LE32 infiltratr_load_le32
#define LE64 infiltratr_load_le64
#define APFS_OBJ_MASK UINT32_C(0x0000ffff)
#define APFS_OBJ_NX UINT32_C(0x80000001)
#define APFS_OBJ_OMAP 11u
#define APFS_OBJ_BTREE 2u
#define APFS_OBJ_BTREE_NODE 3u
#define APFS_OBJ_FSTREE 14u
#define APFS_OBJ_FS 13u
#define APFS_KEY_ID_MASK UINT64_C(0x0fffffffffffffff)
#define APFS_KEY_INODE 3u
#define APFS_KEY_EXTENT 8u
#define APFS_KEY_DREC 9u
#define APFS_MAX_SESSIONS 32u
#define APFS_ROOT_INODE 2u
#define APFS_DIR_MODE 0040000u
#define APFS_REG_MODE 0100000u
#define APFS_LINK_MODE 0120000u
#define APFS_FEATURE_UNENCRYPTED UINT64_C(1)
#define APFS_INODE_CLONED UINT64_C(0x10)
#define APFS_INODE_SPARSE UINT64_C(0x200)
#define APFS_INODE_EVER_CLONED UINT64_C(0x400)
typedef IfsApfsRecord Record;
typedef struct {
    uint64_t private_id, size, flags;
    uint32_t type,mode,owner,group;
} Inode;
struct IfsApfsReader {
    IfsFsHostRuntimeV2 host;
    uint8_t *catalog;
    Record *index;
    uint64_t blocks, xid;
    uint32_t block_size, records;
    uint8_t label[256];
    unsigned name_flags;
};
static void *allocate(IfsApfsReader *r,size_t n)
{
    return r->host.allocate(r->host.context,n);
}
static void release(IfsApfsReader *r,void *p)
{
    if(p)r->host.release(r->host.context,p);
}
static int read_block(IfsApfsReader *r,uint64_t addr,uint8_t *out)
{
    if(addr>=r->blocks || (addr && r->block_size>UINT64_MAX/addr))
        return IFS_FS_CORRUPT;
    return ifs_fs_host_read_bytes_v2(
        &r->host,addr*(uint64_t)r->block_size,out,r->block_size);
}
static int validate_record_storage(IfsApfsReader *r,const uint8_t *b,
                                   uint32_t n,int fixed);
static int tree_load(IfsApfsReader *r,uint64_t addr,uint32_t subtype,int fixed,
                     uint8_t **out,uint32_t *count)
{
    uint8_t *b=allocate(r,r->block_size);
    if(!b)return IFS_FS_NO_MEMORY;
    int rc=read_block(r,addr,b);
    if(rc!=IFS_FS_OK){release(r,b);return rc;}
    uint32_t type=LE32(b+24)&APFS_OBJ_MASK;
    uint16_t flags=LE16(b+32), level=LE16(b+34);
    uint32_t n=LE32(b+36);
    uint32_t table_off=LE16(b+40),table_len=LE16(b+42);
    uint32_t stride=fixed?4u:8u;
    if(!checksum_valid(b,r->block_size) ||
       (type!=APFS_OBJ_BTREE && type!=APFS_OBJ_BTREE_NODE) ||
       LE32(b+28)!=subtype ||
       (flags&3u)!=3u || (flags&~7u)!=0u ||
       !!(flags&4u)!=!!fixed ||
       (uint64_t)56u+table_off+table_len>r->block_size-40u ||
       n>(r->block_size-96u)/stride ||
       (uint64_t)n*stride>table_len){
        release(r,b);return IFS_FS_CORRUPT;
    }
    if(level!=0u){release(r,b);return IFS_FS_UNSUPPORTED;}
    rc=validate_record_storage(r,b,n,fixed);
    if(rc!=IFS_FS_OK){release(r,b);return rc;}
    *out=b;*count=n;return IFS_FS_OK;
}
static int record_at(const uint8_t *b,uint32_t block_size,uint32_t records,
                     uint32_t index,int fixed,Record *out)
{
    if(index>=records)return IFS_FS_INVALID;
    const uint32_t table=56u+LE16(b+40),len=LE16(b+42);
    const uint64_t key_base=(uint64_t)table+len;
    const uint64_t value_base=block_size-40u;
    const uint8_t *e=b+table+(size_t)index*(fixed?4u:8u);
    uint32_t klen=fixed?16u:LE16(e+2);
    uint32_t vlen=fixed?16u:LE16(e+6);
    uint64_t k=key_base+LE16(e);
    const uint32_t backwards=LE16(e+(fixed?2u:4u));
    if(backwards>value_base)return IFS_FS_CORRUPT;
    uint64_t v=value_base-backwards;
    /* Root-node values must end before the B-tree information footer,
     * not merely before the end of the physical block. */
    if(!klen||k>value_base||klen>value_base-k ||
       v>value_base||vlen>value_base-v||k+klen>v)
        return IFS_FS_CORRUPT;
    out->key=b+k;out->key_len=(uint16_t)klen;
    out->value=b+v;out->value_len=(uint16_t)vlen;
    return IFS_FS_OK;
}
/* A checksum only authenticates the bytes against accidental damage; it
 * does not establish that different TOC entries own distinct storage.
 * Track occupied bytes in a compact bitmap, bounding validation work by
 * the node size even for adversarial overlapping record lengths. */
static int validate_record_storage(IfsApfsReader *r,const uint8_t *b,
                                   uint32_t n,int fixed)
{
    const size_t bytes=((size_t)r->block_size+7u)/8u;
    uint8_t *used=allocate(r,bytes);
    if(!used)return IFS_FS_NO_MEMORY;
    memset(used,0,bytes);
    int rc=IFS_FS_OK;
    for(uint32_t i=0u;i<n;++i) {
        Record rec;
        rc=record_at(b,r->block_size,n,i,fixed,&rec);
        if(rc!=IFS_FS_OK)break;
        const uint8_t *parts[]={rec.key,rec.value};
        const uint32_t sizes[]={rec.key_len,rec.value_len};
        for(unsigned p=0u;p<2u;++p) {
            const size_t base=(size_t)(parts[p]-b);
            for(size_t j=base;j<base+sizes[p];++j) {
                const uint8_t bit=(uint8_t)(1u<<(j&7u));
                if(used[j>>3u]&bit){rc=IFS_FS_CORRUPT;goto done;}
                used[j>>3u]|=bit;
            }
        }
    }
done:
    release(r,used);
    return rc;
}
static int object_map(IfsApfsReader *r,uint64_t map_addr,
                      uint64_t oid,uint64_t xid,uint64_t *addr)
{
    uint8_t *b=allocate(r,r->block_size);
    if(!b)return IFS_FS_NO_MEMORY;
    int rc=read_block(r,map_addr,b);
    if(rc!=IFS_FS_OK){release(r,b);return rc;}
    if(!checksum_valid(b,r->block_size) ||
       (LE32(b+24)&APFS_OBJ_MASK)!=APFS_OBJ_OMAP){
        release(r,b);return IFS_FS_CORRUPT;
    }
    uint64_t root=LE64(b+48);release(r,b);
    uint32_t n=0;
    rc=tree_load(r,root,APFS_OBJ_OMAP,1,&b,&n);
    if(rc!=IFS_FS_OK)return rc;
    int found=0;
    uint64_t best=0,physical=0;
    for(uint32_t i=0;i<n;++i){
        Record item;
        rc=record_at(b,r->block_size,n,i,1,&item);
        if(rc!=IFS_FS_OK)break;
        uint64_t key_oid=LE64(item.key),key_xid=LE64(item.key+8);
        if(key_oid!=oid||key_xid>xid)continue;
        uint32_t flags=LE32(item.value),size=LE32(item.value+4);
        uint64_t paddr=LE64(item.value+8);
        if((flags&5u)!=0u||size!=r->block_size||paddr>=r->blocks){
            rc=IFS_FS_UNSUPPORTED;break;
        }
        if(found && key_xid==best){rc=IFS_FS_CORRUPT;break;}
        if(!found||key_xid>best){
            found=1;best=key_xid;physical=paddr;
        }
    }
    release(r,b);
    if(rc!=IFS_FS_OK)return rc;
    if(!found)return IFS_FS_CORRUPT;
    *addr=physical;return IFS_FS_OK;
}
static int active_nx(IfsApfsReader *r,uint8_t **result)
{
    uint8_t *chosen=allocate(r,r->block_size);
    uint8_t *item=allocate(r,r->block_size);
    if(!chosen||!item){
        release(r,chosen);release(r,item);return IFS_FS_NO_MEMORY;
    }
    int rc=read_block(r,0u,chosen);
    if(rc!=IFS_FS_OK)goto failure;
    if(!checksum_valid(chosen,r->block_size) ||
       LE32(chosen+24)!=APFS_OBJ_NX ||
       LE64(chosen+8)!=1u || !LE64(chosen+16) ||
       LE32(chosen+36)!=r->block_size ||
       LE64(chosen+40)!=r->blocks){
        rc=IFS_FS_CORRUPT;goto failure;
    }
    uint32_t n=LE32(chosen+104);
    uint64_t base=LE64(chosen+112);
    if(!n || n>4096u || base>=r->blocks ||
       (base&(UINT64_C(1)<<63)) || n>r->blocks-base){
        rc=IFS_FS_UNSUPPORTED;goto failure;
    }
    uint64_t chosen_xid=LE64(chosen+16);
    for(uint32_t i=0;i<n;++i){
        rc=read_block(r,base+i,item);
        if(rc!=IFS_FS_OK)goto failure;
        if(!checksum_valid(item,r->block_size) ||
           LE32(item+24)!=APFS_OBJ_NX ||
           LE64(item+8)!=1u || !LE64(item+16) ||
           LE32(item+36)!=r->block_size ||
           LE64(item+40)!=r->blocks ||
           memcmp(chosen+72,item+72,16u))
            continue;
        if(LE64(item+16)>chosen_xid){
            chosen_xid=LE64(item+16);
            memcpy(chosen,item,r->block_size);
        }
    }
    release(r,item);
    *result=chosen;return IFS_FS_OK;
failure:
    release(r,chosen);release(r,item);
    return rc;
}
static int catalog_at(IfsApfsReader *r,unsigned i,Record *out)
{
    if(i>=r->records)return IFS_FS_INVALID;
    if(r->index){*out=r->index[i];return 0;}
    return record_at(r->catalog,r->block_size,r->records,i,0,out);
}
/* Root values end at the tree-info footer. External leaves end at the
 * actual block boundary. Verify the table before taking record pointers. */
int ifs_apfs_leaf(const uint8_t *p,Record *out,unsigned *count)
{
    unsigned n=LE32(p+36),flags=LE16(p+32),root=flags&1u;
    if(!checksum_valid(p,4096)||LE32(p+24)!=(root?2u:3u)||LE32(p+28)!=14||
       flags!=(root|2u)||LE16(p+34)||LE16(p+40)||LE16(p+42)>512||
       !n||n>64||n*8>LE16(p+42))return IFS_FS_CORRUPT;
    for(unsigned j=0;j<n;j++){
        int rc=record_at(p,root?4096:4136,n,j,0,out+j);
        if(rc||out[j].key_len<8)return IFS_FS_CORRUPT;
    }
    *count=n;return 0;
}
int ifs_apfs_snapshot(const IfsFsHostRuntimeV2 *host,const uint8_t *label,uint64_t xid,
                      const uint8_t **pages,unsigned n,IfsApfsReader **out)
{
    if(!n||n>24)return IFS_FS_CORRUPT;
    IfsApfsReader *r=host->allocate(host->context,sizeof(*r));
    if(!r)return IFS_FS_NO_MEMORY;
    memset(r,0,sizeof(*r));memcpy(&r->host,host,sizeof(*host));
    r->block_size=4096;r->blocks=host->volume_bytes/4096;
    r->xid=xid;memcpy(r->label,label,128);
    r->index=allocate(r,n*64*sizeof(Record));
    if(!r->index){ifs_apfs_reader_close(r);return IFS_FS_NO_MEMORY;}
    for(unsigned i=0;i<n;i++){
        unsigned used=0;
        int rc=ifs_apfs_leaf(pages[i],r->index+r->records,&used);
        if(rc){ifs_apfs_reader_close(r);return rc;}
        r->records+=used;
    }
    *out=r;return 0;
}
static int decode_drec(IfsApfsReader *r,const Record *record,uint64_t parent,
                       const uint8_t **name,uint32_t *name_bytes,
                       uint64_t *child)
{
    if(record->key_len<10u || record->value_len<18u)
        return IFS_FS_CORRUPT;
    uint64_t hdr=LE64(record->key);
    if((hdr&APFS_KEY_ID_MASK)!=parent ||
       hdr>>60u!=APFS_KEY_DREC)return IFS_FS_NOT_FOUND;
    unsigned header=r->name_flags?12u:10u;
    if(record->key_len<header)return IFS_FS_CORRUPT;
    uint32_t packed=r->name_flags?LE32(record->key+8):LE16(record->key+8);
    uint32_t length=r->name_flags?(packed&1023u):packed;
    const uint8_t *text=record->key+header;
    if(length<2||length>(r->name_flags?1023u:256u)||length!=record->key_len-header||
       text[length-1]||memchr(text,0,length-1)||memchr(text,'/',length-1))return IFS_FS_CORRUPT;
    if(r->name_flags){
        uint32_t *norm=allocate(r,4*length*sizeof(uint32_t));
        if(!norm)return IFS_FS_NO_MEMORY;
        size_t count=0;
        int valid=normalized_name(text,length-1,r->name_flags&1u,norm,&count)&&
                  (packed&~1023u)==directory_hash(norm,count);
        release(r,norm);
        if(!valid)return IFS_FS_CORRUPT;
    }
    uint64_t target=LE64(record->value);
    if(!target)return IFS_FS_CORRUPT;
    *name=text;*name_bytes=length-1u;
    *child=target;return IFS_FS_OK;
}
static int inode_for(IfsApfsReader *r,uint64_t target,Inode *result)
{
    int found=0;
    Inode matched={0};
    /* The APFS inode key is unique in a committed catalogue snapshot.
     * A second instance is malformed even if its values happen to agree:
     * accepting the first entry would make path results order-dependent. */
    for(uint32_t i=0;i<r->records;++i){
        Record record;
        int rc=catalog_at(r,i,&record);
        if(rc!=IFS_FS_OK)return rc;
        if(record.key_len!=8u ||
           (LE64(record.key)&APFS_KEY_ID_MASK)!=target ||
           LE64(record.key)>>60u!=APFS_KEY_INODE)continue;
        if(record.value_len<92u)return IFS_FS_CORRUPT;
        const uint16_t mode=LE16(record.value+80u);
        Inode f={.private_id=LE64(record.value+8u),.flags=LE64(record.value+48u),
                 .mode=mode,.owner=LE32(record.value+72u),.group=LE32(record.value+76u)};
        if((mode&0170000u)==APFS_DIR_MODE)
            f.type=IFS_FS_ENTRY_DIRECTORY;
        else if((mode&0170000u)==APFS_REG_MODE)
            f.type=IFS_FS_ENTRY_FILE;
        else if((mode&0170000u)==APFS_LINK_MODE)
            f.type=IFS_FS_ENTRY_LINK;
        else return IFS_FS_UNSUPPORTED;
        if(f.type==IFS_FS_ENTRY_FILE){
            if(!f.private_id)return IFS_FS_CORRUPT;
            if(f.flags&(APFS_INODE_CLONED|APFS_INODE_SPARSE|
                        APFS_INODE_EVER_CLONED))return IFS_FS_UNSUPPORTED;
            if(record.value_len==92u)return IFS_FS_UNSUPPORTED;
            if(record.value_len<96u)return IFS_FS_CORRUPT;
            uint32_t count=LE16(record.value+92u);
            uint32_t used=LE16(record.value+94u);
            if(count>64u||96u+4u*count>record.value_len)
                return IFS_FS_CORRUPT;
            uint32_t data=96u+4u*count;
            if(used>record.value_len-data)return IFS_FS_CORRUPT;
            int have_stream=0;
            for(uint32_t k=0;k<count;++k){
                const uint8_t *entry=record.value+96u+k*4u;
                const uint32_t size=LE16(entry+2u);
                if(size>record.value_len-data)return IFS_FS_CORRUPT;
                if(entry[0]==8u){
                    if(size<16u||have_stream)return IFS_FS_CORRUPT;
                    f.size=LE64(record.value+data);
                    have_stream=1;
                }
                if(size>UINT32_MAX-7u)return IFS_FS_CORRUPT;
                uint32_t padded=(size+7u)&~7u;
                if(padded>record.value_len-data)return IFS_FS_CORRUPT;
                data+=padded;
            }
            if(!have_stream)return IFS_FS_UNSUPPORTED;
        }
        if(found)return IFS_FS_CORRUPT;
        matched=f;
        found=1;
    }
    if(found){
        *result=matched;
        return IFS_FS_OK;
    }
    return IFS_FS_NOT_FOUND;
}
static int locate(IfsApfsReader *r,const char *path,uint64_t *oid,
                  const char **base,uint32_t *base_bytes,Inode *inode)
{
    if(!path||path[0]!='/')return IFS_FS_INVALID;
    uint64_t current=APFS_ROOT_INODE;
    const char *p=path;
    *base="/";*base_bytes=1u;
    if(!*++p)goto done;
    while(*p){
        const char *start=p;
        while(*p && *p!='/'){
            if((size_t)(p-start)>=(r->name_flags?1022u:255u))return IFS_FS_INVALID;
            ++p;
        }
        uint32_t n=(uint32_t)(p-start);
        if(!n|| (n==1u&&start[0]=='.') ||
           (n==2u&&start[0]=='.'&&start[1]=='.'))
            return IFS_FS_INVALID;
        Inode parent;
        int rc=inode_for(r,current,&parent);
        if(rc!=IFS_FS_OK)return rc;
        if(parent.type!=IFS_FS_ENTRY_DIRECTORY)return IFS_FS_NOT_FOUND;
        int found=0;
        uint64_t matched_child=0u;
        /* A checksummed catalogue can still contain conflicting records.
         * An exact parent/name key must identify precisely one child.
         * Inspect the entire leaf before choosing a pathname component;
         * returning the first match would silently conceal corruption. */
        for(uint32_t i=0;i<r->records;++i){
            Record record;
            rc=catalog_at(r,i,&record);
            if(rc!=IFS_FS_OK)return rc;
            if(record.key_len<8u||LE64(record.key)>>60u!=APFS_KEY_DREC)
                continue;
            const uint8_t *name;uint32_t length;uint64_t child;
            rc=decode_drec(r,&record,current,&name,&length,&child);
            if(rc==IFS_FS_NOT_FOUND)continue;
            if(rc!=IFS_FS_OK)return rc;
            int match=length==n&&!memcmp(name,start,n);
            if(!match&&r->name_flags){
                uint32_t *a=allocate(r,4*(length+n)*sizeof(uint32_t));
                if(!a)return IFS_FS_NO_MEMORY;
                uint32_t *b=a+4*length;
                size_t x=0,y=0;
                int valid=normalized_name(name,length,r->name_flags&1u,a,&x)&&
                    normalized_name((const uint8_t *)start,n,r->name_flags&1u,b,&y);
                match=valid&&x==y&&!memcmp(a,b,x*sizeof(uint32_t));
                release(r,a);
                if(!valid)return IFS_FS_INVALID;
            }
            if(match){
                if(found)return IFS_FS_CORRUPT;
                matched_child=child;
                found=1;
            }
        }
        if(!found)return IFS_FS_NOT_FOUND;
        current=matched_child;
        *base=start;*base_bytes=n;
        if(!*p)goto done;
        ++p;
    }
    return IFS_FS_INVALID;
done:
    *oid=current;
    return inode_for(r,current,inode);
}
static int entry_fill(const Inode *node,const char *name,uint32_t n,
                      IfsFsEntryV2 *entry)
{
    if(!entry || entry->structure_bytes<sizeof(*entry) ||
       !entry->name || !entry->name_capacity)return IFS_FS_INVALID;
    if(n>=entry->name_capacity)return IFS_FS_NO_SPACE;
    memcpy(entry->name,name,n);
    entry->name[n]=0;
    entry->name_bytes=n;
    entry->type=node->type;
    entry->size_bytes=node->size;
    entry->attributes=0u;
    return IFS_FS_OK;
}
/* The catalogue inode's POSIX fields are authoritative. Preserve the
 * native type and permission bits; do not substitute host ownership. */
int ifs_apfs_reader_metadata(IfsApfsReader *r,const char *path,IfsFsMetadataV2 *out)
{
    if(!r || !out || out->structure_bytes<sizeof(*out))return IFS_FS_INVALID;
    uint64_t oid;const char *base;uint32_t n;Inode inode;
    int rc=locate(r,path,&oid,&base,&n,&inode);
    if(rc!=IFS_FS_OK)return rc;
    *out=(IfsFsMetadataV2){.structure_bytes=sizeof(*out),.mask=IFS_FS_META_GET_MODE,
        .mode=inode.mode,.owner=inode.owner,.group=inode.group};
    return IFS_FS_OK;
}
/* APFS volume names are NUL-terminated UTF-8. Validate shortest form,
 * scalar range and surrogate exclusion before copying any bytes. */
int ifs_apfs_reader_label(const IfsApfsReader *r,char *out,uint32_t cap,uint32_t *bytes)
{
    if(!bytes)return IFS_FS_INVALID;
    *bytes=0u;
    if(!r || !out || !cap)return IFS_FS_INVALID;
    uint32_t n=0;
    while(n<sizeof(r->label) && r->label[n])++n;
    if(n==sizeof(r->label))return IFS_FS_CORRUPT;
    for(uint32_t i=0;i<n;) {
        uint32_t cp=r->label[i++],need=0,min=0;
        if(cp<0x80u)continue;
        if(cp>=0xc2u && cp<=0xdfu){cp&=31u;need=1;min=0x80u;}
        else if(cp>=0xe0u && cp<=0xefu){cp&=15u;need=2;min=0x800u;}
        else if(cp>=0xf0u && cp<=0xf4u){cp&=7u;need=3;min=0x10000u;}
        else return IFS_FS_CORRUPT;
        if(need>n-i)return IFS_FS_CORRUPT;
        while(need--) {
            uint32_t next=r->label[i++];
            if((next&0xc0u)!=0x80u)return IFS_FS_CORRUPT;
            cp=(cp<<6u)|(next&63u);
        }
        if(cp<min || cp>0x10ffffu || (cp>=0xd800u && cp<=0xdfffu))
            return IFS_FS_CORRUPT;
    }
    if(n>=cap)return IFS_FS_NO_SPACE;
    memcpy(out,r->label,n+1u);*bytes=n;
    return IFS_FS_OK;
}
int ifs_apfs_reader_stat(IfsApfsReader *r,const char *path,IfsFsEntryV2 *entry)
{
    if(!r)return IFS_FS_INVALID;
    uint64_t oid;const char *name;uint32_t n;Inode inode;
    int rc=locate(r,path,&oid,&name,&n,&inode);
    return rc==IFS_FS_OK?entry_fill(&inode,name,n,entry):rc;
}
int ifs_apfs_reader_list(IfsApfsReader *r,const char *path,uint32_t index,
                          IfsFsEntryV2 *entry)
{
    if(!r)return IFS_FS_INVALID;
    uint64_t oid;const char *base;uint32_t base_bytes;Inode directory;
    int rc=locate(r,path,&oid,&base,&base_bytes,&directory);
    if(rc!=IFS_FS_OK)return rc;
    if(directory.type!=IFS_FS_ENTRY_DIRECTORY)return IFS_FS_INVALID;
    for(uint32_t i=0;i<r->records;++i){
        Record record;
        rc=catalog_at(r,i,&record);
        if(rc!=IFS_FS_OK)return rc;
        if(record.key_len<8u||LE64(record.key)>>60u!=APFS_KEY_DREC)
            continue;
        const uint8_t *name;uint32_t bytes;uint64_t child;
        rc=decode_drec(r,&record,oid,&name,&bytes,&child);
        if(rc==IFS_FS_NOT_FOUND)continue;
        if(rc!=IFS_FS_OK)return rc;
        if(index--!=0u)continue;
        Inode node;
        rc=inode_for(r,child,&node);
        return rc==IFS_FS_OK?
            entry_fill(&node,(const char *)name,bytes,entry):rc;
    }
    return IFS_FS_END;
}
/* Decode only extent records belonging to this inode's private stream.
 * Match the same plain, non-sparse geometry accepted by CORE.READ. A
 * malformed record for this stream is corruption, never an absent extent. */
static int stream_extent(IfsApfsReader *r,uint32_t index,uint64_t stream,
                         IfsFsExtentV2 *out)
{
    Record rec;
    int rc=catalog_at(r,index,&rec);
    if(rc!=IFS_FS_OK)return rc;
    if(rec.key_len<8u || LE64(rec.key)>>60u!=APFS_KEY_EXTENT ||
       (LE64(rec.key)&APFS_KEY_ID_MASK)!=stream)return IFS_FS_NOT_FOUND;
    if(rec.key_len!=16u || rec.value_len!=24u)return IFS_FS_CORRUPT;
    uint64_t logical=LE64(rec.key+8u),len_flags=LE64(rec.value);
    uint64_t length=len_flags&UINT64_C(0x00ffffffffffffff);
    uint64_t physical=LE64(rec.value+8u);
    if(!length || logical%r->block_size || length%r->block_size ||
       logical>UINT64_MAX-length || physical>=r->blocks ||
       length/r->block_size>r->blocks-physical ||
       physical>UINT64_MAX/r->block_size)return IFS_FS_CORRUPT;
    if(len_flags>>56u || LE64(rec.value+16u))return IFS_FS_UNSUPPORTED;
    *out=(IfsFsExtentV2){.logical_offset=logical,
        .physical_offset=physical*(uint64_t)r->block_size,.length=length};
    if(out->physical_offset>UINT64_MAX-length)return IFS_FS_CORRUPT;
    return IFS_FS_OK;
}

/* Enumerate actual native data extents in logical order, clipping only the
 * last allocation to EOF. Validate the entire stream before returning any
 * page, including duplicates, overlapping allocation and unmapped holes.
 * The reader's supported flat catalogue bounds this operation; no host
 * filesystem or synthetic allocator is involved. */
int ifs_apfs_reader_map(IfsApfsReader *r,const char *path,uint64_t first,
                         IfsFsExtentV2 *out,uint32_t capacity,uint32_t *written)
{
    if(!written)return IFS_FS_INVALID;
    *written=0u;
    if(!r || !out || !capacity)return IFS_FS_INVALID;
    uint64_t oid;const char *base;uint32_t base_bytes;Inode file;
    int rc=locate(r,path,&oid,&base,&base_bytes,&file);
    if(rc!=IFS_FS_OK)return rc;
    if(file.type!=IFS_FS_ENTRY_FILE)return IFS_FS_UNSUPPORTED;
    if(!r->records)return file.size?IFS_FS_CORRUPT:IFS_FS_END;
    IfsFsExtentV2 *all=allocate(r,(size_t)r->records*sizeof(*all));
    if(!all)return IFS_FS_NO_MEMORY;
    uint32_t count=0u;
    for(uint32_t i=0u;i<r->records;++i) {
        IfsFsExtentV2 e={0};
        rc=stream_extent(r,i,file.private_id,&e);
        if(rc==IFS_FS_NOT_FOUND)continue;
        if(rc!=IFS_FS_OK)goto done;
        if(e.logical_offset>=file.size){rc=IFS_FS_CORRUPT;goto done;}
        for(uint32_t j=0u;j<count;++j) {
            const IfsFsExtentV2 *old=&all[j];
            if((e.logical_offset<old->logical_offset+old->length &&
                old->logical_offset<e.logical_offset+e.length) ||
               (e.physical_offset<old->physical_offset+old->length &&
                old->physical_offset<e.physical_offset+e.length)) {
                rc=IFS_FS_CORRUPT;goto done;
            }
        }
        uint32_t at=count;
        while(at && all[at-1u].logical_offset>e.logical_offset) {
            all[at]=all[at-1u];--at;
        }
        all[at]=e;++count;
    }
    uint64_t logical=0u;
    for(uint32_t i=0u;i<count;++i) {
        IfsFsExtentV2 *e=&all[i];
        if(e->logical_offset!=logical || logical>=file.size) {
            rc=IFS_FS_UNSUPPORTED;goto done;
        }
        if(e->length>file.size-logical) {
            /* Allocation may extend past EOF only within its final block. */
            if(e->length-(file.size-logical)>=r->block_size) {
                rc=IFS_FS_UNSUPPORTED;goto done;
            }
            e->length=file.size-logical;
        }
        logical+=e->length;
    }
    if(logical!=file.size){rc=IFS_FS_UNSUPPORTED;goto done;}
    if(first>=count){rc=IFS_FS_END;goto done;}
    uint32_t n=count-(uint32_t)first;
    if(n>capacity)n=capacity;
    memcpy(out,all+(uint32_t)first,(size_t)n*sizeof(*out));
    *written=n;rc=IFS_FS_OK;
done:
    release(r,all);
    return rc;
}

int ifs_apfs_reader_read(IfsApfsReader *r,const char *path,uint64_t offset,
                          void *data,uint32_t bytes)
{
    if(!r||(!data&&bytes))return IFS_FS_INVALID;
    uint64_t oid;const char *base;uint32_t base_bytes;Inode file;
    int rc=locate(r,path,&oid,&base,&base_bytes,&file);
    if(rc!=IFS_FS_OK)return rc;
    if(file.type!=IFS_FS_ENTRY_FILE)return IFS_FS_UNSUPPORTED;
    if(offset>file.size || bytes>file.size-offset)return IFS_FS_INVALID;
    if(!bytes)return IFS_FS_OK;
    uint8_t *out=data;
    uint64_t cursor=offset;
    uint32_t remaining=bytes;
    while(remaining){
        int found=0;
        for(uint32_t i=0;i<r->records;++i){
            Record rec;
            rc=catalog_at(r,i,&rec);
            if(rc!=IFS_FS_OK)return rc;
            if(rec.key_len!=16u||rec.value_len!=24u||
               (LE64(rec.key)&APFS_KEY_ID_MASK)!=file.private_id||
               LE64(rec.key)>>60u!=APFS_KEY_EXTENT)continue;
            uint64_t at=LE64(rec.key+8u);
            uint64_t len_flags=LE64(rec.value);
            uint64_t length=len_flags&UINT64_C(0x00ffffffffffffff);
            uint64_t physical=LE64(rec.value+8u);
            uint64_t crypto_id=LE64(rec.value+16u);
            if(!length || at%r->block_size || length%r->block_size ||
               physical>=r->blocks || length/r->block_size>r->blocks-physical)
                return IFS_FS_CORRUPT;
            if(len_flags>>56u || crypto_id)return IFS_FS_UNSUPPORTED;
            if(cursor<at || cursor-at>=length)continue;
            const uint64_t delta=cursor-at;
            uint32_t n=remaining;
            if((uint64_t)n>length-delta)n=(uint32_t)(length-delta);
            rc=ifs_fs_host_read_bytes_v2(&r->host,
                 physical*(uint64_t)r->block_size+delta,out,n);
            if(rc!=IFS_FS_OK)return rc;
            remaining-=n;out+=n;cursor+=n;found=1;break;
        }
        if(!found)return IFS_FS_UNSUPPORTED; /* Sparse/unmapped stream. */
    }
    return IFS_FS_OK;
}
int ifs_apfs_reader_open(const IfsFsHostRuntimeV2 *host,IfsApfsReader **output,
                          uint32_t *block_bytes,uint64_t *total_bytes)
{
    if(!output || !block_bytes || !total_bytes || !ifs_fs_host_v2_valid(host))
        return IFS_FS_INVALID;
    *output=NULL;*block_bytes=0u;*total_bytes=0u;
    if(!(host->capabilities&IFS_FS_HOST_READ_ONLY))return IFS_FS_ACCESS;
    uint32_t variant=0u;
    int rc=apfs_v2_probe(host,&variant);
    if(rc!=IFS_FS_OK)return rc;
    uint8_t prefix[4096];
    rc=ifs_fs_host_read_bytes_v2(host,0u,prefix,sizeof(prefix));
    if(rc!=IFS_FS_OK)return rc;
    IfsApfsReader *r=host->allocate(host->context,sizeof(*r));
    if(!r)return IFS_FS_NO_MEMORY;
    memset(r,0,sizeof(*r));
    const size_t supplied=host->structure_bytes<sizeof(r->host)?
                           host->structure_bytes:sizeof(r->host);
    memcpy(&r->host,host,supplied);
    r->host.structure_bytes=(uint32_t)supplied;
    r->block_size=LE32(prefix+36);
    r->blocks=LE64(prefix+40);
    uint8_t *nx=NULL,*volume=NULL;
    rc=active_nx(r,&nx);
    if(rc!=IFS_FS_OK)goto done;
    r->xid=LE64(nx+16u);
    uint32_t slots=LE32(nx+180u);
    if(!slots || slots>100u ||
       184u+(uint64_t)slots*8u>r->block_size){
        rc=IFS_FS_UNSUPPORTED;goto done;
    }
    uint64_t volume_oid=0u;
    for(uint32_t i=0;i<slots;++i){
        uint64_t oid=LE64(nx+184u+i*8u);
        if(!oid)continue;
        if(volume_oid){rc=IFS_FS_UNSUPPORTED;goto done;}
        volume_oid=oid;
    }
    if(!volume_oid){rc=IFS_FS_CORRUPT;goto done;}
    uint64_t volume_at=0u,root_at=0u;
    rc=object_map(r,LE64(nx+160u),volume_oid,r->xid,&volume_at);
    if(rc!=IFS_FS_OK)goto done;
    volume=allocate(r,r->block_size);
    if(!volume){rc=IFS_FS_NO_MEMORY;goto done;}
    rc=read_block(r,volume_at,volume);
    if(rc!=IFS_FS_OK)goto done;
    if(!checksum_valid(volume,r->block_size) ||
       memcmp(volume+32u,"APSB",4u) ||
       (LE32(volume+24u)&APFS_OBJ_MASK)!=APFS_OBJ_FS ||
       LE64(volume+8u)!=volume_oid || LE64(volume+16u)>r->xid){
        rc=IFS_FS_CORRUPT;goto done;
    }
    if((LE64(volume+40u)&~UINT64_C(2)) || LE64(volume+48u) ||
       (LE64(volume+56u)&~UINT64_C(9)) || LE64(volume+216u) ||
       !(LE64(volume+264u)&APFS_FEATURE_UNENCRYPTED)){
        rc=IFS_FS_UNSUPPORTED;goto done;
    }
    r->name_flags=(unsigned)LE64(volume+56u);
    /* The volume name belongs to the selected, checksum-validated APSB,
     * not the container superblock or an obsolete checkpoint. */
    memcpy(r->label,volume+704u,sizeof(r->label));
    rc=object_map(r,LE64(volume+128u),LE64(volume+136u),r->xid,&root_at);
    if(rc!=IFS_FS_OK)goto done;
    rc=tree_load(r,root_at,APFS_OBJ_FSTREE,0,&r->catalog,&r->records);
    if(rc!=IFS_FS_OK)goto done;
    Inode root;
    rc=inode_for(r,APFS_ROOT_INODE,&root);
    if(rc==IFS_FS_OK && root.type!=IFS_FS_ENTRY_DIRECTORY)
        rc=IFS_FS_CORRUPT;
done:
    release(r,nx);release(r,volume);
    if(rc!=IFS_FS_OK){
        ifs_apfs_reader_close(r);return rc;
    }
    *block_bytes=r->block_size;
    *total_bytes=r->blocks*(uint64_t)r->block_size;
    *output=r;return IFS_FS_OK;
}
void ifs_apfs_reader_close(IfsApfsReader *r)
{
    if(!r)return;
    release(r,r->index);
    release(r,r->catalog);
    release(r,r);
}
