/* SPDX-License-Identifier: GPL-3.0-or-later */
static int legal(const char *name,unsigned n)
{
    if(!n||n>NAME_LIMIT||(n==1&&name[0]=='.')||
       (n==2&&name[0]=='.'&&name[1]=='.'))return 0;
    for(unsigned i=0;i<n;i++)if(name[i]<32||name[i]>126||name[i]=='/'||name[i]==':')return 0;
    return 1;
}
static int add_run(File *f,unsigned b,unsigned n)
{
    if(!n)return 0;
    if(f->count){
        Run *last=f->run+f->count-1;
        if(last->at+last->n==b){last->n+=n;return 0;}
    }
    if(f->count>=RUNS)return IFS_FS_NO_SPACE;
    f->run[f->count++]=(Run){b,n};return 0;
}

static unsigned ptr_at(const File *f,unsigned k)
{
    for(unsigned j=0;j<f->count;j++){
        if(k<f->run[j].n)return f->run[j].at+k;
        k-=f->run[j].n;
    }
    return 0;
}

static int decode_leaf(State *s,const uint8_t *page)
{
    IfsApfsRecord items[64];unsigned n;
    int rc=ifs_apfs_leaf(page,items,&n);if(rc)return rc;
    for(unsigned j=0;j<n;j++){
        const IfsApfsRecord *r=items+j;
        const uint8_t *p=r->value;
        uint64_t key=infiltratr_load_le64(r->key),oid=key&UINT64_C(0x0fffffffffffffff);
        unsigned kind=(unsigned)(key>>60);
        if(oid<16)continue;
        if(oid>=s->next)return IFS_FS_CORRUPT;
        if(kind==3){
            if(r->value_len<152||r->key_len!=8||infiltratr_load_le16(p+92)!=2||
               p[96]!=4||p[100]!=8)return IFS_FS_CORRUPT;
            unsigned len=infiltratr_load_le16(p+98);
            if(!len||len>NAME_LIMIT+1)return IFS_FS_CORRUPT;
            unsigned pad=(len+7)&~7u;
            if(r->value_len!=144+pad||!legal((const char*)p+104,len-1)||
               infiltratr_load_le64(p+104+pad)>MAX_DATA*B)return IFS_FS_CORRUPT;
            unsigned i=0;while(i<FILES&&s->file[i].len)i++;
            if(i==FILES)return IFS_FS_NO_SPACE;
            File *f=s->file+i;
            f->len=len-1;memcpy(f->name,p+104,f->len);f->oid=(unsigned)oid;
            f->stamp=infiltratr_load_le64(p+24);f->size=infiltratr_load_le32(p+104+pad);
        }else if(kind==8){
            if(r->key_len!=16||r->value_len!=24)return IFS_FS_CORRUPT;
            unsigned i=0;while(i<FILES&&s->file[i].oid!=oid)i++;
            uint64_t at=infiltratr_load_le64(p+8),bytes=infiltratr_load_le64(p);
            if(i==FILES||at>=s->end||!bytes||bytes%B||bytes>MAX_DATA*B)return IFS_FS_CORRUPT;
            rc=add_run(s->file+i,(unsigned)at,(unsigned)(bytes/B));if(rc)return rc;
        }
    }
    return 0;
}
static int view(const Volume *v,const State *s,const Image *m,IfsApfsReader **reader)
{
    const uint8_t *pages[MAX_LEAVES];
    unsigned n=0;
    for(unsigned j=0;j<m->n;j++){
        unsigned b=m->addr[j];
        if((m->leaves&&b>=s->co+8&&b<s->co+8+m->leaves)||
           (!m->leaves&&b==s->co+5)){
            if(n==MAX_LEAVES)return IFS_FS_CORRUPT;
            pages[n++]=m->bytes[j];
        }
    }
    return ifs_apfs_snapshot(v->h,s->label,s->xid,pages,n,reader);
}
static void adopt(Volume *v,State *s,Image *m,IfsApfsReader *reader)
{
    ifs_apfs_reader_close(v->reader);release(v,v->image);
    v->reader=reader;v->image=m;v->media.block_size=B;
    v->media.block_count=s->end;v->media.free_blocks=s->free;
}
static int validate_image(Volume *v,State *s,Image *m,unsigned *dirty)
{
    uint8_t primary[B],nx[B],p[B];
    int rc=disk_block(v,0,primary);if(rc)return rc;
    if(!checksum_valid(primary,B))return IFS_FS_CORRUPT;
    memset(s,0,sizeof(*s));s->end=(unsigned)(v->h->volume_bytes/B);
    uint64_t prev=infiltratr_load_le64(primary+16);
    if(!prev||prev>=UINT64_MAX-1)return IFS_FS_UNSUPPORTED;
    s->xid=prev;generation(s);
    if(infiltratr_load_le32(primary+104)!=F_DESC||infiltratr_load_le64(primary+160)!=s->co||
       infiltratr_load_le32(primary+108)!=data_slots(s->end))return IFS_FS_UNSUPPORTED;
    rc=disk_block(v,s->data+1,p);if(rc)return rc;
    if(infiltratr_load_le64(p+168)!=s->ib)return IFS_FS_UNSUPPORTED;
    rc=disk_block(v,s->desc+1,nx);if(rc)return rc;
    if(memcmp(nx,primary,B))return IFS_FS_CORRUPT;
    rc=disk_block(v,s->bank?2:4,p);if(rc)return rc;
    uint64_t next=infiltratr_load_le64(p+16);
    if(next>prev&&checksum_valid(p,B)){
        if(next!=prev+1||memcmp(primary+72,p+72,16))return IFS_FS_CORRUPT;
        s->xid=next;generation(s);memcpy(nx,p,B);
    }
    *dirty=s->xid!=prev;
    memcpy(s->uuid,nx+72,16);rc=disk_block(v,s->co+2,p);if(rc)return rc;
    if(!checksum_valid(p,B)||infiltratr_load_le64(p+176)>UINT32_MAX||
       infiltratr_load_le64(p+176)<16||p[831])return IFS_FS_CORRUPT;
    s->next=infiltratr_load_le32(p+176);s->created=infiltratr_load_le64(p+304);
    memcpy(s->uuid+16,p+240,16);memcpy(s->label,p+704,128);
    rc=disk_block(v,s->co+5,p);if(rc)return rc;
    if(!checksum_valid(p,B))return IFS_FS_CORRUPT;
    if(infiltratr_load_le16(p+34)){
        unsigned n=infiltratr_load_le32(p+36);
        if(n<2||n>MAX_LEAVES)return IFS_FS_CORRUPT;
        for(unsigned j=0;j<n;j++){
            rc=disk_block(v,s->co+8+j,p);if(rc)return rc;
            rc=decode_leaf(s,p);if(rc)return rc;
        }
    }else{rc=decode_leaf(s,p);if(rc)return rc;}
    rc=prepare(s,m);if(rc)return rc;
    if(memcmp(m->nx,nx,B))return IFS_FS_CORRUPT;
    return transfer(v,s,m,1);
}
static int inspect(Volume *v)
{
    if(v->h->volume_bytes<(128u<<20)||v->h->volume_bytes>(UINT64_C(2)<<30)||
       v->h->volume_bytes%B||v->h->logical_sector_bytes>B)return IFS_FS_UNSUPPORTED;
    State *s=reserve(v,sizeof(*s));Image *m=reserve(v,sizeof(*m));
    IfsApfsReader *reader=NULL;
    int rc=s&&m?validate_image(v,s,m,&v->dirty):IFS_FS_NO_MEMORY;
    if(!rc)rc=view(v,s,m,&reader);
    if(rc){release(v,s);release(v,m);return rc;}
    v->state=s;adopt(v,s,m,reader);return 0;
}
static int commit_state(Volume *v,State *s)
{
    if(s->xid>=UINT64_MAX-2)return IFS_FS_NO_SPACE;
    s->xid++;
    Image *m=reserve(v,sizeof(*m));if(!m)return IFS_FS_NO_MEMORY;
    IfsApfsReader *reader=NULL;
    int rc=prepare(s,m);
    if(!rc)rc=view(v,s,m,&reader);
    if(!rc){v->dirty=2;rc=transfer(v,s,m,0);}
    if(!rc){adopt(v,s,m,reader);v->dirty=0;}
    else{ifs_apfs_reader_close(reader);release(v,m);}
    return rc;
}
static int check_impl(Volume *v,uint32_t flags,uint64_t *count)
{
    if(!count||flags)return IFS_FS_INVALID;
    *count=0;
    if(!v->state)return IFS_FS_UNSUPPORTED;
    State *s=v->state;Image *m=v->image;
    int rc=transfer(v,s,m,1);
    if(!rc)rc=page_io(v,0,m->nx,1);
    if(rc==IFS_FS_CORRUPT)*count=1;
    return rc;
}
#define SESSION_CALL(name,args,call) static int name args{ \
    if(!enter_operation())return IFS_FS_BUSY; \
    Volume *v=find_session(h);return leave_operation(v?(call):IFS_FS_INVALID);}
SESSION_CALL(check_volume,(void*h,uint32_t flags,uint64_t*n),check_impl(v,flags,n))
