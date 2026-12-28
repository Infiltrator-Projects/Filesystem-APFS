/* SPDX-License-Identifier: GPL-3.0-or-later */
static void zero_bytes(void *p,unsigned n){memset(p,0,n);}
static int writable(const Volume *v)
{
    if((v->h->capabilities&IFS_FS_HOST_READ_ONLY)||!v->state)return IFS_FS_ACCESS;
    return (v->dirty||v->plan)?IFS_FS_BUSY:0;
}
/* Resolve a final component in its parent. Missing ancestors never give
 * permission to create a name in the root. */
static int find_path(const State *s,const char *path,unsigned *len,
                     const char **leaf,unsigned *parent)
{
    if(!path||*path!='/')return -2;
    const char *p=path+1;
    *parent=2;
    for(;;){
        unsigned n=0;
        while(n<=NAME_LIMIT&&p[n]&&p[n]!='/')n++;
        if(!legal(p,n))return -2;
        int found=-1;
        for(unsigned j=0;j<FILES;j++)
            if(s->file[j].parent==*parent&&s->file[j].len==n&&
               !memcmp(s->file[j].name,p,n)){
                if(found>=0)return -2;
                found=(int)j;
            }
        if(!p[n]){*leaf=p;*len=n;return found;}
        if(found<0||!s->file[found].directory)return -3;
        *parent=s->file[found].oid;
        p+=n+1;
    }
}
static int lookup(const State *s,const char *path,unsigned *len)
{
    unsigned parent;const char *leaf;
    return find_path(s,path,len,&leaf,&parent);
}
static State *clone_state(const Volume *v)
{
    State *s=reserve(v,sizeof(*s));if(s)memcpy(s,v->state,sizeof(*s));
    return s;
}
static int submit(Volume *v,State *s)
{
    int rc=commit_state(v,s);
    if(!rc)memcpy(v->state,s,sizeof(*s));
    release(v,s);return rc;
}
static int recover_impl(Volume *v,uint32_t flags,uint64_t *count)
{
    if(!count||flags)return IFS_FS_INVALID;
    *count=0;
    if(!v->state||(v->h->capabilities&IFS_FS_HOST_READ_ONLY))return IFS_FS_ACCESS;
    if(v->plan||v->dirty==2)return IFS_FS_BUSY;
    if(!v->dirty)return 0;
    State *s=reserve(v,sizeof(*s));Image *m=new_image(v);
    unsigned dirty=0;
    int rc=s&&m?validate_image(v,s,m,&dirty):IFS_FS_NO_MEMORY;
    if(!rc&&(!dirty||memcmp(m->nx,((Image *)v->image)->nx,B)))rc=IFS_FS_CORRUPT;
    if(!rc)rc=page_io(v,0,m->nx,0);
    if(!rc)rc=barrier(v);
    release(v,s);release(v,m);if(rc)return rc;
    v->dirty=0;
    uint64_t errors=0;rc=check_impl(v,0,&errors);
    if(!rc)*count=1;
    return rc;
}
static int change_entry(Volume *v,const char *src,const char *dest,uint32_t type)
{
    int rc=writable(v);if(rc)return rc;
    if(type!=IFS_FS_ENTRY_FILE&&type!=IFS_FS_ENTRY_DIRECTORY)return IFS_FS_UNSUPPORTED;
    const State *s=v->state;unsigned n=0,parent=0;const char *leaf=NULL;
    int i=find_path(s,src,&n,&leaf,&parent);
    if(i==-2)return IFS_FS_INVALID;
    if(i==-3)return IFS_FS_NOT_FOUND;
    if(dest){
        if(i<0)return IFS_FS_NOT_FOUND;
        int other=find_path(s,dest,&n,&leaf,&parent);
        if(other==-2)return IFS_FS_INVALID;
        if(other==-3)return IFS_FS_NOT_FOUND;
        if(other>=0&&other!=i)return IFS_FS_EXISTS;
        if(other==i)return 0;
        unsigned p=parent;
        for(unsigned steps=0;p!=2;steps++){
            if(p==s->file[i].oid)return IFS_FS_INVALID;
            if(steps>=FILES)return IFS_FS_CORRUPT;
            unsigned j=0;while(j<FILES&&s->file[j].oid!=p)j++;
            if(j==FILES||!s->file[j].directory)return IFS_FS_CORRUPT;
            p=s->file[j].parent;
        }
    }else{
        if(i>=0)return IFS_FS_EXISTS;
        for(i=0;i<FILES&&s->file[i].len;i++){}
        if(i==FILES)return IFS_FS_NO_SPACE;
    }
    State *next=clone_state(v);if(!next)return IFS_FS_NO_MEMORY;
    File *f=next->file+i;
    if(!dest){
        if(next->next==UINT32_MAX){release(v,next);return IFS_FS_NO_SPACE;}
        f->stamp=now(v);f->oid=next->next++;
        f->directory=type==IFS_FS_ENTRY_DIRECTORY;
    }
    memset(f->name,0,sizeof(f->name));
    f->parent=parent;f->len=n;memcpy(f->name,leaf,n+1);
    return submit(v,next);
}
static int remove_impl(Volume *v,const char *path)
{
    int rc=writable(v);if(rc)return rc;
    unsigned n=0;int i=lookup(v->state,path,&n);
    if(i<0)return i==-2?IFS_FS_INVALID:IFS_FS_NOT_FOUND;
    State *s=clone_state(v);if(!s)return IFS_FS_NO_MEMORY;
    if(s->file[i].directory&&children(s,s->file[i].oid)){
        release(v,s);return IFS_FS_BUSY;
    }
    zero_bytes(s->file+i,sizeof(File));return submit(v,s);
}
/* A candidate span may intersect several files or previous plan
 * reservations. Advance past the entire conflict and check again. */
typedef struct {unsigned file,start,count,gap;uint64_t size;unsigned move;} Move;
typedef struct {uintptr_t id;unsigned done,n;Move move[FILES];} Plan;
static unsigned overlap(unsigned b,unsigned n,unsigned a,unsigned len)
{return n&&len&&b<a+len&&a<b+n?a+len:0;}
static unsigned conflict_end(const State *s,const Plan *q,unsigned b,unsigned n)
{
    unsigned end=0;
    for(unsigned i=0;i<FILES;i++){
        const File *f=s->file+i;
        for(unsigned j=0;j<f->count;j++){
            unsigned next=overlap(b,n,s->run[f->base+j].at,s->run[f->base+j].n);
            if(next>end)end=next;
        }
    }
    if(q)for(unsigned j=0;j<q->n;j++){
        const Move *x=q->move+j;
        unsigned next=overlap(b,n,x->start,x->count+x->gap);
        if(next>end)end=next;
    }
    return end;
}
static unsigned choose(const State *s,const Plan *q,unsigned n)
{
    unsigned b=s->first;
    while(b<s->end&&n<=s->end-b){
        unsigned next=conflict_end(s,q,b,n);if(!next)return b;
        b=next;
    }
    return 0;
}
static int vacant(const State *s,const Plan *q,unsigned b,unsigned n)
{return b>=s->first&&b<=s->end&&n<=s->end-b&&!conflict_end(s,q,b,n);}
static int subrange(const State *before,State *s,const File *f,File *next,unsigned start,unsigned end)
{
    unsigned at=0;
    for(unsigned j=0;j<f->count&&at<end;j++){
        unsigned stop=at+before->run[f->base+j].n,a=at>start?at:start,b=stop<end?stop:end;
        if(a<b){int rc=add_run(s,next,before->run[f->base+j].at+a-at,b-a);if(rc)return rc;}
        at=stop;
    }
    return at<end?IFS_FS_CORRUPT:0;
}
static int replace(Volume *v,unsigned i,uint64_t at,const uint8_t *src,
                   unsigned n,unsigned dest,uint64_t size)
{
    const State *before=v->state;const File *old=before->file+i;
    unsigned total=blocks(size);
    unsigned first=dest?0:(unsigned)((at>old->size?old->size:at)/B);
    unsigned end=dest?total:blocks(at+n);
    if(size<old->size)first=end=total;
    if(end>total||first>end)return IFS_FS_INVALID;
    unsigned count=end-first,start=dest?dest:count?choose(before,NULL,count):0;
    if(count&&!vacant(before,NULL,start,count))return IFS_FS_NO_SPACE;
    State *s=clone_state(v);if(!s)return IFS_FS_NO_MEMORY;
    /* Repack all other extents, then assemble the modified stream. Never
     * recycle an extent in the old checkpoint before the new one commits. */
    s->used=0;
    for(unsigned j=0;j<FILES;j++){
        if(j==i)continue;
        File *p=s->file+j;
        if(p->count)memcpy(s->run+s->used,before->run+p->base,p->count*sizeof(Run));
        p->base=s->used;s->used+=p->count;
    }
    File *f=s->file+i;f->size=size;f->count=0;f->base=s->used;
    if(!dest)f->stamp=now(v);
    int rc=subrange(before,s,old,f,0,first);
    if(!rc)rc=add_run(s,f,start,count);
    if(!rc&&total>end)rc=subrange(before,s,old,f,end,total);
    uint8_t page[B];
    for(unsigned j=0;!rc&&j<count;j++){
        unsigned logical=first+j;
        uint64_t lo=(uint64_t)logical*B,hi=lo+B;
        if(lo<old->size&&(lo<at||hi>at+n)){
            unsigned b=ptr_at(before,old,logical);
            if(!b){rc=IFS_FS_CORRUPT;break;}
            rc=disk_block(v,b,page);if(rc)break;
            if(hi>old->size)zero_bytes(page+(old->size-lo),hi-old->size);
        }else zero_bytes(page,B);
        if(n&&lo<at+n&&hi>at){
            uint64_t a=lo>at?lo:at,z=hi<at+n?hi:at+n;
            memcpy(page+(a-lo),src+(a-at),(unsigned)(z-a));
        }
        rc=page_io(v,start+j,page,0);
    }
    if(rc){release(v,s);return rc;}
    return submit(v,s);
}
static int change_data(Volume *v,const char *path,uint64_t at,const void *src,unsigned n,int resize)
{
    int rc=writable(v);if(rc)return rc;
    if(!src&&n)return IFS_FS_INVALID;
    if(at>v->h->volume_bytes||n>v->h->volume_bytes-at)return IFS_FS_NO_SPACE;
    State *s=v->state;unsigned len;
    int i=lookup(s,path,&len);
    if(i<0)return i==-2?IFS_FS_INVALID:IFS_FS_NOT_FOUND;
    File *f=s->file+i;
    if(f->directory)return IFS_FS_INVALID;
    if((!resize&&!n)||(resize&&at==f->size))return 0;
    uint64_t size=resize||at+n>f->size?at+n:f->size;
    return replace(v,(unsigned)i,at,src,n,0,size);
}
static int sync_impl(Volume *v)
{
    if(v->h->capabilities&IFS_FS_HOST_READ_ONLY)return IFS_FS_ACCESS;
    return v->dirty?IFS_FS_BUSY:barrier(v);
}
SESSION_CALL(create_file,(void*h,const char*p,uint32_t type),change_entry(v,p,NULL,type))
SESSION_CALL(rename_file,(void*h,const char*a,const char*b),b?change_entry(v,a,b,IFS_FS_ENTRY_FILE):IFS_FS_INVALID)
SESSION_CALL(remove_file,(void*h,const char*p),remove_impl(v,p))
SESSION_CALL(write_file,(void*h,const char*p,uint64_t a,const void*d,uint32_t n),change_data(v,p,a,d,n,0))
SESSION_CALL(truncate_file,(void*h,const char*p,uint64_t n),change_data(v,p,n,NULL,0,1))
SESSION_CALL(recover_volume,(void*h,uint32_t f,uint64_t*n),recover_impl(v,f,n))
SESSION_CALL(sync_volume,(void*h),sync_impl(v))
