/* SPDX-License-Identifier: GPL-3.0-or-later
 * Native single-device checkpoint construction. Identifiers and layout
 * follow the Apple File System Reference. The two generations use distinct
 * descriptor pairs, ephemeral objects, CIBs, IP maps and physical trees.
 */
/* The existing checkpoint banks each have 48 physical blocks. A catalogue
 * leaf has a 512-byte table of 8-byte entries. Size the decode workspace
 * from these bounds; the trees themselves decide whether an edit fits. */
enum { B=4096, NAME_LIMIT=255, MAX_NODES=48, CIB_ENTRIES=(B-40)/32,
       MAX_LEAVES=24, RECORDS=MAX_LEAVES*(512/8),
       FILES=MAX_LEAVES*(B-56-512)/(8+104+8+11+18+8)+1 };
typedef struct {unsigned at,n;} Run;
typedef struct {
    char name[NAME_LIMIT+1];
    unsigned len,count,oid;
    uint64_t size;
    uint64_t stamp;
    unsigned base,parent,directory;
} File;
typedef struct {
    unsigned end,chunks,first,ib,ip,bank,co,desc,data,cib,pool,free,next;
    unsigned cibs,ipmaps;
    uint64_t xid,created;
    uint8_t uuid[32],label[128];
    unsigned used;
    Run run[RECORDS];
    File file[FILES];
} State;
typedef struct {
    uint8_t (*bytes)[B],(*maps)[B],nx[B],*poolmap;
    unsigned *addr,capacity,n,meta,live,owners,leaves,dirs;
    FormatNode root,leaf;
    unsigned storage[];
} Image;
typedef MountedApfs Volume;
static unsigned blocks(uint64_t n){return (unsigned)((n+B-1)/B);}
static void *reserve(const Volume *v,size_t n){return v->h->allocate(v->h->context,n);}
static void release(const Volume *v,void *p){if(p)v->h->release(v->h->context,p);}
static int barrier(const Volume *v){return v->h->flush(v->h->context)?IFS_FS_IO_ERROR:0;}
static uint64_t now(const Volume *v)
{return v->h->realtime_ns?v->h->realtime_ns(v->h->context):0;}
static int disk_block(const Volume *v,unsigned b,uint8_t *p)
{return ifs_fs_host_read_bytes_v2(v->h,(uint64_t)b*B,p,B);}
static int page_io(const Volume *v,unsigned b,const uint8_t *p,int verify)
{
    int rc=0;
    if(v->h->cancelled&&v->h->cancelled(v->h->context))return IFS_FS_BUSY;
    if(!verify)rc=ifs_fs_host_write_bytes_v2(v->h,(uint64_t)b*B,p,B);
    uint8_t got[B];if(!rc)rc=disk_block(v,b,got);
    if(!rc&&memcmp(got,p,B))rc=verify?IFS_FS_CORRUPT:IFS_FS_IO_ERROR;
    return rc;
}
static unsigned data_slots(unsigned total)
{
    if(total<13633u)return 16u+36u*((total-1u)/4544u);
    if(total>=1048576u)return 2848u;
    if(total<36353u)return 160u+36u*((total-13633u)/4544u);
    if(total<131777u)return 308u+4u*((total-36353u)/4544u);
    if(total<262144u)return 648u+4u*((total-131777u)/4544u);
    return total==262144u?992u:1248u+4u*((total-261281u)/2272u);
}
static void generation(State *s)
{
    s->bank=(unsigned)((s->xid-1)&1);
    s->chunks=1+(s->end-1)/F_CHUNK;
    s->cibs=1+(s->chunks-1)/CIB_ENTRIES;
    s->ipmaps=1+(3*(s->chunks+s->cibs)-1)/F_CHUNK;
    unsigned start=F_DATA+data_slots(s->end);
    s->co=start+MAX_NODES*s->bank;s->ib=start+MAX_NODES*2;
    s->ip=s->ib+16*s->ipmaps;s->first=s->ip+3*(s->chunks+s->cibs);
    s->desc=1+2*s->bank;s->data=F_DATA+4*s->bank;
    s->pool=s->ip+(s->chunks+s->cibs)*s->bank;s->cib=s->pool+s->chunks;
}
/* Size the ring and CIB address array from the number of internal pool
 * bitmap blocks. Each array begins on an eight-byte boundary. */
static unsigned next_off(unsigned n){return (336u+10u*n+7u)&~7u;}
static unsigned address_off(unsigned n){return next_off(n)+32u*n;}
static unsigned max_cibs(void)
{
    unsigned c=1;
    for(;;c++){
        unsigned n=1+(3u*(c+1)*(CIB_ENTRIES+1)-1)/F_CHUNK;
        if(address_off(n)+8u*(c+1)>B)return c;
    }
}
static uint64_t largest_container(void)
{return (uint64_t)max_cibs()*CIB_ENTRIES*F_CHUNK*B;}
static int geometry_ok(uint64_t bytes)
{
    if(bytes%B||bytes>largest_container()||bytes<(uint64_t)B*F_DATA)return 0;
    unsigned total=(unsigned)(bytes/B);
    unsigned chunks=1+(total-1)/F_CHUNK,cibs=1+(chunks-1)/CIB_ENTRIES;
    unsigned maps=1+(3*(chunks+cibs)-1)/F_CHUNK;
    return total>F_DATA+data_slots(total)+MAX_NODES*2+16*maps+3*(chunks+cibs);
}
static uint64_t smallest_container(void)
{
    uint64_t n=F_DATA*B;
    while(!geometry_ok(n))n+=B;
    return n;
}
static unsigned capacity(const State *s)
{return MAX_NODES+8+s->chunks+s->cibs+s->ipmaps;}
static Image *new_image(const Volume *v)
{
    unsigned count=(unsigned)(v->h->volume_bytes/B);
    unsigned chunks=1+(count-1)/F_CHUNK,cibs=1+(chunks-1)/CIB_ENTRIES;
    unsigned maps=1+(3*(chunks+cibs)-1)/F_CHUNK;
    size_t n=MAX_NODES+8+chunks+cibs+maps;
    return reserve(v,sizeof(Image)+n*(B+sizeof(unsigned))+(size_t)(maps+chunks)*B);
}
static int put(Image *m,const State *s,unsigned at,const uint8_t *p,int object)
{
    if(m->n>=m->capacity||at>=s->end)return IFS_FS_NO_SPACE;
    uint8_t *d=m->bytes[m->n];memcpy(d,p,B);
    if(object){f64(d+16,s->xid);f64(d,fletcher64(d,B));}
    m->addr[m->n++]=at;
    return 0;
}
static int put_node(Image *m,const State *s,FormatNode *n,unsigned at)
{
    f32(n->raw+36,n->count);f16(n->raw+44,n->keys);
    f16(n->raw+46,B-40u-56u-n->toc-n->keys-n->values);
    uint8_t *footer=n->raw+B-40u;
    f32(footer+16,n->maxkey);f32(footer+20,n->maxval);
    if(!infiltratr_load_le16(n->raw+34))f64(footer+24,n->count);
    return put(m,s,at,n->raw,1);
}
/* Build a leaf first. On overflow, promote its lowest key into a new
 * level-one root. Non-root leaves have no B-tree information footer. */
typedef struct {
    Image *m;
    const State *s;
    unsigned subtype,storage,at,oid,leaves,keys;
} Tree;
static void start_leaf(Tree *t)
{
    node_begin(&t->m->leaf,t->oid,t->storage,t->subtype,t->storage?80:64,0,0);
    t->m->leaf.toc=512;f16(t->m->leaf.raw+42,512);
}
static void start_tree(Tree *t,Image *m,const State *s,unsigned subtype,unsigned offset)
{
    *t=(Tree){m,s,subtype,subtype==14?0:F_PHYS,s->co+offset,subtype==14?F_CAT:s->co+offset,0,0};
    node_begin(&m->root,t->oid,t->storage,subtype,t->storage?80:64,0,0);
    m->root.toc=256;f16(m->root.raw+42,256);start_leaf(t);
}
static int push_leaf(Tree *t)
{
    Image *m=t->m;
    FormatNode *r=&m->root,*l=&m->leaf;
    if(!l->count||t->leaves>=MAX_LEAVES||m->meta>=MAX_NODES)return IFS_FS_NO_SPACE;
    unsigned addr=t->s->co+m->meta++,oid=t->storage?addr:1030+t->leaves;
    uint8_t value[8],*d=l->raw;
    f64(value,oid);
    unsigned len=infiltratr_load_le16(d+58);
    int rc=node_add(r,d+56+l->toc,len,value,8);if(rc)return rc;
    if(l->maxkey>r->maxkey)r->maxkey=l->maxkey;
    if(l->maxval>r->maxval)r->maxval=l->maxval;
    for(unsigned j=B;j>(unsigned)B-l->values;j--)d[j-1]=d[j-41];
    memset(d+B-l->values-40,0,40);
    f64(d+8,oid);f32(d+24,t->storage|3u);f16(d+32,2);
    f32(d+36,l->count);f16(d+44,l->keys);
    f16(d+46,B-56u-l->toc-l->keys-l->values);
    t->leaves++;return put(m,t->s,addr,d,1);
}
static int insert(Tree *t,uint8_t *key,unsigned kl,uint8_t *val,unsigned vl)
{
    FormatNode *l=&t->m->leaf;
    int rc=node_add(l,key,kl,val,vl);
    if(rc){
        rc=push_leaf(t);if(rc)return rc;
        start_leaf(t);rc=node_add(l,key,kl,val,vl);
    }
    t->keys++;return rc;
}
static int finish_tree(Tree *t)
{
    if(!t->leaves)return put_node(t->m,t->s,&t->m->leaf,t->at);
    int rc=push_leaf(t);if(rc)return rc;
    FormatNode *r=&t->m->root;
    f16(r->raw+32,1);f16(r->raw+34,1);
    f64(r->raw+B-16,t->keys);f64(r->raw+B-8,t->leaves+1);
    return put_node(t->m,t->s,r,t->at);
}
