/* SPDX-License-Identifier: GPL-3.0-or-later */
static int compare_name(const File *a,const File *b)
{
    unsigned n=a->len<b->len?a->len:b->len;
    int d=memcmp(a->name,b->name,n);
    return d?d:(int)a->len-(int)b->len;
}
static int entries(const State *s,Tree *tree)
{
    const File *prev=NULL;
    for(unsigned i=0;i<tree->m->owners;i++){
        const File *next=NULL;
        for(unsigned j=0;j<FILES;j++){
            const File *f=s->file+j;
            if(!f->len||(prev&&compare_name(f,prev)<=0))continue;
            if(!next||compare_name(f,next)<0)next=f;
        }
        if(!next)return IFS_FS_CORRUPT;
        uint8_t k[80]={0},v[18]={0};
        f64(k,(UINT64_C(9)<<60)|2u);f16(k+8,next->len+1);memcpy(k+10,next->name,next->len);
        f64(v,next->oid);f64(v+8,next->stamp);f16(v+16,8);
        int rc=insert(tree,k,next->len+11,v,18);if(rc)return rc;
        prev=next;
    }
    return 0;
}
static int claim(Image *m,unsigned b)
{
    uint8_t *a=m->maps[b/F_CHUNK]+(b%F_CHUNK)/8;
    unsigned bit=1u<<(b%8);
    if(*a&bit)return IFS_FS_CORRUPT;
    *a|=(uint8_t)bit;m->live++;return 0;
}
static int catalogue(const State *s,Image *m)
{
    int rc;
    Tree tree;
    uint8_t key[80],value[224];
    m->meta=8;
    for(unsigned i=0;i<FILES;i++){
        const File *f=s->file+i;
        if(!f->len)continue;
        if(f->len>NAME_LIMIT||f->count>RUNS||f->oid<16||f->oid>=s->next||
           f->size>MAX_DATA*B)return IFS_FS_CORRUPT;
        m->owners++;
    }
#define ADD(k,kl,v,vl) do{rc=insert(&tree,(k),(kl),(v),(vl));if(rc)return rc;}while(0)
    start_tree(&tree,m,s,14,5);
    const char *names[]={"private-dir","root"};
    const uint32_t inodes[]={3u,2u};
    for(unsigned i=0;i<2u;++i) {
        const uint16_t len=(uint16_t)(strlen(names[i])+1u);
        memset(key,0,sizeof(key));memset(value,0,sizeof(value));
        f64(key,(UINT64_C(9)<<60)|1u);f16(key+8,len);
        memcpy(key+10,names[i],len);f64(value,inodes[i]);f64(value+8,s->created);
        f16(value+16,4u);ADD(key,10u+len,value,18u);
    }
    for(unsigned i=0;i<2u;++i) {
        const char *name=names[1u-i];const uint16_t len=(uint16_t)(strlen(name)+1u);
        const uint16_t padded=(uint16_t)((len+7u)&~7u);
        memset(key,0,sizeof(key));memset(value,0,sizeof(value));
        f64(key,(UINT64_C(3)<<60)|(2u+i));f64(value,1u);f64(value+8,2u+i);
        for(unsigned t=0;t<4u;++t)f64(value+16u+8u*t,s->created);
        if(!i)f32(value+56,m->owners);
        f64(value+48,0x8000u);f16(value+80,0040755u);
        f16(value+92,1u);f16(value+94,padded);
        value[96]=4u;value[97]=2u;f16(value+98,len);memcpy(value+100,name,len);
        ADD(key,8u,value,100u+padded);
        if(i==0){rc=entries(s,&tree);if(rc)return rc;}
    }
    unsigned last=3;
    for(unsigned i=0;i<m->owners;i++){
        const File *f=NULL;
        for(unsigned j=0;j<FILES;j++){
            const File *a=s->file+j;
            if(a->len&&a->oid>last&&(!f||a->oid<f->oid))f=a;
        }
        if(!f)return IFS_FS_CORRUPT;
        last=f->oid;
        memset(key,0,sizeof(key));memset(value,0,sizeof(value));
        f64(key,(UINT64_C(3)<<60)|last);
        f64(value,2);f64(value+8,last);
        for(unsigned k=0;k<4;k++)f64(value+16+8*k,f->stamp);
        f64(value+48,0x8000);f32(value+56,1);f16(value+80,0100644);
        unsigned padded=(f->len+8)&~7u;
        f16(value+92,2);f16(value+94,padded+40);
        value[96]=4;value[97]=2;f16(value+98,f->len+1);
        value[100]=8;value[101]=32;f16(value+102,40);
        memcpy(value+104,f->name,f->len);
        f64(value+104+padded,f->size);f64(value+112+padded,(uint64_t)blocks(f->size)*B);
        ADD(key,8,value,144+padded);
        f64(key,(UINT64_C(6)<<60)|last);f32(value,1);
        ADD(key,8,value,4);
        f64(key,(UINT64_C(8)<<60)|last);
        unsigned at=0;
        for(unsigned j=0;j<f->count;j++){
            Run r=f->run[j];
            if(!r.n||r.at<s->first||r.at>=s->end||r.n>s->end-r.at||
               r.n>blocks(f->size)-at)return IFS_FS_CORRUPT;
            for(unsigned k=0;k<r.n;k++){rc=claim(m,r.at+k);if(rc)return rc;}
            f64(key+8,(uint64_t)at*B);f64(value,(uint64_t)r.n*B);
            f64(value+8,r.at);f64(value+16,0);ADD(key,16,value,24);
            at+=r.n;
        }
        if(at!=blocks(f->size))return IFS_FS_CORRUPT;
    }
    rc=finish_tree(&tree);if(rc)return rc;
    m->leaves=tree.leaves;
    start_tree(&tree,m,s,15,6);
    last=0;
    for(;;){
        unsigned pos=s->end,n=0,owner=0;
        for(unsigned i=0;i<FILES;i++){
            const File *f=s->file+i;
            for(unsigned j=0;j<f->count;j++){
                Run r=f->run[j];
                if(r.at>last&&r.at<pos){pos=r.at;n=r.n;owner=f->oid;}
            }
        }
        if(!n)break;
        last=pos;
        f64(key,(UINT64_C(2)<<60)|pos);f64(value,(UINT64_C(1)<<60)|n);
        f64(value+8,owner);f32(value+16,1);ADD(key,8,value,20);
    }
#undef ADD
    return finish_tree(&tree);
}
