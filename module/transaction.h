/* SPDX-License-Identifier: GPL-3.0-or-later */
static int prepare(State *s,Image *m)
{
    memset(m,0,sizeof(*m));generation(s);
    m->capacity=capacity(s);
    m->addr=m->storage;
    m->bytes=(uint8_t (*)[B])(m->addr+m->capacity);
    m->maps=m->bytes+m->capacity;
    m->poolmap=(uint8_t *)(m->maps+s->chunks);
    memset(m->maps,0,(size_t)(s->chunks+s->ipmaps)*B);
    int rc=catalogue(s,m);if(rc)return rc;
    const unsigned total=s->end,chunks=s->chunks,co=s->co,ib=s->ib,ip=s->ip;
    const unsigned ipblocks=3u*(chunks+s->cibs),cib=s->cib,data_blocks=data_slots(total);
    unsigned volume_blocks=m->meta-3+m->live;
    for(unsigned b=0;b<s->first;b++){
        if(b>=F_DATA+data_blocks&&b<ib&&(b<co||b>=co+m->meta))continue;
        rc=claim(m,b);if(rc)return rc;
    }
    s->free=total-m->live;
    uint8_t raw[B],value[16],key[16],*poolmap=m->poolmap;
    FormatNode *node=&m->root;
#define WRITE(at,obj) do{rc=put(m,s,(at),raw,(obj));if(rc)return rc;}while(0)
#define NODE(at) do{rc=put_node(m,s,node,(at));if(rc)return rc;}while(0)
#define ADD(k,kl,v,vl) do{rc=node_add(node,(k),(kl),(v),(vl));if(rc)return rc;}while(0)
    fmt_object(raw,F_REAPER,F_EPH|17u,0u);
    f64(raw+32,1u);f32(raw+64,1u);f32(raw+108,F_BLOCK-112u);
    WRITE(s->data,1);
    node_begin(node,F_IPQ,F_EPH,9u,12u,16u,8u);NODE(s->data+2u);
    node_begin(node,F_MAINQ,F_EPH,9u,12u,16u,8u);NODE(s->data+3u);
    fmt_object(raw,F_SM,F_EPH|5u,0u);
    f32(raw+32,F_BLOCK);f32(raw+36,F_CHUNK);f32(raw+40,126u);f32(raw+44,507u);
    const unsigned maps=s->ipmaps,slots=16*maps,used_start=s->bank*maps;
    const unsigned index_off=336+8*maps,link_off=next_off(maps),addr=address_off(maps);
    if(addr+s->cibs*8>B)return IFS_FS_NO_SPACE;
    f64(raw+48,total);f64(raw+56,chunks);f32(raw+64,s->cibs);
    f64(raw+72,s->free);f32(raw+80,addr);f32(raw+128,addr+8*s->cibs);
    f32(raw+148,16u);f64(raw+152,ipblocks);f32(raw+160,maps);
    f32(raw+164,slots);f64(raw+168,ib);f64(raw+176,ip);
    unsigned iq=3u*(chunks+751u)/1127u-1u;
    unsigned fq=total<262144u?1u+(total-1u)/4544u:
                total<1048576u?116u+(total-261281u)/2272u:512u;
    if(fq==2)fq=3;
    f64(raw+208,F_IPQ);f16(raw+224,iq==2?3:iq);
    f64(raw+248,F_MAINQ);f16(raw+264,fq);
    f16(raw+320,s->bank?0u:maps);f16(raw+322,slots-1);f32(raw+324,336u);
    f32(raw+328,index_off);f32(raw+332,link_off);
    for(unsigned i=0;i<maps;i++){
        f64(raw+336+8*i,s->xid);f16(raw+index_off+2*i,used_start+i);
    }
    for(unsigned i=0;i<slots;i++){
        unsigned next=i+1;
        if(next==used_start)next+=maps;
        if((i>=used_start&&i<used_start+maps)||next==slots)next=0xffffu;
        f16(raw+link_off+2*i,next);
    }
    for(unsigned j=0;j<s->cibs;j++)f64(raw+addr+8*j,cib+j);
    WRITE(s->data+1u,1);
    for(unsigned j=0;j<s->cibs;j++){
        unsigned first=j*CIB_ENTRIES,n=chunks-first;
        if(n>CIB_ENTRIES)n=CIB_ENTRIES;
        fmt_object(raw,cib+j,F_PHYS|7u,0u);f32(raw+32,j);f32(raw+36,n);
        unsigned offset=cib+j-ip;
        poolmap[offset/8]|=(uint8_t)(1u<<(offset%8));
        for(unsigned k=0;k<n;k++){
            unsigned i=first+k;
            uint8_t *c=raw+40u+32u*k;
            unsigned count=total-i*F_CHUNK,used=0;
            if(count>F_CHUNK)count=F_CHUNK;
            for(unsigned l=0;l<(count+7)/8;l++){
                unsigned x=m->maps[i][l];
                while(x){x&=x-1;++used;}
            }
            f64(c,s->xid);f64(c+8,(uint64_t)i*F_CHUNK);f32(c+16,count);f32(c+20,count-used);
            if(used){
                unsigned at=s->pool+i;
                f64(c+24,at);poolmap[(at-ip)/8]|=(uint8_t)(1u<<((at-ip)%8));
                rc=put(m,s,at,m->maps[i],0);if(rc)return rc;
            }
        }
        WRITE(cib+j,1);
    }
    for(unsigned j=0;j<maps;j++){
        rc=put(m,s,ib+used_start+j,poolmap+j*B,0);if(rc)return rc;
    }
    /* Both object maps, including their fixed-size B-tree root records. */
    for(unsigned i=0;i<2u;++i) {
        uint32_t omap=i?co+3u:co,tree=omap+1u;
        fmt_object(raw,omap,F_PHYS|11u,0u);f32(raw+32,i?0u:1u);
        f32(raw+40,F_PHYS|2u);f32(raw+44,F_PHYS|2u);f64(raw+48,tree);
        WRITE(omap,1);
        node_begin(node,tree,F_PHYS,11u,16u,16u,16u);
        memset(key,0,sizeof(key));memset(value,0,sizeof(value));
        f64(key,i?F_CAT:F_VOL);f64(key+8,s->xid);
        f32(value+4,F_BLOCK);f64(value+8,i?co+5u:co+2u);
        ADD(key,16u,value,16u);
        if(i)for(unsigned j=0;j<m->leaves;j++){
            f64(key,1030u+j);f64(value+8,co+8u+j);ADD(key,16u,value,16u);
        }
        NODE(tree);
    }
    node_begin(node,co+7u,F_PHYS,16u,80u,0u,0u);NODE(co+7u);
    fmt_object(raw,F_VOL,13u,0u);memcpy(raw+32,"APSB",4u);
    /* No optional hardlink-map feature: this profile matches the
     * current reader's supported feature mask. */
    f64(raw+88,volume_blocks);f16(raw+96,5u);f32(raw+104,6u);
    f16(raw+112,1u);f32(raw+116,2u);f32(raw+120,F_PHYS|2u);
    f32(raw+124,F_PHYS|2u);f64(raw+128,co+3u);f64(raw+136,F_CAT);
    f64(raw+144,co+6u);f64(raw+152,co+7u);f64(raw+176,s->next);f64(raw+184,m->owners-m->dirs);
    f64(raw+192,m->dirs);
    memcpy(raw+240,s->uuid+16,16u);f64(raw+264,1u);
    memcpy(raw+272,"InfiltratorOS APFS",18u);f64(raw+304,s->created);f64(raw+312,1u);
    memcpy(raw+704,s->label,128);f32(raw+960,3u);WRITE(co+2u,1);

    /* The checkpoint map records all four ephemeral objects, not only
     * the space manager. A single transaction establishes the container. */
    fmt_object(raw,s->desc,F_PHYS|12u,0u);f32(raw+32,1u);f32(raw+36,4u);
    const uint32_t types[]={17u,5u,2u,2u};
    const uint32_t oids[]={F_REAPER,F_SM,F_IPQ,F_MAINQ};
    for(unsigned i=0;i<4u;++i) {
        uint8_t *m=raw+40u+40u*i;
        f32(m,F_EPH|types[i]);f32(m+4,i>=2u?9u:0u);f32(m+8,F_BLOCK);
        f64(m+24,oids[i]);f64(m+32,s->data+i);
    }
    WRITE(s->desc,1);
    fmt_object(raw,1u,F_EPH|1u,0u);memcpy(raw+32,"NXSB",4u);
    f32(raw+36,F_BLOCK);f64(raw+40,total);f64(raw+64,2u);
    memcpy(raw+72,s->uuid,16u);f64(raw+88,1124u);f64(raw+96,s->xid+1);
    f32(raw+104,F_DESC);f32(raw+108,data_blocks);f64(raw+112,1u);f64(raw+120,F_DATA);
    f32(raw+128,s->desc+1);f32(raw+132,s->data-F_DATA+4);
    f32(raw+136,s->desc-1);f32(raw+144,s->data-F_DATA);f32(raw+140,2u);f32(raw+148,4u);
    f64(raw+152,F_SM);f64(raw+160,co);f64(raw+168,F_REAPER);
    unsigned maxvols=1+(total-1)/131072u;
    f32(raw+180,maxvols>100?100:maxvols);f64(raw+184,F_VOL);
    f64(raw+1312,((uint64_t)(total<F_CHUNK?fq:8)<<32)|UINT64_C(0x40001));
    f64(raw+16,s->xid);f64(raw,fletcher64(raw,B));memcpy(m->nx,raw,B);
#undef WRITE
#undef NODE
#undef ADD
    return 0;
}
static int transfer(const Volume *v,const State *s,const Image *m,int verify)
{
    int rc=0;
    if(!verify)rc=barrier(v);
    for(unsigned i=0;!rc&&i<m->n;i++)rc=page_io(v,m->addr[i],m->bytes[i],verify);
    if(!rc&&!verify)rc=barrier(v);
    if(!rc)rc=page_io(v,s->desc+1,m->nx,verify);
    if(!rc&&!verify)rc=barrier(v);
    if(!rc&&!verify)rc=page_io(v,0,m->nx,0);
    if(!rc&&!verify)rc=barrier(v);
    return rc;
}
