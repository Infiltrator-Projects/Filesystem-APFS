/* SPDX-License-Identifier: GPL-3.0-or-later
 * APFS hashed directory keys. Compare the normalized scalars as well as
 * checking the truncated CRC32C. Colliding keys need not name one file.
 */
typedef struct {uint32_t cp;uint16_t plain,fold;uint8_t order;} UnicodeEntry;
#include "apfs_unicode_data.h"

static const UnicodeEntry *unicode_entry(uint32_t cp)
{
    size_t lo=0,hi=sizeof(unicode_map)/sizeof(*unicode_map);
    while(lo<hi){
        size_t m=lo+(hi-lo)/2;
        if(unicode_map[m].cp==cp)return unicode_map+m;
        if(unicode_map[m].cp<cp)lo=m+1;else hi=m;
    }
    return NULL;
}
static uint8_t combining_class(uint32_t cp)
{
    const UnicodeEntry *e=unicode_entry(cp);
    return e?e->order:0;
}
static int next_scalar(const uint8_t **p,const uint8_t *end,uint32_t *value)
{
    uint32_t v=*(*p)++;
    unsigned n;
    if(v<128u){*value=v;return v!=0;}
    if(v<194u||v>244u)return 0;
    if(v<224u){n=1;v&=31u;}
    else if(v<240u){n=2;v&=15u;}
    else{n=3;v&=7u;}
    if((size_t)(end-*p)<n)return 0;
    for(unsigned i=0;i<n;i++){
        unsigned c=*(*p)++;
        if((c&192u)!=128u)return 0;
        v=(v<<6)|(c&63u);
    }
    if((n==2&&v<2048u)||(n==3&&v<65536u)||
       (v>=0xd800u&&v<=0xdfffu)||v>0x10ffffu)return 0;
    *value=v;return 1;
}
/* The generator verifies at most four scalars per input scalar. */
static int normalized_name(const uint8_t *name,size_t len,int fold,uint32_t *out,size_t *used)
{
    const uint8_t *end=name+len;
    size_t count=0;
    while(name<end){
        uint32_t cp,hangul[3];
        if(!next_scalar(&name,end,&cp))return 0;
        const uint32_t *values=&cp;
        unsigned n=1;
        if(cp>=0xac00u&&cp<=0xd7a3u){
            uint32_t syllable=cp-0xac00u;
            hangul[0]=0x1100u+syllable/588u;
            hangul[1]=0x1161u+syllable/28u%21u;
            hangul[2]=0x11a7u+syllable%28u;
            n=syllable%28u?3u:2u;values=hangul;
        }else{
            const UnicodeEntry *e=unicode_entry(cp);
            unsigned at=e?(fold?e->fold:e->plain):0;
            if(at){n=unicode_values[at];values=unicode_values+at+1;}
        }
        for(unsigned j=0;j<n;j++){
            unsigned order=combining_class(values[j]);
            size_t pos=count++;
            while(order&&pos&&combining_class(out[pos-1])>order){
                out[pos]=out[pos-1];--pos;
            }
            out[pos]=values[j];
        }
    }
    *used=count;
    return 1;
}
static uint32_t directory_hash(const uint32_t *text,size_t n)
{
    uint32_t crc=UINT32_MAX;
    for(size_t i=0;i<n;i++){
        crc^=text[i];
        for(unsigned k=0;k<32;k++)
            crc=(crc>>1)^((0u-(crc&1u))&UINT32_C(0x82f63b78));
    }
    return crc<<10;
}
