/* SPDX-License-Identifier: GPL-3.0-or-later
 * Native classic HFS transaction engine. All catalogue records, both
 * forks and extent-overflow records are owned here, never by a caller.
 * Repack native 512-byte B-trees at arbitrary depth; extend their
 * allocation forks through the same native allocator used by files.
 */
typedef struct {uint8_t raw[144];uint32_t len,offset;} HxRec;
typedef struct {HxRec *r;uint32_t n,cap;} HxRecords;
typedef struct {HfsExtentV2 *e;uint32_t n,cap,blocks;} HxFork;
typedef struct HxPatch {struct HxPatch *prev,*next,*hash;uint64_t at;uint8_t bytes[];} HxPatch;
typedef struct {uint8_t bytes[512];uint32_t first;} HxNode;
typedef struct {HxNode *nodes;uint32_t n,cap,root,first,last,depth;} HxTree;
typedef struct {
    HfsMount *v;uint32_t unit,blocks,mapbytes,sector;
    uint64_t errors;int repair_mode;
    uint64_t base,mapat,alt;
    uint8_t mdb[512],oldmdb[512],oldalt[512],*map,*owned;
    HxRecords cat,ext;
    HxFork cf,ef;
    HxPatch *head,*tail,*hash[257];
} Hx;
static void *hx_alloc(Hx *x,size_t n){return x->v->host.allocate(x->v->host.context,n);}
static void hx_free(Hx *x,void *p){if(p)x->v->host.release(x->v->host.context,p);}
static int hx_read(Hx *x,uint64_t at,void *p,uint32_t n)
{return ifs_fs_host_read_bytes_v2(&x->v->host,at,p,n);}
static int hx_write(Hx *x,uint64_t at,const void *p,uint32_t n)
{return ifs_fs_host_write_bytes_v2(&x->v->host,at,p,n);}
static int hx_cancel(Hx *x){return x->v->host.cancelled&&x->v->host.cancelled(x->v->host.context);}
static int hx_reserve(Hx *x,void **p,uint32_t *cap,uint32_t n,size_t width)
{
    if(n<=*cap)return IFS_FS_OK;
    uint32_t k=*cap?*cap:16u;
    while(k<n){if(k>UINT32_MAX/2u){k=n;break;}k*=2u;}
    if(k>SIZE_MAX/width)return IFS_FS_NO_MEMORY;
    void *a=hx_alloc(x,(size_t)k*width);if(!a)return IFS_FS_NO_MEMORY;
    if(*p)memcpy(a,*p,(size_t)*cap*width);
    hx_free(x,*p);*p=a;*cap=k;return IFS_FS_OK;
}
static uint32_t hx_key(const HxRec *r){return (r->raw[0]+2u)&~1u;}
static uint8_t *hx_value(HxRec *r){return r->raw+hx_key(r);}
static int hx_compare(const HxRec *a,const HxRec *b,int cat)
{
    uint32_t ai=be32(a->raw+2),bi=be32(b->raw+2);
    if(ai!=bi)return ai<bi?-1:1;
    if(cat)return hfs_name_compare(a->raw+7,a->raw[6],b->raw+7,b->raw[6]);
    if(a->raw[1]!=b->raw[1])return a->raw[1]<b->raw[1]?-1:1;
    uint32_t ab=be16(a->raw+6),bb=be16(b->raw+6);
    return ab<bb?-1:ab>bb?1:0;
}
static int hx_insert(Hx *x,HxRecords *v,const HxRec *r,int cat)
{
    uint32_t lo=0,hi=v->n;
    while(lo<hi){uint32_t mid=lo+(hi-lo)/2;int c=hx_compare(&v->r[mid],r,cat);
        if(!c)return IFS_FS_EXISTS;
        if(c<0)lo=mid+1;else hi=mid;}
    int rc=hx_reserve(x,(void**)&v->r,&v->cap,v->n+1,sizeof(*v->r));if(rc)return rc;
    memmove(v->r+lo+1,v->r+lo,(size_t)(v->n-lo)*sizeof(*v->r));
    v->r[lo]=*r;++v->n;return IFS_FS_OK;
}
static void hx_delete(HxRecords *v,uint32_t i)
{memmove(v->r+i,v->r+i+1,(size_t)(v->n-i-1)*sizeof(*v->r));--v->n;}
static int hx_bit(uint8_t *p,uint32_t n){return used_block(p,n);}
static void hx_set(uint8_t *p,uint32_t n,int value)
{uint8_t mask=(uint8_t)(0x80u>>(n&7u));if(value)p[n/8]|=mask;else p[n/8]&=(uint8_t)~mask;}
static void hx_fork_free(Hx *x,HxFork *f){hx_free(x,f->e);memset(f,0,sizeof(*f));}
static int hx_getfork(Hx *x,uint32_t id,uint8_t kind,const uint8_t *raw,uint32_t phys,HxFork *f)
{
    HfsExtentV2 inline_ext[3];
    for(unsigned i=0;i<3;++i)inline_ext[i]=(HfsExtentV2){be16(raw+4*i),be16(raw+4*i+2)};
    int rc=x->repair_mode?hfs_fork_collect_repair_v2(&x->v->catalog,id,kind,inline_ext,phys,&f->e,&f->n):hfs_fork_collect_v2(&x->v->catalog,id,kind,inline_ext,phys,&f->e,&f->n);
    if(rc)return rc;
    f->blocks=(uint32_t)(((uint64_t)phys+x->unit-1u)/x->unit);
    f->cap=f->blocks;
    return IFS_FS_OK;
}
static int hx_claim(Hx *x,HxFork *f)
{
    for(uint32_t i=0;i<f->n;++i)for(uint32_t b=f->e[i].block_start;b<f->e[i].block_start+f->e[i].block_count;++b){
        if(b>=x->blocks||hx_bit(x->owned,b))return IFS_FS_CORRUPT;
        hx_set(x->owned,b,1);
    }
    return IFS_FS_OK;
}
static int hx_block(HxFork *f,uint32_t logical,uint32_t *out)
{
    for(uint32_t i=0;i<f->n;++i){
        if(logical<f->e[i].block_count){*out=f->e[i].block_start+logical;return IFS_FS_OK;}
        logical-=f->e[i].block_count;
    }
    return IFS_FS_CORRUPT;
}
static int hx_fread(Hx *x,HxFork *f,uint64_t pos,void *buf,uint32_t n)
{
    uint8_t *p=buf;
    while(n){uint32_t z,off=(uint32_t)(pos%x->unit),take=x->unit-off;if(take>n)take=n;
        int rc=hx_block(f,(uint32_t)(pos/x->unit),&z);if(rc)return rc;
        rc=hx_read(x,x->base+(uint64_t)z*x->unit+off,p,take);if(rc)return rc;
        pos+=take;p+=take;n-=take;}
    return IFS_FS_OK;
}
static int hx_stage(Hx *x,uint64_t pos,const void *data,uint32_t n)
{
    const uint8_t *p=data;const uint32_t bs=x->sector;
    while(n){
        uint64_t at=pos-pos%bs;uint32_t off=(uint32_t)(pos-at),take=bs-off;if(take>n)take=n;
        unsigned bucket=(unsigned)((at/bs)%257u);
        HxPatch *q=x->hash[bucket];
        for(;q&&q->at!=at;q=q->hash){}
        if(!q){
            q=hx_alloc(x,sizeof(*q)+2u*(size_t)bs);if(!q)return IFS_FS_NO_MEMORY;
            int rc=hx_read(x,at,q->bytes,bs);if(rc){hx_free(x,q);return rc;}
            memcpy(q->bytes+bs,q->bytes,bs);q->at=at;q->prev=x->tail;q->next=NULL;
            q->hash=x->hash[bucket];x->hash[bucket]=q;
            if(x->tail)x->tail->next=q;else x->head=q;x->tail=q;
        }
        if(p){memcpy(q->bytes+bs+off,p,take);p+=take;}
        else memset(q->bytes+bs+off,0,take);
        pos+=take;n-=take;
    }
    return IFS_FS_OK;
}
static int hx_fstage(Hx *x,HxFork *f,uint64_t pos,const void *data,uint32_t n)
{
    const uint8_t *p=data;
    while(n){
        uint32_t z,off=(uint32_t)(pos%x->unit),take=x->unit-off;if(take>n)take=n;
        int rc=hx_block(f,(uint32_t)(pos/x->unit),&z);if(rc)return rc;
        rc=hx_stage(x,x->base+(uint64_t)z*x->unit+off,p,take);if(rc)return rc;
        if(p)p+=take;
        pos+=take;n-=take;
    }
    return IFS_FS_OK;
}
static int hx_resize_fork(Hx *x,HxFork *f,uint32_t wanted,unsigned max_extents,int initialize)
{
    if(wanted>x->blocks||(uint64_t)wanted*x->unit>UINT32_MAX)return IFS_FS_NO_SPACE;
    while(f->blocks>wanted){
        HfsExtentV2 *last=&f->e[f->n-1];
        uint32_t take=f->blocks-wanted;if(take>last->block_count)take=last->block_count;
        for(uint32_t j=0;j<take;++j)hx_set(x->map,last->block_start+last->block_count-1-j,0);
        last->block_count-=take;f->blocks-=take;if(!last->block_count)--f->n;
    }
    while(f->blocks<wanted){
        if(hx_cancel(x))return IFS_FS_BUSY;
        uint32_t b=x->blocks;
        if(f->n){uint32_t end=f->e[f->n-1].block_start+f->e[f->n-1].block_count;
            if(end<x->blocks&&!hx_bit(x->map,end))b=end;}
        if(b==x->blocks){if(f->n>=max_extents)return IFS_FS_NO_SPACE;
            uint32_t start=be16(x->mdb+16);if(start>=x->blocks)start=0;
            for(uint32_t k=0;k<x->blocks;++k){uint32_t z=(start+k)%x->blocks;
                if(!hx_bit(x->map,z)){b=z;break;}}
            if(b==x->blocks)return IFS_FS_NO_SPACE;
        }
        if(f->n&&f->e[f->n-1].block_start+f->e[f->n-1].block_count==b)
            ++f->e[f->n-1].block_count;
        else{int rc=hx_reserve(x,(void**)&f->e,&f->cap,f->n+1,sizeof(*f->e));if(rc)return rc;
            f->e[f->n++]=(HfsExtentV2){b,1};}
        hx_set(x->map,b,1);++f->blocks;store16(x->mdb+16,(b+1)%x->blocks);
        if(initialize){int rc=hx_stage(x,x->base+(uint64_t)b*x->unit,NULL,x->unit);if(rc)return rc;}
    }
    return IFS_FS_OK;
}
static int hx_putfork(Hx *x,uint32_t id,uint8_t kind,uint8_t *raw,HxFork *f)
{
    memset(raw,0,12);
    for(uint32_t i=0;i<x->ext.n;){
        uint8_t *p=x->ext.r[i].raw;
        if(p[1]==kind&&be32(p+2)==id)hx_delete(&x->ext,i);else ++i;
    }
    uint32_t logical=0;
    for(uint32_t i=0;i<f->n;){
        HxRec rec={0};uint8_t *d=raw;
        if(i){rec.raw[0]=7;rec.raw[1]=kind;store32(rec.raw+2,id);store16(rec.raw+6,logical);
            rec.len=20;d=rec.raw+8;}
        unsigned k=0;
        for(;k<3&&i<f->n;++k,++i){
            store16(d+4*k,f->e[i].block_start);store16(d+4*k+2,f->e[i].block_count);
            logical+=f->e[i].block_count;}
        if(d!=raw){int rc=hx_insert(x,&x->ext,&rec,0);if(rc)return rc;}
    }
    return logical==f->blocks?IFS_FS_OK:IFS_FS_CORRUPT;
}
static int hx_loadtree(Hx *x,HxFork *f,HxRecords *records,int cat,uint32_t logical)
{
    uint8_t node[512];int rc=hx_fread(x,f,0,node,512);if(rc)return rc;
    uint32_t nodes=be32(node+36),cur=be32(node+24),prev=0,expected=be32(node+20);
    if(node[8]!=1||be16(node+32)!=512||!nodes||(uint64_t)nodes*512>logical||(cur&&cur>=nodes))return IFS_FS_CORRUPT;
    for(uint32_t seen=0;cur;++seen){
        if(hx_cancel(x))return IFS_FS_BUSY;
        if(seen>=nodes||cur>=nodes)return IFS_FS_CORRUPT;
        rc=hx_fread(x,f,(uint64_t)cur*512,node,512);if(rc)return rc;
        uint32_t n=be16(node+10);
        if(node[8]!=0xff||node[9]!=1||be32(node+4)!=prev||!n||n>248)return IFS_FS_CORRUPT;
        for(uint32_t j=0;j<n;++j){
            uint32_t a=be16(node+510-2*j),b=be16(node+508-2*j);
            HxRec r={0};
            if(a<14||b<=a||b>512-2*(n+1)||b-a>sizeof(r.raw)||b-a<8)return IFS_FS_CORRUPT;
            r.len=b-a;r.offset=cur*512u+a+((node[a]+2u)&~1u);memcpy(r.raw,node+a,r.len);
            uint32_t key=hx_key(&r);
            if(key>=r.len)return IFS_FS_CORRUPT;
            if(cat){
                unsigned name=r.raw[6],minimum=6u+name,type=r.raw[key];
                if(name>31||r.raw[0]<minimum||r.raw[0]>minimum+1u)return IFS_FS_CORRUPT;
                if((type==1&&r.len-key!=70)||(type==2&&r.len-key!=102)||
                   ((type==3||type==4)&&(r.len-key!=46||name))||type<1||type>4)return IFS_FS_CORRUPT;
            }else if(r.raw[0]!=7||r.len!=20)return IFS_FS_CORRUPT;
            if(records->n&&hx_compare(&records->r[records->n-1],&r,cat)>=0)return IFS_FS_CORRUPT;
            rc=hx_reserve(x,(void**)&records->r,&records->cap,records->n+1,sizeof(*records->r));if(rc)return rc;
            records->r[records->n++]=r;
        }
        prev=cur;cur=be32(node);
    }
    return records->n==expected?IFS_FS_OK:IFS_FS_CORRUPT;
}
static int hx_file_fork(Hx *x,uint8_t *d,unsigned resource,HxFork *f)
{
    unsigned p=resource?40u:30u,l=resource?36u:26u,e=resource?86u:74u;
    if(be32(d+p)<be32(d+l)||be32(d+p)%x->unit)return IFS_FS_CORRUPT;
    return hx_getfork(x,be32(d+20),resource?255u:0u,d+e,be32(d+p),f);
}
static uint32_t hx_id(HxRec *r){uint8_t *d=hx_value(r);return d[0]==1?be32(d+6):d[0]==2?be32(d+20):0;}
static HxRec *hx_byid(Hx *x,uint32_t id)
{
    for(uint32_t i=0;i<x->cat.n;++i)if(hx_id(&x->cat.r[i])==id)return &x->cat.r[i];
    return NULL;
}
static int hx_load(Hx *x,HfsMount *slot)
{
    x->v=slot;HfsCatalogueV2 *v=&slot->catalog;
    x->unit=v->allocation_bytes;x->blocks=v->allocation_blocks;x->mapbytes=v->bitmap_bytes;
    x->sector=slot->host.logical_sector_bytes;x->base=v->allocation_start;
    x->alt=slot->host.volume_bytes-1024;
    int rc=hx_read(x,1024,x->oldmdb,512);if(rc)return rc;
    memcpy(x->mdb,x->oldmdb,512);
    x->mapat=(uint64_t)be16(x->mdb+14)*512;
    rc=hx_read(x,x->alt,x->oldalt,512);if(rc)return rc;
    x->map=hx_alloc(x,x->mapbytes);x->owned=hx_alloc(x,x->mapbytes);
    if(!x->map||!x->owned)return IFS_FS_NO_MEMORY;
    memcpy(x->map,v->allocation_bitmap,x->mapbytes);memset(x->owned,0,x->mapbytes);
    rc=hx_getfork(x,3,0,x->mdb+134,be32(x->mdb+130),&x->ef);if(rc)return rc;
    rc=hx_getfork(x,4,0,x->mdb+150,be32(x->mdb+146),&x->cf);if(rc)return rc;
    rc=hx_claim(x,&x->ef);if(!rc)rc=hx_claim(x,&x->cf);if(rc)return rc;
    rc=hx_loadtree(x,&x->ef,&x->ext,0,be32(x->mdb+130));if(rc)return rc;
    rc=hx_loadtree(x,&x->cf,&x->cat,1,be32(x->mdb+146));if(rc)return rc;
    for(uint32_t i=0;i<x->cat.n;++i){
        uint8_t *d=hx_value(&x->cat.r[i]);if(d[0]!=2)continue;
        for(unsigned resource=0;resource<2;++resource){
            HxFork f={0};rc=hx_file_fork(x,d,resource,&f);
            if(!rc)rc=hx_claim(x,&f);
            hx_fork_free(x,&f);if(rc)return rc;
        }
    }
    /* Every non-bad-block overflow record must belong to an existing
     * fork and follow its inline record at an exact native FABN. */
    for(uint32_t i=0;i<x->ext.n;++i){
        uint8_t *r=x->ext.r[i].raw;uint32_t id=be32(r+2),kind=r[1],logical=be16(r+6);
        if(id==5)continue;
        const uint8_t *in;uint32_t physical;
        if(id==4&&kind==0){in=x->mdb+150;physical=be32(x->mdb+146);}
        else{HxRec *o=hx_byid(x,id);if(!o||hx_value(o)[0]!=2||(kind!=0&&kind!=255))return IFS_FS_CORRUPT;
            uint8_t *d=hx_value(o);in=d+(kind?86:74);physical=be32(d+(kind?40:30));}
        uint32_t fabn=0;for(unsigned k=0;k<3;++k)fabn+=be16(in+4*k+2);
        uint64_t needed=((uint64_t)physical+x->unit-1)/x->unit;
        if(i){uint8_t *prev=x->ext.r[i-1].raw;if(be32(prev+2)==id&&prev[1]==kind){fabn=be16(prev+6);for(unsigned k=0;k<3;++k)fabn+=be16(prev+10+4*k);}}
        if(logical!=fabn||logical>=needed)return IFS_FS_CORRUPT;
    }
    /* CNID 5 records reserve known bad allocation blocks. They are not
     * ordinary file forks and must never become free allocator space. */
    for(uint32_t i=0;i<x->ext.n;++i){
        uint8_t *d=x->ext.r[i].raw;
        if(be32(d+2)!=5)continue;
        for(unsigned k=0;k<3;++k){
            uint32_t z=be16(d+8+4*k),n=be16(d+10+4*k);
            if(z>x->blocks||n>x->blocks-z)return IFS_FS_CORRUPT;
            for(uint32_t j=0;j<n;++j){if(hx_bit(x->owned,z+j))return IFS_FS_CORRUPT;hx_set(x->owned,z+j,1);}
        }
    }
    for(uint32_t b=0;b<x->blocks;++b){
        if(hx_bit(x->map,b)==hx_bit(x->owned,b))continue;
        ++x->errors;
        if(!x->repair_mode)return IFS_FS_CORRUPT;
        hx_set(x->map,b,hx_bit(x->owned,b)); /* uniquely reconstructed native ownership */
    }
    uint32_t free=0;for(uint32_t b=0;b<x->blocks;++b)if(!hx_bit(x->map,b))++free;
    if(free!=be16(x->mdb+34)){++x->errors;if(!x->repair_mode)return IFS_FS_CORRUPT;}
    HxRec *root=hx_byid(x,2);if(!root||hx_value(root)[0]!=1)return IFS_FS_CORRUPT;
    return IFS_FS_OK;
}
static void hx_dispose(Hx *x)
{
    hx_free(x,x->map);hx_free(x,x->owned);hx_free(x,x->cat.r);hx_free(x,x->ext.r);
    hx_fork_free(x,&x->cf);hx_fork_free(x,&x->ef);
    while(x->head){HxPatch *p=x->head;x->head=p->next;hx_free(x,p);}
}
static int hx_node(Hx *x,HxTree *tree,uint32_t first,uint32_t *number)
{
    int rc=hx_reserve(x,(void**)&tree->nodes,&tree->cap,tree->n+1,sizeof(*tree->nodes));if(rc)return rc;
    *number=tree->n++;HxNode *n=&tree->nodes[*number];memset(n,0,sizeof(*n));n->first=first;return IFS_FS_OK;
}
static int hx_pack(Hx *x,HxRecords *records,HxTree *tree,int cat)
{
    uint32_t num;int rc=hx_node(x,tree,0,&num);if(rc)return rc;
    if(!records->n)return IFS_FS_OK;
    uint32_t i=0,previous=0;
    tree->first=1;
    while(i<records->n){
        rc=hx_node(x,tree,i,&num);if(rc)return rc;
        uint8_t *p=tree->nodes[num].bytes;
        if(previous)store32(tree->nodes[previous].bytes,num);
        store32(p+4,previous);p[8]=0xff;p[9]=1;
        uint32_t at=14,n=0;
        while(i<records->n){
            HxRec *r=&records->r[i];rc=append_record(p,&at,n,r->raw,r->len);
            if(rc==IFS_FS_NO_SPACE)break;
            if(rc)return rc;
            ++n;++i;
        }
        if(!n)return IFS_FS_CORRUPT;
        store16(p+10,n);previous=num;
    }
    tree->last=previous;
    uint32_t start=1,end=tree->n,level=1;
    while(end-start>1){
        uint32_t next=tree->n;previous=0;
        for(uint32_t child=start;child<end;){
            rc=hx_node(x,tree,tree->nodes[child].first,&num);if(rc)return rc;
            uint8_t *p=tree->nodes[num].bytes;
            if(previous)store32(tree->nodes[previous].bytes,num);
            store32(p+4,previous);p[9]=(uint8_t)(level+1);
            uint32_t n=0,at=14;
            while(child<end){
                uint8_t key[42]={0};HxRec *r=&records->r[tree->nodes[child].first];
                uint32_t bytes=cat?38u:8u;
                memcpy(key,r->raw,hx_key(r));key[0]=cat?37u:7u;store32(key+bytes,child);
                rc=append_record(p,&at,n,key,bytes+4);
                if(rc==IFS_FS_NO_SPACE)break;
                if(rc)return rc;
                ++child;++n;
            }
            if(!n)return IFS_FS_CORRUPT;
            store16(p+10,n);previous=num;
        }
        start=next;end=tree->n;
        if(++level>255)return IFS_FS_CORRUPT;
    }
    tree->depth=level;tree->root=start;return IFS_FS_OK;
}
static uint32_t hx_mapnodes(uint32_t nodes){return nodes<=2048u?0u:(nodes-2048u+3935u)/3936u;}
static int hx_tree_size(Hx *x,HxTree *tree,HxFork *f,unsigned maxext)
{
    uint64_t needed=tree->n,blocks=f->blocks;
    for(;;){
        uint64_t total=blocks*x->unit/512;
        uint64_t want=needed+hx_mapnodes((uint32_t)total);
        if(total>=want)break;
        blocks=(want*512+x->unit-1)/x->unit;
        if(blocks>x->blocks||blocks*x->unit>UINT32_MAX)return IFS_FS_NO_SPACE;
    }
    return hx_resize_fork(x,f,(uint32_t)blocks,maxext,0);
}
static int hx_tree_stage(Hx *x,HxTree *tree,HxFork *f,HxRecords *records,int cat)
{
    uint32_t total=(uint32_t)((uint64_t)f->blocks*x->unit/512u);
    uint32_t maps=hx_mapnodes(total),used=tree->n+maps;
    if(used>total)return IFS_FS_CORRUPT;
    uint8_t *hdr=tree->nodes[0].bytes;
    format_tree(hdr,total,cat);
    store16(hdr+14,tree->depth);store32(hdr+16,tree->root);store32(hdr+20,records->n);
    store32(hdr+24,tree->first);store32(hdr+28,tree->last);store32(hdr+40,total-used);
    memset(hdr+248,0,256);
    for(uint32_t i=0;i<used&&i<2048;++i)hx_set(hdr+248,i,1);
    if(maps)store32(hdr,tree->n);
    for(uint32_t i=0;i<tree->n;++i){
        int rc=hx_fstage(x,f,(uint64_t)i*512,tree->nodes[i].bytes,512);if(rc)return rc;
    }
    for(uint32_t i=0;i<maps;++i){
        uint8_t node[512]={0};
        if(i+1<maps)store32(node,tree->n+i+1);
        node[8]=2;store16(node+10,1);store16(node+510,14);store16(node+508,506);
        uint32_t first=2048+i*3936;
        for(uint32_t j=0;j<3936&&first+j<used;++j)hx_set(node+14,j,1);
        int rc=hx_fstage(x,f,(uint64_t)(tree->n+i)*512,node,512);if(rc)return rc;
    }
    return IFS_FS_OK;
}
static int hx_rebuild(Hx *x)
{
    HxTree cat={0},ext={0};int rc=hx_pack(x,&x->cat,&cat,1);
    if(!rc)rc=hx_tree_size(x,&cat,&x->cf,x->blocks);
    if(!rc)rc=hx_putfork(x,4,0,x->mdb+150,&x->cf);
    if(!rc)rc=hx_pack(x,&x->ext,&ext,0);
    if(!rc)rc=hx_tree_size(x,&ext,&x->ef,3);
    if(!rc){
        memset(x->mdb+134,0,12);
        for(uint32_t i=0;i<x->ef.n;++i){store16(x->mdb+134+4*i,x->ef.e[i].block_start);store16(x->mdb+136+4*i,x->ef.e[i].block_count);}
        store32(x->mdb+130,x->ef.blocks*x->unit);store32(x->mdb+146,x->cf.blocks*x->unit);
        rc=hx_tree_stage(x,&cat,&x->cf,&x->cat,1);
        if(!rc)rc=hx_tree_stage(x,&ext,&x->ef,&x->ext,0);
    }
    hx_free(x,cat.nodes);hx_free(x,ext.nodes);return rc;
}
static int hx_commit(Hx *x)
{
    HfsMount *v=x->v;const IfsFsHostRuntimeV2 *h=&v->host;
    if(be16(x->oldmdb+10)&0x8080u)return IFS_FS_ACCESS;
    int rc=hx_rebuild(x);if(rc)return rc;
    uint32_t free=0;for(uint32_t b=0;b<x->blocks;++b)if(!hx_bit(x->map,b))++free;
    store16(x->mdb+34,free);store32(x->mdb+6,mutation_time(h));
    if(x->repair_mode)store16(x->mdb+10,be16(x->mdb+10)|0x100u);
    if(be32(x->mdb+70)==UINT32_MAX)return IFS_FS_NO_SPACE;
    store32(x->mdb+70,be32(x->mdb+70)+1);
    uint8_t dirty[512];memcpy(dirty,x->oldmdb,512);store16(dirty+10,be16(dirty+10)&~0x100u);
    if(!rc)rc=hx_stage(x,x->mapat,x->map,x->mapbytes);
    if(!rc)rc=hx_stage(x,x->alt,x->mdb,512);
    if(!rc)rc=hx_stage(x,1024,x->mdb,512);
    if(rc)return rc;
    rc=hx_write(x,1024,dirty,512);if(!rc)rc=hx_write(x,x->alt,dirty,512);
    if(!rc&&h->flush(h->context))rc=IFS_FS_IO_ERROR;
    HxPatch *attempted=NULL;
    if(!rc)for(HxPatch *p=x->head;p;p=p->next){
        if(hx_cancel(x)){rc=IFS_FS_BUSY;break;}
        attempted=p;rc=hx_write(x,p->at,p->bytes+x->sector,x->sector);if(rc)break;
    }
    if(!rc&&h->flush(h->context))rc=IFS_FS_IO_ERROR;
    if(rc){
        int bad=0;
        for(HxPatch *p=attempted;p;p=p->prev)if(hx_write(x,p->at,p->bytes,x->sector))bad=1;
        if(hx_write(x,1024,x->oldmdb,512))bad=1;
        if(hx_write(x,x->alt,x->oldalt,512))bad=1;
        if(h->flush(h->context))bad=1;
        if(bad){v->mutation_fault=1;(void)hx_write(x,1024,dirty,512);(void)h->flush(h->context);}
        return rc;
    }
    HfsCatalogueV2 refreshed;
    rc=hfs_catalogue_open_v2(h,&refreshed);
    if(rc){v->mutation_fault=1;return rc;}
    hfs_catalogue_close_v2(&v->catalog);v->catalog=refreshed;
    v->info.free_bytes=(uint64_t)free*x->unit;
    return IFS_FS_OK;
}
static HxRec *hx_find(Hx *x,uint32_t parent,const uint8_t *name,uint32_t n)
{
    for(uint32_t i=0;i<x->cat.n;++i){
        HxRec *r=&x->cat.r[i];uint8_t type=hx_value(r)[0];
        if(be32(r->raw+2)==parent&&type<=2&&
           !hfs_name_compare(r->raw+7,r->raw[6],name,n))return r;
    }
    return NULL;
}
static int hx_path(Hx *x,const char *path,int parent_only,uint32_t *parent,uint8_t name[31],uint32_t *n,HxRec **out)
{
    if(!path||path[0]!='/'||!path[1])return IFS_FS_INVALID;
    const char *p=path+1;*parent=2;*out=NULL;
    for(;;){
        const char *end=p;while(*end&&*end!='/')++end;
        size_t len=(size_t)(end-p);
        if(!len||(len==1&&p[0]=='.')||(len==2&&p[0]=='.'&&p[1]=='.'))return IFS_FS_INVALID;
        int rc=hfs_name_encode(p,len,name,31,n,1);if(rc)return rc;
        HxRec *r=hx_find(x,*parent,name,*n);
        if(!*end){*out=r;return parent_only||r?IFS_FS_OK:IFS_FS_NOT_FOUND;}
        if(!r||hx_value(r)[0]!=1)return IFS_FS_NOT_FOUND;
        *parent=hx_id(r);p=end+1;
    }
}
static int hx_counts(Hx *x)
{
    uint32_t files=0,dirs=0,rootfiles=0,rootdirs=0;
    for(uint32_t i=0;i<x->cat.n;++i){
        HxRec *r=&x->cat.r[i];uint8_t *d=hx_value(r);uint32_t id=hx_id(r),par=be32(r->raw+2);
        if(d[0]>2)continue;
        if(id!=2){HxRec *parent=hx_byid(x,par);if(!parent||hx_value(parent)[0]!=1)return IFS_FS_CORRUPT;}
        if(d[0]==1){
            uint32_t children=0;
            for(uint32_t k=0;k<x->cat.n;++k)if(be32(x->cat.r[k].raw+2)==id&&hx_value(&x->cat.r[k])[0]<=2)++children;
            if(children>32767u)return IFS_FS_NO_SPACE;
            store16(d+4,children);if(id!=2){++dirs;if(par==2)++rootdirs;}
        }else{++files;if(par==2)++rootfiles;}
    }
    if(rootfiles>65535||rootdirs>65535)return IFS_FS_NO_SPACE;
    store16(x->mdb+12,rootfiles);store16(x->mdb+82,rootdirs);
    store32(x->mdb+84,files);store32(x->mdb+88,dirs);return IFS_FS_OK;
}
static int hx_erase(Hx *x,uint32_t id)
{
    HxRec *r=hx_byid(x,id);if(!r||id==2)return IFS_FS_INVALID;
    /* Classic HFS denies deletion of an open object. Preserve its native CNID. */
    for(HxHandle *h=x->v->handles;h;h=h->next)if(h->id==id)return IFS_FS_BUSY;
    uint8_t *d=hx_value(r);
    if(d[0]==1){for(uint32_t i=0;i<x->cat.n;++i)if(be32(x->cat.r[i].raw+2)==id&&hx_value(&x->cat.r[i])[0]<=2)return IFS_FS_ACCESS;}
    if(d[0]==2){
        if(d[2]&1)return IFS_FS_ACCESS;
        for(unsigned resource=0;resource<2;++resource){
            HxFork f={0};int rc=hx_file_fork(x,d,resource,&f);
            if(!rc)rc=hx_resize_fork(x,&f,0,x->blocks,0);
            if(!rc)rc=hx_putfork(x,id,resource?255u:0u,d+(resource?86:74),&f);
            hx_fork_free(x,&f);if(rc)return rc;
        }
    }
    for(uint32_t i=0;i<x->cat.n;){
        HxRec *a=&x->cat.r[i];
        if(hx_id(a)==id||(!a->raw[6]&&be32(a->raw+2)==id))hx_delete(&x->cat,i);else ++i;
    }
    return IFS_FS_OK;
}
static int hx_thread(Hx *x,uint32_t id,uint32_t parent,const uint8_t *name,uint32_t n,int dir)
{
    HxRec r={0};uint32_t key=format_key(r.raw,id,"",0);r.len=key+46;
    uint8_t *d=hx_value(&r);d[0]=dir?3:4;store32(d+10,parent);d[14]=(uint8_t)n;memcpy(d+15,name,n);
    return hx_insert(x,&x->cat,&r,1);
}
static int hx_create(Hx *x,const char *path,uint32_t type)
{
    if(type!=IFS_FS_ENTRY_FILE&&type!=IFS_FS_ENTRY_DIRECTORY)return IFS_FS_UNSUPPORTED;
    uint8_t name[31];uint32_t parent,n;HxRec *r;
    int rc=hx_path(x,path,1,&parent,name,&n,&r);if(rc)return rc;if(r)return IFS_FS_EXISTS;
    uint32_t id=be32(x->mdb+30);if(id<16||id==UINT32_MAX||hx_byid(x,id))return IFS_FS_NO_SPACE;
    HxRec rec={0};uint32_t key=format_key(rec.raw,parent,(const char*)name,n);
    uint8_t *d=rec.raw+key;uint32_t now=mutation_time(&x->v->host);
    if(type==IFS_FS_ENTRY_DIRECTORY){rec.len=key+70;d[0]=1;store32(d+6,id);store32(d+10,now);store32(d+14,now);}
    else{rec.len=key+102;d[0]=2;d[2]=0x82;store32(d+20,id);store32(d+44,now);store32(d+48,now);}
    rc=hx_insert(x,&x->cat,&rec,1);if(!rc)rc=hx_thread(x,id,parent,name,n,type==IFS_FS_ENTRY_DIRECTORY);
    if(!rc){store32(x->mdb+30,id+1);rc=hx_counts(x);}
    return rc;
}
static int hx_rename(Hx *x,const char *from,const char *to)
{
    uint8_t name[31],oldname[31];uint32_t parent,n,oldparent,oldn;HxRec *src,*dst;
    int rc=hx_path(x,from,0,&oldparent,oldname,&oldn,&src);if(rc)return rc;
    uint32_t id=hx_id(src);int dir=hx_value(src)[0]==1;
    if(!dir&&(hx_value(src)[2]&1))return IFS_FS_ACCESS;
    rc=hx_path(x,to,1,&parent,name,&n,&dst);if(rc)return rc;
    if(dir){uint32_t p=parent;for(uint32_t i=0;p!=2;++i){
        if(p==id)return IFS_FS_INVALID;
        HxRec *a=hx_byid(x,p);if(!a||i>=x->cat.n)return IFS_FS_CORRUPT;p=be32(a->raw+2);
    }}
    if(dst&&hx_id(dst)!=id){
        if(dir!=(hx_value(dst)[0]==1))return IFS_FS_INVALID;
        rc=hx_erase(x,hx_id(dst));if(rc)return rc;
    }
    src=hx_byid(x,id);if(!src)return IFS_FS_CORRUPT;
    HxRec rec={0};uint32_t key=format_key(rec.raw,parent,(const char*)name,n);
    rec.len=key+(dir?70u:102u);memcpy(rec.raw+key,hx_value(src),rec.len-key);
    if(!dir)rec.raw[key+2]|=2;
    for(uint32_t i=0;i<x->cat.n;){
        HxRec *a=&x->cat.r[i];
        if(hx_id(a)==id||(!a->raw[6]&&be32(a->raw+2)==id))hx_delete(&x->cat,i);else ++i;
    }
    rc=hx_insert(x,&x->cat,&rec,1);if(!rc)rc=hx_thread(x,id,parent,name,n,dir);
    return rc?rc:hx_counts(x);
}
static int hx_data_rec(Hx *x,HxRec *r,unsigned resource,uint64_t offset,const void *data,uint32_t bytes,int truncate)
{
    int rc;
    uint8_t *d=hx_value(r);if(d[0]!=2)return IFS_FS_INVALID;
    if(d[2]&1)return IFS_FS_ACCESS;
    unsigned l=resource?36:26,p=resource?40:30,e=resource?86:74,start=resource?34:24;
    uint32_t old=be32(d+l);
    if(offset>UINT32_MAX||bytes>UINT32_MAX-offset)return IFS_FS_NO_SPACE;
    if(!truncate&&!bytes)return IFS_FS_OK;
    uint32_t size=truncate?(uint32_t)offset:offset+bytes>old?(uint32_t)(offset+bytes):old;
    HxFork f={0};rc=hx_file_fork(x,d,resource,&f);if(rc)return rc;
    uint32_t wanted=(uint32_t)(((uint64_t)size+x->unit-1)/x->unit);
    if(!truncate&&wanted<f.blocks)wanted=f.blocks;
    rc=hx_resize_fork(x,&f,wanted,x->blocks,1);
    if(!rc&&size>old){
        uint64_t at=old,end=truncate?size:offset;
        while(at<end){uint32_t take=end-at>UINT32_MAX?UINT32_MAX:(uint32_t)(end-at);
            rc=hx_fstage(x,&f,at,NULL,take);if(rc)break;at+=take;}
    }
    if(!rc&&!truncate)rc=hx_fstage(x,&f,offset,data,bytes);
    if(!rc&&truncate&&size<old&&size%x->unit)
        rc=hx_fstage(x,&f,size,NULL,x->unit-size%x->unit);
    if(!rc)rc=hx_putfork(x,be32(d+20),resource?255u:0u,d+e,&f);
    if(!rc){store32(d+l,size);store32(d+p,f.blocks*x->unit);store16(d+start,f.n?f.e[0].block_start:0);store32(d+48,mutation_time(&x->v->host));}
    hx_fork_free(x,&f);return rc;
}
static int hx_data(Hx *x,const char *path,unsigned resource,uint64_t offset,const void *data,uint32_t bytes,int truncate)
{
    uint8_t name[31];uint32_t parent,n;HxRec *r;
    int rc=hx_path(x,path,0,&parent,name,&n,&r);return rc?rc:hx_data_rec(x,r,resource,offset,data,bytes,truncate);
}
static int writable_profile(HfsMount *slot)
{
    Hx *x=slot->host.allocate(slot->host.context,sizeof(*x));if(!x)return IFS_FS_NO_MEMORY;
    memset(x,0,sizeof(*x));int rc=hx_load(x,slot);
    if(rc==IFS_FS_CORRUPT||slot->mutation_fault){
        hx_dispose(x);memset(x,0,sizeof(*x));x->repair_mode=1;rc=hx_load(x,slot);
        /* A repair-only mount needs an independent alternate MDB with the
         * same native allocation geometry. No arbitrary invalid image is writable. */
        if(!rc&&(be16(x->oldalt)!=0x4244u||memcmp(x->oldalt+14,x->mdb+14,2)||memcmp(x->oldalt+18,x->mdb+18,6)||memcmp(x->oldalt+28,x->mdb+28,2)))rc=IFS_FS_CORRUPT;
        if(!rc)slot->mutation_fault=1;
    }
    if(!rc&&(be16(x->mdb+10)&0x8080u))rc=IFS_FS_ACCESS;
    hx_dispose(x);slot->host.release(slot->host.context,x);return rc;
}
static int hx_operation(void *volume,const char *path,const char *other,uint32_t op,uint64_t offset,const void *data,uint32_t bytes)
{
    HfsMount *slot;int rc=acquire_mount(volume,&slot);if(rc)return rc;
    if(!slot->writable)return release_mount(slot,IFS_FS_ACCESS);
    if(slot->reloc_plan)return release_mount(slot,IFS_FS_BUSY);
    if(slot->mutation_fault||slot->reloc_state==2)return release_mount(slot,IFS_FS_IO_ERROR);
    Hx *x=slot->host.allocate(slot->host.context,sizeof(*x));if(!x)return release_mount(slot,IFS_FS_NO_MEMORY);
    memset(x,0,sizeof(*x));rc=hx_load(x,slot);
    if(!rc){
        if(op==0)rc=hx_create(x,path,bytes);
        else if(op==1)rc=hx_data(x,path,0,offset,data,bytes,0);
        else if(op==2)rc=hx_data(x,path,0,offset,NULL,0,1);
        else if(op==3){uint8_t name[31];uint32_t parent,n;HxRec *r;
            rc=hx_path(x,path,0,&parent,name,&n,&r);
            if(!rc)rc=hx_erase(x,hx_id(r));
            if(!rc)rc=hx_counts(x);}
        else if(op==4)rc=hx_rename(x,path,other);
        else if(op==5)rc=hx_data(x,path,1,offset,data,bytes,0);
        else if(op==6)rc=hx_data(x,path,1,0,NULL,0,1);
        else rc=IFS_FS_INVALID;
        if(!rc)rc=hx_commit(x);
    }
    hx_dispose(x);slot->host.release(slot->host.context,x);return release_mount(slot,rc);
}
static int create_file(void *v,const char *p,uint32_t t){return hx_operation(v,p,NULL,0,0,NULL,t);}
static int write_file(void *v,const char *p,uint64_t at,const void *d,uint32_t n)
{if(!d&&n)return IFS_FS_INVALID;return hx_operation(v,p,NULL,1,at,d,n);}
static int truncate_file(void *v,const char *p,uint64_t n){return hx_operation(v,p,NULL,2,n,NULL,0);}
static int remove_file(void *v,const char *p){return hx_operation(v,p,NULL,3,0,NULL,0);}
static int rename_file(void *v,const char *a,const char *b){return hx_operation(v,a,b,4,0,NULL,0);}
