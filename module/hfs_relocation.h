/* SPDX-License-Identifier: GPL-3.0-or-later
 * Classic HFS hosted relocation for the independently qualified native
 * flat-root profile. The native formatter owns the otherwise unused
 * boot area. A checked redo record there authorizes the exact change
 * of one catalogue data fork. No foreign boot sector is appropriated.
 *
 * New data is copied, verified and durably flushed before publishing
 * intent. Allocation bitmap destination bits become durable before
 * switching the catalogue record; old bits are cleared only afterwards.
 * The MDB free count is unchanged by a move. On a fresh mount, replay
 * the intent before validating the MDB against the bitmap. Only the
 * native data-fork record is changed, without restructuring its B-tree.
 */
#define HR_BYTES 128u
static const uint8_t hr_magic[8]={'I','F','S','H','R','V','2',0};
typedef struct {
    uint32_t cnid,offset,size,count,target,reserve,resource;
    uint16_t start[3],length[3];
} HrFile;
typedef struct {
    uint32_t count,policy,executed;
    HrFile file[];
} HrPlan;
typedef struct {
    uint32_t unit,blocks,created,catalogue_size;
    uint64_t volume_bytes;
} HrGeometry;
static uint32_t hr_checksum(const uint8_t *p)
{
    uint32_t h=UINT32_C(2166136261);
    for(unsigned i=0;i<HR_BYTES-4u;++i)
        h=(h^p[i])*UINT32_C(16777619);
    return h;
}
static int hr_read(const IfsFsHostRuntimeV2 *h,uint64_t at,void *p,uint32_t n)
{ return ifs_fs_host_read_bytes_v2(h,at,p,n); }
static int hr_write(const IfsFsHostRuntimeV2 *h,uint64_t at,const void *p,uint32_t n)
{ return ifs_fs_host_write_bytes_v2(h,at,p,n); }
static int hr_flush(const IfsFsHostRuntimeV2 *h)
{ return h->flush(h->context)==0?IFS_FS_OK:IFS_FS_IO_ERROR; }
static int hr_host_writable(const IfsFsHostRuntimeV2 *h)
{
    return !(h->capabilities&IFS_FS_HOST_READ_ONLY) &&
        (h->capabilities&IFS_FS_HOST_EXCLUSIVE) &&
        (h->capabilities&IFS_FS_HOST_DURABLE) && h->write_at && h->flush;
}
static int hr_cancelled(const IfsFsHostRuntimeV2 *h)
{ return h->cancelled && h->cancelled(h->context); }
static void hr_encode(uint8_t raw[HR_BYTES],const HrGeometry *g,const HrFile *f)
{
    memset(raw,0,HR_BYTES);memcpy(raw,hr_magic,sizeof hr_magic);
    store32(raw+8,g->unit);store32(raw+12,g->blocks);store32(raw+16,g->created);
    store32(raw+20,(uint32_t)(g->volume_bytes>>32));
    store32(raw+24,(uint32_t)g->volume_bytes);
    if(f) {
        store32(raw+28,1u);store32(raw+32,f->cnid);store32(raw+36,f->offset);
        store32(raw+40,f->size);store32(raw+44,f->count);store32(raw+48,f->target);
        for(unsigned k=0;k<3u;++k) {
            store16(raw+52+4u*k,f->start[k]);store16(raw+54+4u*k,f->length[k]);
        }
        store32(raw+64,f->resource);
    }
    store32(raw+HR_BYTES-4u,hr_checksum(raw));
}
static int hr_file_valid(const HrGeometry *g,const HrFile *f)
{
    if(f->cnid<16u || !f->size || !f->count || f->count>UINT16_MAX ||
       f->target<2u || f->target>=g->blocks || f->count>g->blocks-f->target ||
       f->offset>=g->catalogue_size || 102u>g->catalogue_size-f->offset || f->resource>1u ||
       ((uint64_t)f->size+g->unit-1u)/g->unit>f->count)
        return 0;
    uint32_t total=0u;int ended=0;
    for(unsigned k=0;k<3u;++k) {
        const uint32_t b=f->start[k],n=f->length[k];
        if(!n){if(b)return 0;ended=1;continue;}
        if(ended || b<2u || b>=g->blocks || n>g->blocks-b ||
           (b<f->target+f->count && f->target<b+n))return 0;
        for(unsigned j=0;j<k;++j)
            if(b<(uint32_t)f->start[j]+f->length[j] &&
               f->start[j]<b+n)return 0;
        total+=n;
    }
    return total==f->count;
}
static int hr_journal_read(const IfsFsHostRuntimeV2 *h,HrGeometry *g,HrFile *f,int *state)
{
    *state=0;
    if(!ifs_fs_host_v2_valid(h))return IFS_FS_INVALID;
    if(h->logical_sector_bytes>1024u || h->volume_bytes<HFS_FMT_HEAP+8192u)
        return IFS_FS_OK;
    uint8_t raw[HR_BYTES],mdb[512];
    int rc=hr_read(h,0u,raw,sizeof raw);
    if(rc!=IFS_FS_OK)return rc;
    if(memcmp(raw,hr_magic,sizeof hr_magic))return IFS_FS_OK;
    if(be32(raw+HR_BYTES-4u)!=hr_checksum(raw) || be32(raw+28)>1u)
        return IFS_FS_CORRUPT;
    rc=hr_read(h,1024u,mdb,sizeof mdb);
    if(rc!=IFS_FS_OK)return rc;
    *g=(HrGeometry){.unit=be32(raw+8),.blocks=be32(raw+12),.created=be32(raw+16),
        .catalogue_size=be32(mdb+146),.volume_bytes=((uint64_t)be32(raw+20)<<32)|be32(raw+24)};
    if(be16(mdb)!=0x4244u || (be32(raw+28)&&be16(mdb+10)!=0x100u) ||
       be16(mdb+14)!=3u || be16(mdb+28)!=HFS_FMT_HEAP/512u ||
       g->unit<4096u || g->unit>32768u || (g->unit&(g->unit-1u)) ||
       g->unit!=be32(mdb+20) || g->blocks!=be16(mdb+18) ||
       g->created!=be32(mdb+2) || g->volume_bytes!=h->volume_bytes ||
       g->blocks<2u || (uint64_t)g->blocks*g->unit>h->volume_bytes-HFS_FMT_HEAP-1024u ||
       g->catalogue_size<512u)
        return IFS_FS_CORRUPT;
    *state=be32(raw+28)?2:1;
    if(*state==2) {
        memset(f,0,sizeof *f);
        f->cnid=be32(raw+32);f->offset=be32(raw+36);
        f->size=be32(raw+40);f->count=be32(raw+44);f->target=be32(raw+48);f->resource=be32(raw+64);
        for(unsigned k=0;k<3u;++k) {
            f->start[k]=be16(raw+52+4u*k);f->length[k]=be16(raw+54+4u*k);
        }
        if(!hr_file_valid(g,f))return IFS_FS_CORRUPT;
    }
    return IFS_FS_OK;
}
static int hr_journal_write(const IfsFsHostRuntimeV2 *h,const HrGeometry *g,const HrFile *f)
{
    uint8_t raw[HR_BYTES];hr_encode(raw,g,f);
    int rc=hr_write(h,0u,raw,sizeof raw);
    return rc!=IFS_FS_OK?rc:hr_flush(h);
}
/* Match the journal's catalogue offset against the actual live leaf
 * record and CNID, not merely an unchecked byte position in metadata. */
static int hr_record(const IfsFsHostRuntimeV2 *h,const HrGeometry *g,const HrFile *f,
                     uint8_t leaf[512],uint8_t **value,uint64_t *disk_at,int *is_new)
{
    const uint32_t node=f->offset/512u,off=f->offset%512u;
    if(!node || (uint64_t)node*512u>=g->catalogue_size)return IFS_FS_CORRUPT;
    HfsCatalogueV2 v;int rc=hfs_catalogue_open_v2(h,&v);if(rc)return rc;
    uint64_t logical=(uint64_t)node*512u;int found=0;
    for(uint32_t i=0;i<v.catalogue_count;++i){
        uint64_t bytes=(uint64_t)v.catalogue_all[i].block_count*v.allocation_bytes;
        if(logical<bytes){*disk_at=v.allocation_start+(uint64_t)v.catalogue_all[i].block_start*v.allocation_bytes+logical;found=1;break;}
        logical-=bytes;
    }
    hfs_catalogue_close_v2(&v);if(!found)return IFS_FS_CORRUPT;
    rc=hr_read(h,*disk_at,leaf,512u);
    if(rc!=IFS_FS_OK)return rc;
    const uint32_t n=be16(leaf+10u);
    if(leaf[8]!=0xffu || leaf[9]!=1u || !n || n>248u)return IFS_FS_CORRUPT;
    *value=NULL;
    for(uint32_t j=0;j<n;++j) {
        const uint32_t a=be16(leaf+510u-2u*j),b=be16(leaf+508u-2u*j);
        if(a<14u || b<=a || b>512u-2u*(n+1u) || b-a<8u)return IFS_FS_CORRUPT;
        const uint32_t key=((uint32_t)leaf[a]+2u)&~1u;
        if(key>b-a)return IFS_FS_CORRUPT;
        if(a+key==off) {
            if(b-off!=102u || leaf[off]!=2u ||
               be32(leaf+off+20u)!=f->cnid)return IFS_FS_CORRUPT;
            *value=leaf+off;break;
        }
    }
    if(!*value)return IFS_FS_CORRUPT;
    const uint8_t *d=*value;
    unsigned l=f->resource?36u:26u,p=f->resource?40u:30u,start=f->resource?34u:24u,e=f->resource?86u:74u;
    if(be32(d+l)!=f->size||be32(d+p)!=(uint64_t)f->count*g->unit)return IFS_FS_CORRUPT;
    int old=be16(d+start)==f->start[0],new=be16(d+start)==f->target;
    for(unsigned k=0;k<3u;++k) {
        uint32_t b=be16(d+e+4u*k),nblocks=be16(d+e+2u+4u*k);
        if(b!=f->start[k] || nblocks!=f->length[k])old=0;
        if(b!=(k?0u:f->target) || nblocks!=(k?0u:f->count))new=0;
    }
    if(old==new)return IFS_FS_CORRUPT;
    *is_new=new;
    return IFS_FS_OK;
}
static int hr_copy(const IfsFsHostRuntimeV2 *h,const HrGeometry *g,const HrFile *f,int copy)
{
    uint8_t *buf=h->allocate(h->context,2u*(size_t)g->unit);
    if(!buf)return IFS_FS_NO_MEMORY;
    uint32_t logical=0;int rc=IFS_FS_OK;
    for(unsigned k=0;k<3u && rc==IFS_FS_OK;++k)
        for(uint32_t i=0u;i<f->length[k] && rc==IFS_FS_OK;++i,++logical) {
            if(copy && hr_cancelled(h)){rc=IFS_FS_BUSY;break;}
            const uint64_t from=HFS_FMT_HEAP+(uint64_t)(f->start[k]+i)*g->unit;
            const uint64_t to=HFS_FMT_HEAP+(uint64_t)(f->target+logical)*g->unit;
            rc=hr_read(h,from,buf,g->unit);
            if(rc==IFS_FS_OK && copy)rc=hr_write(h,to,buf,g->unit);
            if(rc==IFS_FS_OK)rc=hr_read(h,to,buf+g->unit,g->unit);
            if(rc==IFS_FS_OK && memcmp(buf,buf+g->unit,g->unit))rc=IFS_FS_CORRUPT;
        }
    if(rc==IFS_FS_OK && copy)rc=hr_flush(h);
    h->release(h->context,buf);
    return rc;
}
static void hr_set_bit(uint8_t *map,uint32_t b,int value)
{
    const uint8_t mask=(uint8_t)(0x80u>>(b%8u));
    if(value)map[b/8u]|=mask;else map[b/8u]&=(uint8_t)~mask;
}
static int hr_replay(const IfsFsHostRuntimeV2 *h,const HrGeometry *g,const HrFile *f)
{
    uint8_t leaf[512],*d=NULL,bitmap[HFS_FMT_BITMAP];
    uint64_t disk_at;int is_new=0;
    int rc=hr_record(h,g,f,leaf,&d,&disk_at,&is_new);
    if(rc!=IFS_FS_OK)return rc;
    rc=hr_read(h,1536u,bitmap,sizeof bitmap);
    if(rc!=IFS_FS_OK)return rc;
    if(!is_new) {
        for(unsigned k=0;k<3u;++k)
            for(uint32_t i=0u;i<f->length[k];++i)
                if(!used_block(bitmap,f->start[k]+i))return IFS_FS_CORRUPT;
    } else {
        for(uint32_t i=0u;i<f->count;++i)
            if(!used_block(bitmap,f->target+i))return IFS_FS_CORRUPT;
    }
    rc=hr_copy(h,g,f,0);
    if(rc!=IFS_FS_OK)return rc;
    if(!is_new) {
        for(uint32_t i=0u;i<f->count;++i)hr_set_bit(bitmap,f->target+i,1);
        rc=hr_write(h,1536u,bitmap,sizeof bitmap);
        if(rc==IFS_FS_OK)rc=hr_flush(h);
        if(rc!=IFS_FS_OK)return rc;
        unsigned start=f->resource?34u:24u,e=f->resource?86u:74u;
        store16(d+start,f->target);
        memset(d+e,0,12u);store16(d+e,f->target);store16(d+e+2u,f->count);
        rc=hr_write(h,disk_at,leaf,sizeof leaf);
        if(rc==IFS_FS_OK)rc=hr_flush(h);
        if(rc!=IFS_FS_OK)return rc;
    }
    for(unsigned k=0;k<3u;++k)
        for(uint32_t i=0u;i<f->length[k];++i)hr_set_bit(bitmap,f->start[k]+i,0);
    rc=hr_write(h,1536u,bitmap,sizeof bitmap);
    if(rc==IFS_FS_OK)rc=hr_flush(h);
    if(rc!=IFS_FS_OK)return rc;
    return hr_journal_write(h,g,NULL);
}
static int hr_mount_prepare(const IfsFsHostRuntimeV2 *h,unsigned *state,uint64_t *recovered)
{
    HrGeometry g;HrFile f;int found=0;
    *state=0u;*recovered=0u;
    int rc=hr_journal_read(h,&g,&f,&found);
    if(rc!=IFS_FS_OK)return rc;
    if(found==2) {
        if(!hr_host_writable(h))return IFS_FS_ACCESS;
        rc=hr_replay(h,&g,&f);
        if(rc!=IFS_FS_OK)return rc;
        *recovered=1u;found=1;
    }
    *state=(unsigned)found;return IFS_FS_OK;
}
static int hr_pending_probe(const IfsFsHostRuntimeV2 *h,int *pending)
{
    HrGeometry g;HrFile f;int state=0;
    int rc=hr_journal_read(h,&g,&f,&state);
    *pending=state==2;return rc;
}
static void hr_drop_plan(HfsMount *slot)
{
    if(slot->reloc_plan)slot->host.release(slot->host.context,slot->reloc_plan);
    slot->reloc_plan=NULL;slot->reloc_token=0u;
}
static int hr_plan(void *volume,const char *path,uint32_t policy,void **out)
{
    if(!out)return IFS_FS_INVALID;
    *out=NULL;if(!path||(policy!=0u&&policy!=10u))return IFS_FS_INVALID;
    HfsMount *slot;int rc=acquire_mount(volume,&slot);if(rc)return rc;
    if(slot->reloc_state==2u||slot->mutation_fault)return release_mount(slot,IFS_FS_BUSY);
    if(slot->reloc_plan||slot->reloc_generation==UINTPTR_MAX)return release_mount(slot,IFS_FS_BUSY);
    Hx *x=slot->host.allocate(slot->host.context,sizeof(*x));if(!x)return release_mount(slot,IFS_FS_NO_MEMORY);
    memset(x,0,sizeof(*x));HrPlan *p=NULL;rc=hx_load(x,slot);if(rc)goto done;
    uint32_t selected=0;
    if(strcmp(path,"/")){
        uint8_t name[31];uint32_t parent,n;HxRec *r;
        rc=hx_path(x,path,0,&parent,name,&n,&r);if(rc)goto done;
        if(hx_value(r)[0]!=2){rc=IFS_FS_INVALID;goto done;}
        selected=hx_id(r);
    }
    uint64_t size=sizeof(*p)+(uint64_t)x->cat.n*2u*sizeof(HrFile);
    if(size>SIZE_MAX){rc=IFS_FS_NO_MEMORY;goto done;}
    p=hx_alloc(x,(size_t)size);if(!p){rc=IFS_FS_NO_MEMORY;goto done;}
    memset(p,0,sizeof(*p));p->policy=policy;
    uint32_t cursor=0;
    for(uint32_t i=0;i<x->cat.n;++i){
        HxRec *r=&x->cat.r[i];uint8_t *d=hx_value(r);uint32_t id=hx_id(r);
        if(d[0]!=2||(selected&&selected!=id)||(d[2]&1))continue;
        for(unsigned resource=0;resource<2;++resource){
            HxFork f={0};rc=hx_file_fork(x,d,resource,&f);
            if(rc){hx_fork_free(x,&f);goto done;}
            uint32_t bytes=be32(d+(resource?36u:26u));
            if(!bytes||(!policy&&f.n<2)){hx_fork_free(x,&f);continue;}
            HrFile *move=&p->file[p->count++];memset(move,0,sizeof(*move));
            move->cnid=id;move->offset=r->offset;move->size=bytes;move->count=f.blocks;move->resource=resource;
            move->reserve=policy?(f.blocks+9u)/10u:0u;
            uint32_t total=0;unsigned off=resource?86u:74u;
            for(unsigned k=0;k<3;++k){move->start[k]=be16(d+off+4*k);move->length[k]=be16(d+off+4*k+2);total+=move->length[k];}
            if(total!=f.blocks){memset(move->start,0,sizeof(move->start));memset(move->length,0,sizeof(move->length));}
            uint32_t run=0;
            for(;cursor<x->blocks;++cursor){
                if(hx_cancel(x)){rc=IFS_FS_BUSY;break;}
                if(hx_bit(x->map,cursor))run=0;
                else if(++run>=move->count+move->reserve){move->target=cursor-run+1;++cursor;break;}
            }
            hx_fork_free(x,&f);if(rc)goto done;
            if(!move->target){rc=IFS_FS_NO_SPACE;goto done;}
        }
    }
    slot->reloc_plan=p;slot->reloc_token=++slot->reloc_generation;*out=(void*)slot->reloc_token;p=NULL;rc=IFS_FS_OK;
done:
    hx_free(x,p);hx_dispose(x);slot->host.release(slot->host.context,x);return release_mount(slot,rc);
}
static HrPlan *hr_get(HfsMount *slot,void *token)
{return token&&(uintptr_t)token==slot->reloc_token?slot->reloc_plan:NULL;}
static int hr_refresh(HfsMount *slot)
{
    uint8_t mdb[512];int rc=hr_read(&slot->host,1024,mdb,512);if(rc)return rc;
    return hr_read(&slot->host,(uint64_t)be16(mdb+14)*512,slot->catalog.allocation_bitmap,slot->catalog.bitmap_bytes);
}
static int hr_general_move(HfsMount *slot,const HrFile *move)
{
    Hx *x=slot->host.allocate(slot->host.context,sizeof(*x));if(!x)return IFS_FS_NO_MEMORY;
    memset(x,0,sizeof(*x));int rc=hx_load(x,slot);HxFork old={0},fresh={0};uint8_t *buf=NULL;
    if(rc)goto done;
    HxRec *rec=hx_byid(x,move->cnid);if(!rec){rc=IFS_FS_CORRUPT;goto done;}
    uint8_t *d=hx_value(rec);
    if(d[0]!=2||be32(d+(move->resource?36:26))!=move->size){rc=IFS_FS_CORRUPT;goto done;}
    rc=hx_file_fork(x,d,move->resource,&old);if(rc)goto done;
    if(old.blocks!=move->count||move->target>=x->blocks||move->count+move->reserve>x->blocks-move->target){rc=IFS_FS_CORRUPT;goto done;}
    for(uint32_t i=0;i<move->count+move->reserve;++i)if(hx_bit(x->map,move->target+i)){rc=IFS_FS_CORRUPT;goto done;}
    buf=hx_alloc(x,2u*(size_t)x->unit);if(!buf){rc=IFS_FS_NO_MEMORY;goto done;}
    fresh.e=hx_alloc(x,sizeof(*fresh.e));if(!fresh.e){rc=IFS_FS_NO_MEMORY;goto done;}
    fresh.n=fresh.cap=1;fresh.blocks=move->count;fresh.e[0]=(HfsExtentV2){move->target,move->count};
    /* Copy and independently verify all payload before committing the
     * new native allocation and extent records. Do not overwrite a live
     * source allocation while an old reference still exists. */
    for(uint32_t i=0;i<move->count;++i){
        if(hx_cancel(x)){rc=IFS_FS_BUSY;goto done;}
        rc=hx_fread(x,&old,(uint64_t)i*x->unit,buf,x->unit);if(rc)goto done;
        uint64_t target=x->base+(uint64_t)(move->target+i)*x->unit;
        rc=hx_write(x,target,buf,x->unit);if(rc)goto done;
        rc=hx_read(x,target,buf+x->unit,x->unit);if(rc)goto done;
        if(memcmp(buf,buf+x->unit,x->unit)){rc=IFS_FS_CORRUPT;goto done;}
        hx_set(x->map,move->target+i,1);
    }
    if(slot->host.flush(slot->host.context)){rc=IFS_FS_IO_ERROR;goto done;}
    for(uint32_t i=0;i<old.n;++i)for(uint32_t j=0;j<old.e[i].block_count;++j)hx_set(x->map,old.e[i].block_start+j,0);
    unsigned e=move->resource?86u:74u,start=move->resource?34u:24u;
    rc=hx_putfork(x,move->cnid,move->resource?255u:0u,d+e,&fresh);
    if(!rc){store16(d+start,move->target);rc=hx_commit(x);}
done:
    hx_free(x,buf);hx_fork_free(x,&old);hx_fork_free(x,&fresh);hx_dispose(x);slot->host.release(slot->host.context,x);return rc;
}
static int hr_execute(void *volume,void *token,uint64_t *moved)
{
    if(!moved)return IFS_FS_INVALID;
    *moved=0;HfsMount *slot;int rc=acquire_mount(volume,&slot);if(rc)return rc;
    HrPlan *p=hr_get(slot,token);if(!p||p->executed)return release_mount(slot,IFS_FS_INVALID);
    if(!slot->writable||!hr_host_writable(&slot->host))return release_mount(slot,IFS_FS_ACCESS);
    if(slot->reloc_state==2||slot->mutation_fault)return release_mount(slot,IFS_FS_IO_ERROR);
    for(uint32_t i=0;i<p->count;++i){
        HrFile *f=&p->file[i];if(hr_cancelled(&slot->host))return release_mount(slot,IFS_FS_BUSY);
        /* Legacy redo is valid for an inline fork on a volume that
         * explicitly owns the private record. Foreign media and
         * overflow forks use the canonical staged metadata engine. */
        if(slot->reloc_state==1&&f->length[0]){
            HrGeometry g;HrFile unused;int state=0;
            rc=hr_journal_read(&slot->host,&g,&unused,&state);
            if(rc||state!=1)return release_mount(slot,rc?rc:IFS_FS_CORRUPT);
            /* Earlier general moves may repack the catalogue. Refresh
             * the logical record offset by CNID before publishing intent. */
            Hx *x=slot->host.allocate(slot->host.context,sizeof(*x));if(!x)return release_mount(slot,IFS_FS_NO_MEMORY);
            memset(x,0,sizeof(*x));rc=hx_load(x,slot);
            if(!rc){HxRec *r=hx_byid(x,f->cnid);if(!r)rc=IFS_FS_CORRUPT;else f->offset=r->offset;}
            hx_dispose(x);slot->host.release(slot->host.context,x);if(rc)return release_mount(slot,rc);
            if(!hr_file_valid(&g,f))return release_mount(slot,IFS_FS_CORRUPT);
            uint8_t leaf[512],*d=NULL;uint64_t disk_at;int is_new=0;
            rc=hr_record(&slot->host,&g,f,leaf,&d,&disk_at,&is_new);
            if(rc||is_new)return release_mount(slot,rc?rc:IFS_FS_CORRUPT);
            for(uint32_t j=0;j<f->count+f->reserve;++j)if(used_block(slot->catalog.allocation_bitmap,f->target+j))return release_mount(slot,IFS_FS_CORRUPT);
            rc=hr_copy(&slot->host,&g,f,1);if(rc)return release_mount(slot,rc);
            slot->reloc_state=2;rc=hr_journal_write(&slot->host,&g,f);
            if(!rc)rc=hr_replay(&slot->host,&g,f);
            if(!rc)rc=hr_refresh(slot);
            if(rc)return release_mount(slot,rc);
            slot->reloc_state=1;
        }else{rc=hr_general_move(slot,f);if(rc)return release_mount(slot,rc);}
        *moved+=f->size;
    }
    p->executed=1;return release_mount(slot,IFS_FS_OK);
}
static int hr_verify(void *volume,void *token)
{
    HfsMount *slot;int rc=acquire_mount(volume,&slot);if(rc)return rc;
    HrPlan *p=hr_get(slot,token);if(!p||!p->executed||slot->reloc_state==2)return release_mount(slot,IFS_FS_INVALID);
    Hx *x=slot->host.allocate(slot->host.context,sizeof(*x));if(!x)return release_mount(slot,IFS_FS_NO_MEMORY);
    memset(x,0,sizeof(*x));rc=hx_load(x,slot);if(rc)goto done;
    for(uint32_t i=0;i<p->count;++i){
        HrFile *f=&p->file[i];HxRec *r=hx_byid(x,f->cnid);
        if(!r){rc=IFS_FS_CORRUPT;goto done;}
        uint8_t *d=hx_value(r);HxFork fork={0};
        rc=hx_file_fork(x,d,f->resource,&fork);
        if(!rc&&(fork.n!=1||fork.e[0].block_start!=f->target||fork.blocks!=f->count||be32(d+(f->resource?36:26))!=f->size))rc=IFS_FS_CORRUPT;
        hx_fork_free(x,&fork);if(rc)goto done;
        for(uint32_t j=0;j<f->reserve;++j)if(hx_bit(x->map,f->target+f->count+j)){rc=IFS_FS_CORRUPT;goto done;}
    }
done:
    hx_dispose(x);slot->host.release(slot->host.context,x);return release_mount(slot,rc);
}
static int hx_integrity(Hx *,int);
/* On ordinary classic HFS media, a durable unmount flag is the last
 * step after a successful catalogue and allocation check. Interrupted
 * relocation can leave both MDBs marked in use, even when the previous
 * tree is entirely intact. Never infer a lost allocation or redo record. */
static int hr_check_unmount(HfsMount *slot,uint64_t *repaired)
{
    const IfsFsHostRuntimeV2 *h=&slot->host;
    if(!hr_host_writable(h))return IFS_FS_ACCESS;
    Hx *x=h->allocate(h->context,sizeof(*x));
    if(!x)return IFS_FS_NO_MEMORY;
    memset(x,0,sizeof(*x));
    int rc=hx_load(x,slot);
    if(!rc)rc=hx_integrity(x,0);
    if(!rc&&x->errors)rc=IFS_FS_CORRUPT;
    if(rc || (be16(x->oldmdb+10)&0x0100u))goto done;
    uint16_t attr=be16(x->oldmdb+10);
    if(attr&0x8880u){rc=IFS_FS_UNSUPPORTED;goto done;}
    /* A partially finished clean-marker write can leave the alternate
     * clean already. No other difference is accepted. */
    store16(x->mdb+10,attr|0x0100u);
    if(memcmp(x->oldalt,x->oldmdb,512)&&memcmp(x->oldalt,x->mdb,512)){
        rc=IFS_FS_CORRUPT;goto done;
    }
    uint8_t verify[512];
    uint64_t offsets[2]={x->alt,1024};
    for(unsigned i=0;i<2;i++){
        uint64_t at=offsets[i];
        if(hr_cancelled(h)){rc=IFS_FS_BUSY;break;}
        if((rc=hx_read(x,at,verify,512)))break;
        if(memcmp(verify,i?x->oldmdb:x->oldalt,512)){rc=IFS_FS_BUSY;break;}
        if((rc=hx_write(x,at,x->mdb,512))||(rc=hr_flush(h))||
           (rc=hx_read(x,at,verify,512)))break;
        if(memcmp(verify,x->mdb,512)){rc=IFS_FS_IO_ERROR;break;}
    }
    if(!rc)*repaired=1;
    else slot->mutation_fault=1;
done:
    hx_dispose(x);h->release(h->context,x);return rc;
}
static int hr_recover(void *volume,uint32_t flags,uint64_t *repaired)
{
    if(!repaired)return IFS_FS_INVALID;
    *repaired=0u;
    if(flags)return IFS_FS_INVALID;
    HfsMount *slot;int rc=acquire_mount(volume,&slot);
    if(rc!=IFS_FS_OK)return rc;
    if(!slot->writable)return release_mount(slot,IFS_FS_ACCESS);
    if(slot->reloc_plan)return release_mount(slot,IFS_FS_BUSY);
    if(slot->mutation_fault)return release_mount(slot,IFS_FS_IO_ERROR);
    HrGeometry g;HrFile f;int state=0;
    rc=hr_journal_read(&slot->host,&g,&f,&state);
    if(rc!=IFS_FS_OK)return release_mount(slot,rc);
    if(!state){
        rc=hr_check_unmount(slot,repaired);return release_mount(slot,rc);
    }
    if(state==2) {
        rc=hr_replay(&slot->host,&g,&f);
        if(rc!=IFS_FS_OK)return release_mount(slot,rc);
        ++slot->mount_recovered;
    }
    rc=hr_refresh(slot);
    if(rc!=IFS_FS_OK)return release_mount(slot,rc);
    slot->reloc_state=1u;*repaired=slot->mount_recovered;slot->mount_recovered=0u;
    return release_mount(slot,IFS_FS_OK);
}
static void hr_release(void *volume,void *token)
{
    HfsMount *slot;
    if(acquire_mount(volume,&slot)!=IFS_FS_OK)return;
    if(hr_get(slot,token))hr_drop_plan(slot);
    (void)release_mount(slot,IFS_FS_OK);
}
