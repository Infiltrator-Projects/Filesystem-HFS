/* SPDX-License-Identifier: GPL-3.0-or-later
 * Classic HFS catalogue B-tree and fork extents, read-only Common V2.
 * Disk offsets and record layouts follow the original HFS volume format.
 * Supports catalogues and data forks represented by their inline three
 * extents; extent overflow and unsupported names fail closed.
 */
#include "hfs_catalog_v2.h"
#include "hfs_names.h"
#include <stdint.h>
#include <stddef.h>
#include <string.h>

#define HFS_MAX_NODE_BYTES 32768u
#define HFS_ROOT_ID 2u
#define HFS_RECORD_FILE 2u
#define HFS_RECORD_DIRECTORY 1u

typedef struct {
    uint32_t parent, id, length, physical,resource_length,resource_physical;
    uint8_t type, name_length;
    uint8_t name[31];
    HfsExtentV2 extents[3],resource[3];
} CataloguedEntry;

static uint16_t be16(const uint8_t *p)
{ return (uint16_t)(((uint16_t)p[0] << 8) | p[1]); }
static uint32_t be32(const uint8_t *p)
{ return ((uint32_t)p[0]<<24) | ((uint32_t)p[1]<<16) |
         ((uint32_t)p[2]<<8) | p[3]; }

static int media_read(const IfsFsHostRuntimeV2 *host, uint64_t offset,
                      void *buffer, uint32_t bytes)
{
    if (!host || !buffer || offset>host->volume_bytes ||
        bytes>host->volume_bytes-offset) return IFS_FS_CORRUPT;
    return ifs_fs_host_read_bytes_v2(host, offset, buffer, bytes);
}

static int checked_extent(const HfsCatalogueV2 *volume,
                          const HfsExtentV2 *extent)
{
    if (extent->block_start>volume->allocation_blocks ||
        extent->block_count>volume->allocation_blocks-extent->block_start)
        return IFS_FS_CORRUPT;
    return IFS_FS_OK;
}
static int fork_read_n(const HfsCatalogueV2 *v, const HfsExtentV2 *extents,uint32_t count,
                     uint64_t logical_bytes, uint64_t offset,
                     void *buffer, uint32_t bytes)
{
    uint64_t end;
    uint8_t *out = buffer;
    if (!v || (!buffer && bytes) || offset>logical_bytes ||
        bytes>logical_bytes-offset) return IFS_FS_INVALID;
    if (!bytes) return IFS_FS_OK;
    end = offset + bytes;
    uint64_t base = 0;
    for (uint32_t i=0; i<count; ++i) {
        const HfsExtentV2 *ext = &extents[i];
        if (checked_extent(v,ext)!=IFS_FS_OK) return IFS_FS_CORRUPT;
        uint64_t len = (uint64_t)ext->block_count*v->allocation_bytes;
        if (base<=offset && offset<base+len) {
            uint64_t take = len-(offset-base);
            if (take>end-offset) take=end-offset;
            uint64_t position = v->allocation_start +
                (uint64_t)ext->block_start*v->allocation_bytes+(offset-base);
            int rc = media_read(v->host,position,out,(uint32_t)take);
            if (rc!=IFS_FS_OK) return rc;
            out += take;
            offset += take;
            if (offset==end) return IFS_FS_OK;
        }
        if (base>UINT64_MAX-len) return IFS_FS_CORRUPT;
        base += len;
    }
    return IFS_FS_CORRUPT;
}

static int tree_read(const HfsCatalogueV2 *v, uint64_t off,
                     void *out, uint32_t bytes)
{
    return fork_read_n(v,v->catalogue_all?v->catalogue_all:v->catalogue_extents,
        v->catalogue_all?v->catalogue_count:3u,v->catalogue_size,off,out,bytes);
}
static int bit_used(const HfsCatalogueV2 *v, uint32_t block)
{
    /* The mount owns one immutable, verified MSB-first allocation bitmap.
     * File read chunks must not re-read all bitmap sectors per operation. */
    if (!v || !v->allocation_bitmap || block>=v->allocation_blocks ||
        (block>>3u)>=v->bitmap_bytes) return IFS_FS_CORRUPT;
    return (v->allocation_bitmap[block>>3u] &
            (0x80u>>(block&7u))) ? IFS_FS_OK : IFS_FS_CORRUPT;
}
void hfs_catalogue_close_v2(HfsCatalogueV2 *v)
{
    if (!v) return;
    if (v->allocation_bitmap && v->host)
        v->host->release(v->host->context,v->allocation_bitmap);
    if(v->catalogue_all&&v->host)v->host->release(v->host->context,v->catalogue_all);
    memset(v,0,sizeof(*v));
}
static int check_allocated_extents(const HfsCatalogueV2 *v,
                                   const HfsExtentV2 ext[3],
                                   uint64_t used_bytes,int repair)
{
    uint64_t span=0;
    for (unsigned i=0;i<3;++i) {
        if (checked_extent(v,&ext[i])!=IFS_FS_OK) return IFS_FS_CORRUPT;
        uint64_t size=(uint64_t)ext[i].block_count*v->allocation_bytes;
        for (uint32_t b=0;b<ext[i].block_count;++b) {
            int rc=bit_used(v,ext[i].block_start+b);
            if (rc!=IFS_FS_OK&&!repair) return rc;
        }
        if (span>UINT64_MAX-size) return IFS_FS_CORRUPT;
        span+=size;
    }
    return used_bytes>span ? IFS_FS_UNSUPPORTED : IFS_FS_OK;
}
/* Classic HFS extent overflow keys are (file CNID, fork type, logical
 * allocation block). Bootstrap the overflow file from its MDB extents,
 * then require a unique exact continuation at every native boundary. */
static int overflow_find(const HfsCatalogueV2 *v,uint32_t id,uint8_t fork,uint32_t logical,HfsExtentV2 out[3])
{
    if(!v->overflow_size||logical>65535u)return IFS_FS_CORRUPT;
    uint8_t header[64];
    int rc=fork_read_n(v,v->overflow_extents,3,v->overflow_size,0,header,sizeof header);
    if(rc)return rc;
    uint32_t node_bytes=be16(header+32),nodes=be32(header+36),cur=be32(header+24),prev=0;
    if(header[8]!=1u||node_bytes!=512u||!nodes||(uint64_t)nodes*node_bytes>v->overflow_size||
       (cur&&cur>=nodes))return IFS_FS_CORRUPT;
    uint8_t node[512];unsigned found=0;
    for(uint32_t visited=0;cur;++visited){
        if(visited>=nodes||cur>=nodes)return IFS_FS_CORRUPT;
        rc=fork_read_n(v,v->overflow_extents,3,v->overflow_size,(uint64_t)cur*512u,node,512u);
        if(rc)return rc;
        uint32_t n=be16(node+10);
        if(node[8]!=0xffu||be32(node+4)!=prev||n>248u)return IFS_FS_CORRUPT;
        for(uint32_t i=0;i<n;++i){
            uint32_t from=be16(node+510-2*i),to=be16(node+508-2*i);
            if(from<14u||to<from+20u||to>512u-2u*(n+1u)||node[from]!=7u)return IFS_FS_CORRUPT;
            const uint8_t *r=node+from;
            if(r[1]!=fork||be32(r+2)!=id||be16(r+6)!=logical)continue;
            if(found++)return IFS_FS_CORRUPT;
            for(unsigned k=0;k<3;++k){out[k].block_start=be16(r+8+4*k);out[k].block_count=be16(r+10+4*k);}
        }
        prev=cur;cur=be32(node);
    }
    return found?IFS_FS_OK:IFS_FS_CORRUPT;
}
static int fork_collect(const HfsCatalogueV2 *v,uint32_t id,uint8_t fork,
                        const HfsExtentV2 inline_ext[3],uint64_t physical,
                        HfsExtentV2 **out,uint32_t *count,int repair)
{
    if(!v||!out||!count||!v->allocation_bytes)return IFS_FS_INVALID;
    *out=NULL;*count=0;
    uint64_t need=(physical+v->allocation_bytes-1u)/v->allocation_bytes;
    if(need>v->allocation_blocks)return IFS_FS_CORRUPT;
    if(!need){for(unsigned i=0;i<3;++i)if(inline_ext[i].block_count||inline_ext[i].block_start)return IFS_FS_CORRUPT;return IFS_FS_OK;}
    HfsExtentV2 *ext=v->host->allocate(v->host->context,(size_t)need*sizeof(*ext));
    uint8_t *seen=v->host->allocate(v->host->context,v->bitmap_bytes);
    if(!ext||!seen){if(ext)v->host->release(v->host->context,ext);if(seen)v->host->release(v->host->context,seen);return IFS_FS_NO_MEMORY;}
    memset(seen,0,v->bitmap_bytes);
    HfsExtentV2 part[3];memcpy(part,inline_ext,sizeof part);
    uint32_t total=0,n=0;int rc=IFS_FS_OK;
    for(;;){
        int ended=0;uint32_t before=total;
        for(unsigned i=0;i<3;++i){
            HfsExtentV2 e=part[i];
            if(!e.block_count){if(e.block_start){rc=IFS_FS_CORRUPT;goto done;}ended=1;continue;}
            if(ended||checked_extent(v,&e)||e.block_count>need-total){rc=IFS_FS_CORRUPT;goto done;}
            for(uint32_t b=e.block_start;b<e.block_start+e.block_count;++b){
                uint8_t mask=(uint8_t)(0x80u>>(b&7u));
                if((!repair&&bit_used(v,b))||(seen[b/8u]&mask)){rc=IFS_FS_CORRUPT;goto done;}
                seen[b/8u]|=mask;
            }
            if(n&&ext[n-1].block_start+ext[n-1].block_count==e.block_start)ext[n-1].block_count+=e.block_count;
            else ext[n++]=e;
            total+=e.block_count;
        }
        if(total==need)break;
        if(ended||before==total||id==3u){rc=IFS_FS_CORRUPT;goto done;}
        rc=overflow_find(v,id,fork,total,part);if(rc)goto done;
    }
    *out=ext;*count=n;ext=NULL;
done:
    if(ext)v->host->release(v->host->context,ext);
    v->host->release(v->host->context,seen);return rc;
}
int hfs_fork_collect_v2(const HfsCatalogueV2 *v,uint32_t id,uint8_t fork,const HfsExtentV2 in[3],uint64_t physical,HfsExtentV2 **out,uint32_t *count)
{return fork_collect(v,id,fork,in,physical,out,count,0);}
int hfs_fork_collect_repair_v2(const HfsCatalogueV2 *v,uint32_t id,uint8_t fork,const HfsExtentV2 in[3],uint64_t physical,HfsExtentV2 **out,uint32_t *count)
{return fork_collect(v,id,fork,in,physical,out,count,1);}
static int catalogue_open(const IfsFsHostRuntimeV2 *host, HfsCatalogueV2 *v,int repair)
{
    uint8_t mdb[512], header[64];
    if (!host || !v || !ifs_fs_host_v2_valid(host)) return IFS_FS_INVALID;
    memset(v,0,sizeof(*v));
    v->host=host;
    int rc=media_read(host,1024u,mdb,sizeof(mdb));
    if (rc!=IFS_FS_OK) return rc;
    if (be16(mdb)!=0x4244u) return IFS_FS_NOT_FOUND;
    /* drVN is a Pascal Str27, including a one-byte length. */
    if(mdb[36]>27u)return IFS_FS_CORRUPT;
    v->label_length=mdb[36];
    memcpy(v->label,mdb+37u,v->label_length);
    v->allocation_start=(uint64_t)be16(mdb+28u)*512u;
    v->allocation_bytes=be32(mdb+20u);
    v->allocation_blocks=be16(mdb+18u);
    v->catalogue_size=be32(mdb+146u);
    v->overflow_size=be32(mdb+130u);
    if (!v->allocation_bytes || v->allocation_bytes%512u ||
        !v->allocation_blocks || v->catalogue_size<512u ||
        v->catalogue_size>host->volume_bytes ||
        v->allocation_start>host->volume_bytes) return IFS_FS_CORRUPT;
    for (unsigned i=0;i<3u;++i) {
        v->overflow_extents[i].block_start=be16(mdb+134u+4u*i);
        v->overflow_extents[i].block_count=be16(mdb+136u+4u*i);
        v->catalogue_extents[i].block_start=be16(mdb+150u+4u*i);
        v->catalogue_extents[i].block_count=be16(mdb+152u+4u*i);
    }
    v->bitmap_bytes=(v->allocation_blocks+7u)/8u;
    v->allocation_bitmap=host->allocate(host->context,v->bitmap_bytes);
    if (!v->allocation_bitmap) return IFS_FS_NO_MEMORY;
    const uint64_t bitmap_offset=(uint64_t)be16(mdb+14u)*512u;
    rc=media_read(host,bitmap_offset,v->allocation_bitmap,v->bitmap_bytes);
    if (rc!=IFS_FS_OK) {
        hfs_catalogue_close_v2(v);
        return rc;
    }
    rc=check_allocated_extents(v,v->overflow_extents,v->overflow_size,repair);
    if(!rc)rc=fork_collect(v,4u,0,v->catalogue_extents,v->catalogue_size,&v->catalogue_all,&v->catalogue_count,repair);
    if (rc!=IFS_FS_OK) {
        hfs_catalogue_close_v2(v);
        return rc;
    }
    rc=tree_read(v,0u,header,sizeof(header));
    if (rc!=IFS_FS_OK) {
        hfs_catalogue_close_v2(v);
        return rc;
    }
    if (header[8]!=1u || be16(header+10u)<1u) {
        /* The on-disk catalogue header is invalid, but the mount has
         * already allocated its verified volume bitmap. Release that
         * host-owned memory before refusing the Common V2 mount. */
        hfs_catalogue_close_v2(v);
        return IFS_FS_CORRUPT;
    }
    v->node_bytes=be16(header+32u);
    v->node_count=be32(header+36u);
    v->first_leaf=be32(header+24u);
    if (v->node_bytes<512u || v->node_bytes>HFS_MAX_NODE_BYTES ||
        (v->node_bytes&(v->node_bytes-1u)) ||
        !v->node_count ||
        (uint64_t)v->node_count*v->node_bytes>v->catalogue_size ||
        (v->first_leaf && v->first_leaf>=v->node_count)) {
        hfs_catalogue_close_v2(v);
        return IFS_FS_CORRUPT;
    }
    return IFS_FS_OK;
}
int hfs_catalogue_open_v2(const IfsFsHostRuntimeV2 *h,HfsCatalogueV2 *v){return catalogue_open(h,v,0);}
int hfs_catalogue_open_repair_v2(const IfsFsHostRuntimeV2 *h,HfsCatalogueV2 *v){return catalogue_open(h,v,1);}
static int parse_entry(const uint8_t *node, uint32_t size,
                       uint32_t start, uint32_t finish,
                       CataloguedEntry *entry)
{
    if (start<14u || finish>size || start>=finish ||
        finish-start<8u) return IFS_FS_CORRUPT;
    const uint8_t *key=node+start;
    uint8_t key_length=key[0];
    if (key_length<6u || key_length>37u ||
        (uint32_t)key_length+1u>finish-start)
        return IFS_FS_CORRUPT;
    uint8_t length=key[6];
    /* Classic HFS keys contain 6 fixed bytes followed by Pascal name
     * bytes. Native Macintosh writers may count an extra pad byte in
     * KeyLen when that total is even, for BOTH files and threads.
     * The key data itself always begins at the even byte boundary. */
    const uint32_t minimum_key=6u+length;
    if (length>31u || ((uint32_t)key_length!=minimum_key &&
        !((minimum_key&1u)==0u && (uint32_t)key_length==minimum_key+1u)))
        return IFS_FS_CORRUPT;
    uint32_t data_off=start+((uint32_t)(key_length+2u)&~1u);
    if (data_off>=finish) return IFS_FS_CORRUPT;
    memset(entry,0,sizeof(*entry));
    entry->parent=be32(key+2u);
    entry->name_length=length;
    memcpy(entry->name,key+7u,length);
    const uint8_t *record=node+data_off;
    const uint32_t available=finish-data_off;
    if (record[0]==HFS_RECORD_DIRECTORY) {
        if (available<70u) return IFS_FS_CORRUPT;
        entry->type=IFS_FS_ENTRY_DIRECTORY;
        entry->id=be32(record+6u);
        if (entry->id<2u) return IFS_FS_CORRUPT;
    } else if (record[0]==HFS_RECORD_FILE) {
        if (available<102u) return IFS_FS_CORRUPT;
        entry->type=IFS_FS_ENTRY_FILE;
        entry->id=be32(record+20u);
        entry->length=be32(record+26u);entry->physical=be32(record+30u);
        entry->resource_length=be32(record+36u);entry->resource_physical=be32(record+40u);
        if (entry->id<16u) return IFS_FS_CORRUPT;
        for (unsigned i=0;i<3;++i) {
            entry->extents[i].block_start=be16(record+74u+4u*i);
            entry->extents[i].block_count=be16(record+76u+4u*i);
            entry->resource[i].block_start=be16(record+86u+4u*i);
            entry->resource[i].block_count=be16(record+88u+4u*i);
        }
    } else if (record[0]==3u || record[0]==4u) {
        entry->type=0u; /* catalogue thread, not a child */
    } else {
        return IFS_FS_CORRUPT;
    }
    return IFS_FS_OK;
}
typedef struct {
    uint32_t parent;
    const char *name;
    uint32_t name_length, ordinal, encountered;
    CataloguedEntry result;
    int found;
} Scan;
static int key_match(const CataloguedEntry *record, const Scan *scan)
{
    if (record->parent!=scan->parent || !record->type) return 0;
    if (!scan->name) return 1;
    return hfs_name_compare(record->name,record->name_length,(const uint8_t*)scan->name,scan->name_length)==0;
}
static int catalogue_scan(const HfsCatalogueV2 *v, Scan *scan)
{
    if (!v || !scan || !v->host) return IFS_FS_INVALID;
    if (!v->first_leaf) return IFS_FS_NOT_FOUND;
    uint8_t *node=v->host->allocate(v->host->context,v->node_bytes);
    if (!node) return IFS_FS_NO_MEMORY;
    uint32_t current=v->first_leaf, previous=0u;
    int result=IFS_FS_NOT_FOUND;
    for (uint32_t visit=0u; visit<v->node_count; ++visit) {
        result=tree_read(v,(uint64_t)current*v->node_bytes,node,v->node_bytes);
        if (result!=IFS_FS_OK) break;
        uint16_t count=be16(node+10u);
        if (node[8]!=0xffu || be32(node+4u)!=previous ||
            (uint32_t)(count+1u)*2u>v->node_bytes-14u) {
            result=IFS_FS_CORRUPT; break;
        }
        for (uint32_t index=0u;index<count;++index) {
            uint32_t begin=be16(node+v->node_bytes-2u*(index+1u));
            uint32_t finish=be16(node+v->node_bytes-2u*(index+2u));
            if (finish>v->node_bytes-2u*(count+1u) ||
                begin>=finish) {result=IFS_FS_CORRUPT;goto done;}
            CataloguedEntry record;
            result=parse_entry(node,v->node_bytes,begin,finish,&record);
            if (result!=IFS_FS_OK) goto done;
            if (key_match(&record,scan)) {
                if (scan->name) {
                    /* Classic HFS catalogue parent/filename keys must be
                     * unique under the format's case-insensitive comparison.
                     * Continue through following leaves before reporting a
                     * successful pathname resolution. */
                    if (scan->found) {result=IFS_FS_CORRUPT;goto done;}
                    scan->result=record;scan->found=1;
                } else if (scan->encountered++==scan->ordinal) {
                    scan->result=record;scan->found=1;
                    result=IFS_FS_OK;goto done;
                }
            }
        }
        uint32_t next=be32(node);
        if (!next) {
            result=scan->name && scan->found ?
                   IFS_FS_OK : IFS_FS_NOT_FOUND;
            goto done;
        }
        if (next>=v->node_count || next==current) {
            result=IFS_FS_CORRUPT;goto done;
        }
        previous=current;current=next;
    }
    if (result==IFS_FS_OK) result=IFS_FS_CORRUPT; /* cyclic chain */
done:
    v->host->release(v->host->context,node);
    return result;
}
static int resolve(const HfsCatalogueV2 *v, const char *path,
                   CataloguedEntry *result)
{
    if (!path || *path!='/') return IFS_FS_INVALID;
    memset(result,0,sizeof(*result));
    result->type=IFS_FS_ENTRY_DIRECTORY;
    result->id=HFS_ROOT_ID;
    if (!path[1]) return IFS_FS_OK;
    uint32_t parent=HFS_ROOT_ID;
    const char *segment=path+1;
    for (uint32_t depth=0;depth<64u;++depth) {
        const char *end=segment;
        while (*end && *end!='/') ++end;
        size_t length=(size_t)(end-segment);
        if(!length||(length==1u&&segment[0]=='.')||
           (length==2u&&segment[0]=='.'&&segment[1]=='.'))return IFS_FS_INVALID;
        uint8_t encoded[31];uint32_t n=0;
        int converted=hfs_name_encode(segment,length,encoded,sizeof encoded,&n,1);
        if(converted)return converted;
        Scan scan={.parent=parent,.name=(const char*)encoded,.name_length=n};
        int rc=catalogue_scan(v,&scan);
        if (rc!=IFS_FS_OK) return rc;
        *result=scan.result;
        if (!*end) return IFS_FS_OK;
        if (result->type!=IFS_FS_ENTRY_DIRECTORY) return IFS_FS_NOT_FOUND;
        parent=result->id;segment=end+1;
    }
    return IFS_FS_INVALID;
}
static int entry_out(const CataloguedEntry *record, IfsFsEntryV2 *entry)
{
    if (!entry || entry->structure_bytes<sizeof(*entry) || !entry->name)
        return IFS_FS_INVALID;
    uint32_t length=0;
    int rc;
    if(record->id==2u&&record->name_length==1u&&record->name[0]=='/'){
        if(entry->name_capacity<2u)return IFS_FS_NO_SPACE;
        entry->name[0]='/';entry->name[1]=0;length=1;
    }else{
        rc=hfs_name_decode(record->name,record->name_length,entry->name,entry->name_capacity,&length,1);
        if(rc)return rc;
    }
    entry->name_bytes=length;
    entry->size_bytes=record->type==IFS_FS_ENTRY_FILE?record->length:0u;
    entry->type=record->type;
    entry->attributes=0u;
    return IFS_FS_OK;
}
int hfs_catalogue_stat_v2(const HfsCatalogueV2 *v, const char *path,
                          IfsFsEntryV2 *entry)
{
    CataloguedEntry item;
    int rc=resolve(v,path,&item);
    if (rc!=IFS_FS_OK) return rc;
    if (!path[1]) {
        item.name[0]='/';item.name_length=1u;
    }
    return entry_out(&item,entry);
}
int hfs_catalogue_list_v2(const HfsCatalogueV2 *v, const char *path,
                          uint32_t index, IfsFsEntryV2 *entry)
{
    CataloguedEntry directory;
    int rc=resolve(v,path,&directory);
    if (rc!=IFS_FS_OK) return rc;
    if (directory.type!=IFS_FS_ENTRY_DIRECTORY) return IFS_FS_INVALID;
    Scan scan={.parent=directory.id,.ordinal=index};
    rc=catalogue_scan(v,&scan);
    if (rc==IFS_FS_NOT_FOUND) return IFS_FS_END;
    if (rc!=IFS_FS_OK) return rc;
    return entry_out(&scan.result,entry);
}
int hfs_catalogue_read_v2(const HfsCatalogueV2 *v, const char *path,
                          uint64_t offset, void *output, uint32_t bytes)
{
    CataloguedEntry file;
    int rc=resolve(v,path,&file);
    if (rc!=IFS_FS_OK) return rc;
    if (file.type!=IFS_FS_ENTRY_FILE) return IFS_FS_INVALID;
    if(file.physical<file.length)return IFS_FS_CORRUPT;
    HfsExtentV2 *ext=NULL;uint32_t count=0;
    rc=hfs_fork_collect_v2(v,file.id,0,file.extents,file.physical,&ext,&count);
    if(!rc)rc=fork_read_n(v,ext,count,file.length,offset,output,bytes);
    if(ext)v->host->release(v->host->context,ext);
    return rc;
}
/* Return complete logical data-fork extents, not allocated slack. Validate
 * the entire fork before publishing any page: overflow records are not
 * yet supported and must never masquerade as an EOF or a partial map.
 * The read path and the map share pathname and bitmap validation. */
int hfs_catalogue_map_v2(const HfsCatalogueV2 *v,const char *path,
                         uint64_t first,IfsFsExtentV2 *out,uint32_t capacity,
                         uint32_t *count)
{
    if(!count)return IFS_FS_INVALID;
    *count=0u;
    if(!v || !out || !capacity)return IFS_FS_INVALID;
    CataloguedEntry file;
    int rc=resolve(v,path,&file);
    if(rc!=IFS_FS_OK)return rc;
    if(file.type!=IFS_FS_ENTRY_FILE)return IFS_FS_INVALID;
    if(file.physical<file.length)return IFS_FS_CORRUPT;
    HfsExtentV2 *ext=NULL;uint32_t n=0;
    rc=hfs_fork_collect_v2(v,file.id,0,file.extents,file.physical,&ext,&n);
    if(rc)return rc;
    uint64_t logical=0,ordinal=0;
    for(uint32_t i=0;i<n&&logical<file.length;++i){
        uint64_t bytes=(uint64_t)ext[i].block_count*v->allocation_bytes;
        if(bytes>file.length-logical)bytes=file.length-logical;
        if(ordinal++>=first&&*count<capacity)
            out[(*count)++]=(IfsFsExtentV2){.logical_offset=logical,
                .physical_offset=v->allocation_start+(uint64_t)ext[i].block_start*v->allocation_bytes,.length=bytes};
        logical+=bytes;
    }
    if(ext)v->host->release(v->host->context,ext);
    if(logical!=file.length){*count=0;return IFS_FS_CORRUPT;}
    return *count?IFS_FS_OK:IFS_FS_END;
}
