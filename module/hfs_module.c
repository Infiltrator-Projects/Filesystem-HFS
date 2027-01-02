/* SPDX-License-Identifier: GPL-3.0-or-later
 * Classic HFS Common V2 native reader: validated MDB/bitmap, genuine catalog
 * B-tree lookup, directory enumeration and checked read-only data forks.
 * Hosted and freestanding profiles share the same format-owned implementation.
 * Hosted creation and append are bounded to the native formatter's flat-root
 * profile. Hosted native relocation uses a formatter-owned redo journal.
 */
#include <infiltratr/filesystem_module_v2.h>
#include "filesystem_partition_provider_v2.h"
#include "hfs_catalog_v2.h"
#include "hfs_names.h"
#include <stdint.h>
#include <stdatomic.h>
#include <stddef.h>
#include <string.h>

static uint16_t be16(const unsigned char *p)
{
    return (uint16_t)(((uint16_t)p[0]<<8)|(uint16_t)p[1]);
}
static uint32_t be32(const unsigned char *p)
{
    return ((uint32_t)p[0]<<24)|((uint32_t)p[1]<<16)|
           ((uint32_t)p[2]<<8)|(uint32_t)p[3];
}
/* Classic HFS MDB is at partition-relative offset 1024. A wrapped HFS+
 * image has the classic BD signature but is not a classic HFS volume. */
static int examine(const IfsFsHostRuntimeV2 *host,uint32_t *variant,
                   IfsFsVolumeInfoV2 *details,int repair)
{
    unsigned char mdb[512];
    uint64_t bitmap_start,allocation,physical,bitmap_end;
    uint32_t block_bytes;
    uint16_t blocks,bitmap,first,free_blocks;
    if(!variant)return IFS_FS_INVALID;
    *variant=0u;
    if(!ifs_fs_host_v2_valid(host))return IFS_FS_INVALID;
    if(host->volume_bytes<1536u)return IFS_FS_NOT_FOUND;
    {
        /* The MDB is at byte 1024, not necessarily a sector boundary.
         * Common V2 makes the authenticated physical reads sector-aligned. */
        int rc=ifs_fs_host_read_bytes_v2(host,1024u,mdb,(uint32_t)sizeof(mdb));
        if(rc!=IFS_FS_OK)return rc;
    }
    if(be16(mdb)!=UINT16_C(0x4244))return IFS_FS_NOT_FOUND;
    if(be16(mdb+124u)==UINT16_C(0x482b) ||
       be16(mdb+124u)==UINT16_C(0x4858))
        return IFS_FS_UNSUPPORTED; /* HFS+ or HFSX wrapper */
    bitmap=be16(mdb+14u);
    blocks=be16(mdb+18u);
    block_bytes=be32(mdb+20u);
    first=be16(mdb+28u);
    free_blocks=be16(mdb+34u);
    if(!bitmap || !blocks || free_blocks>blocks || !first ||
       block_bytes<512u || block_bytes%512u)
        return IFS_FS_CORRUPT;
    bitmap_start=(uint64_t)bitmap*512u;
    allocation=(uint64_t)first*512u;
    physical=(uint64_t)blocks*block_bytes;
    if(bitmap_start<1536u || bitmap_start>=allocation ||
       allocation>host->volume_bytes ||
       physical>host->volume_bytes-allocation)
        return IFS_FS_CORRUPT;
    bitmap_end=bitmap_start+((uint64_t)blocks+7u)/8u;
    if(bitmap_end>allocation)
        return IFS_FS_CORRUPT;
    /* The MDB free count is only a recorded summary. Verify it against
     * the real big-endian allocation bitmap, whose MSB-first bit 1 means
     * allocated (as in the repository's native HFS bitmap engine).
     * Reject a stale or damaged count before publishing VOLUME.QUERY. */
    const uint32_t map_bytes=((uint32_t)blocks+7u)/8u;
    unsigned char *map=host->allocate(host->context,map_bytes);
    if(!map)return IFS_FS_NO_MEMORY;
    int read_rc=ifs_fs_host_read_bytes_v2(host,bitmap_start,map,map_bytes);
    if(read_rc!=IFS_FS_OK) {
        host->release(host->context,map);
        return read_rc;
    }
    uint32_t verified_free=0u;
    for(uint32_t index=0u;index<blocks;++index)
        if(!(map[index>>3u]&(unsigned char)(0x80u>>(index&7u))))
            ++verified_free;
    host->release(host->context,map);
    if(verified_free!=free_blocks&&!repair)
        return IFS_FS_CORRUPT;
    *variant=1u;
    if(details) {
        details->structure_bytes=sizeof(*details);
        details->variant=1u;
        details->max_name_bytes=93u; /* 31 native characters, at most 3 UTF-8 bytes each */
        details->block_bytes=block_bytes;
        details->total_bytes=physical;
        details->free_bytes=(uint64_t)verified_free*block_bytes;
    }
    return IFS_FS_OK;
}
#ifndef IFS_HFS_FIRMWARE_BUILD
static int hr_pending_probe(const IfsFsHostRuntimeV2 *,int *);
#endif
static int probe(const IfsFsHostRuntimeV2 *host, uint32_t *variant)
{
#ifndef IFS_HFS_FIRMWARE_BUILD
    if(!variant)return IFS_FS_INVALID;
    *variant=0u;
    int pending=0;
    int rc=hr_pending_probe(host,&pending);
    if(rc!=IFS_FS_OK)return rc;
    if(pending){*variant=1u;return IFS_FS_OK;}
#endif
    return examine(host, variant, NULL,0);
}
/* Stable, non-recycled mount handles and independent per-volume B-tree
 * state. No pointer to caller stack data survives a successful mount. */
#define HFS_MAX_MOUNTS 32u
typedef struct HxHandle {struct HxHandle *next;uintptr_t token;uint32_t id,flags,index;unsigned dir;} HxHandle;
typedef struct {
    HxHandle *handles;
    uintptr_t token;
    unsigned busy, writable, mutation_fault, reloc_state;
    void *reloc_plan;
    uintptr_t reloc_generation,reloc_token;
    uint64_t mount_recovered;
    IfsFsHostRuntimeV2 host;
    IfsFsVolumeInfoV2 info;
    HfsCatalogueV2 catalog;
} HfsMount;
static HfsMount mounts[HFS_MAX_MOUNTS];
static uintptr_t next_token;
#ifndef IFS_HFS_FIRMWARE_BUILD
static unsigned formatting;
static int writable_profile(HfsMount *slot);
static int create_file(void *,const char *,uint32_t);
static int remove_file(void *,const char *);
static int rename_file(void *,const char *,const char *);
static int truncate_file(void *,const char *,uint64_t);
static int write_file(void *,const char *,uint64_t,const void *,uint32_t);
static int hr_mount_prepare(const IfsFsHostRuntimeV2 *,unsigned *,uint64_t *);
static void hr_drop_plan(HfsMount *);
static int hr_plan(void *,const char *,uint32_t,void **);
static int hr_execute(void *,void *,uint64_t *);
static int hr_verify(void *,void *);
static int hr_recover(void *,uint32_t,uint64_t *);
static void hr_release(void *,void *);
#endif
/* A short registry lock protects token allocation and exclusive per-volume
 * operation leases. The lock is never held across host I/O. A busy volume
 * returns BUSY rather than racing catalogue state or blocking a callback. */
static atomic_flag registry_guard=ATOMIC_FLAG_INIT;
static void lock_registry(void)
{
    while (atomic_flag_test_and_set_explicit(&registry_guard,memory_order_acquire)) {}
}
static void unlock_registry(void)
{
    atomic_flag_clear_explicit(&registry_guard,memory_order_release);
}
static int acquire_mount(void *handle,HfsMount **out)
{
    int rc=IFS_FS_INVALID;
    *out=NULL;
    if (!handle) return rc;
    lock_registry();
    for (unsigned i=0;i<HFS_MAX_MOUNTS;++i) {
        if (mounts[i].token!=(uintptr_t)handle) continue;
        if (mounts[i].busy) rc=IFS_FS_BUSY;
        else {
            mounts[i].busy=1u;
            *out=&mounts[i];
            rc=IFS_FS_OK;
        }
        break;
    }
    unlock_registry();
    return rc;
}
static int release_mount(HfsMount *slot,int rc)
{
    lock_registry();
    slot->busy=0u;
    if(!slot->token)slot->writable=0u;
    unlock_registry();
    return rc;
}
static int mount_volume(const IfsFsHostRuntimeV2 *host, void **volume,
                        IfsFsVolumeInfoV2 *info)
{
    IfsFsVolumeInfoV2 measured={0};
    HfsMount *slot=NULL;
    uint32_t variant=0u;
    if (!volume || !info || info->structure_bytes<sizeof(*info) ||
        !ifs_fs_host_v2_valid(host)) return IFS_FS_INVALID;
    *volume=NULL;
    const unsigned writable=(host->capabilities&IFS_FS_HOST_READ_ONLY)==0u;
#ifdef IFS_HFS_FIRMWARE_BUILD
    if(writable)return IFS_FS_ACCESS;
#else
    if(writable && (!(host->capabilities&IFS_FS_HOST_EXCLUSIVE) ||
       !(host->capabilities&IFS_FS_HOST_DURABLE)))return IFS_FS_ACCESS;
#endif
    lock_registry();
#ifndef IFS_HFS_FIRMWARE_BUILD
    if(formatting){unlock_registry();return IFS_FS_BUSY;}
#endif
    /* No stable media identity exists in this ABI: serialize writable leases
     * against all live mounts, including a mount whose callbacks are active. */
    for(unsigned i=0;i<HFS_MAX_MOUNTS;++i)
        if((mounts[i].token || mounts[i].busy) && (writable || mounts[i].writable)) {
            unlock_registry();return IFS_FS_BUSY;
        }
    for (unsigned i=0;i<HFS_MAX_MOUNTS;++i)
        if (!mounts[i].token && !mounts[i].busy) {
            slot=&mounts[i];
            break;
        }
    if (!slot || next_token==UINTPTR_MAX) {
        unlock_registry();
        return IFS_FS_BUSY;
    }
    /* Reserve the stable slot before opening the catalogue, but do not
     * publish its token until the native reader has fully initialized. */
    slot->busy=1u;
    slot->writable=writable;
    slot->mutation_fault=0u;
    const uintptr_t token=++next_token;
    unlock_registry();
    /* Reserve the slot before any media read: a reentrant formatter must
     * not replace the MDB between geometry inspection and catalogue open. */
    int rc;
#ifndef IFS_HFS_FIRMWARE_BUILD
    rc=hr_mount_prepare(host,&slot->reloc_state,&slot->mount_recovered);
    if(rc!=IFS_FS_OK)return release_mount(slot,rc);
#endif
    rc=examine(host,&variant,&measured,0);
#ifndef IFS_HFS_FIRMWARE_BUILD
    if(rc==IFS_FS_CORRUPT&&writable){rc=examine(host,&variant,&measured,1);if(!rc)slot->mutation_fault=1;}
#endif
    if (rc!=IFS_FS_OK) return release_mount(slot,rc);
    /* The Common V2 host structure is size-versioned. Copy only the
     * caller-supplied prefix; never read unowned extension bytes. */
    memset(&slot->host,0,sizeof(slot->host));
    size_t host_bytes=host->structure_bytes<sizeof(slot->host)?
        host->structure_bytes:sizeof(slot->host);
    memcpy(&slot->host,host,host_bytes);
    slot->host.structure_bytes=(uint32_t)host_bytes;
    slot->info=measured;
    rc=hfs_catalogue_open_v2(&slot->host,&slot->catalog);
#ifndef IFS_HFS_FIRMWARE_BUILD
    if(rc==IFS_FS_CORRUPT&&writable){rc=hfs_catalogue_open_repair_v2(&slot->host,&slot->catalog);if(!rc)slot->mutation_fault=1;}
#endif
    if (rc!=IFS_FS_OK) {
        slot->host=(IfsFsHostRuntimeV2){0};
        slot->info=(IfsFsVolumeInfoV2){0};
        return release_mount(slot,rc);
    }
    #ifndef IFS_HFS_FIRMWARE_BUILD
    if(writable && writable_profile(slot)!=IFS_FS_OK) {
        hfs_catalogue_close_v2(&slot->catalog);
        slot->host=(IfsFsHostRuntimeV2){0};
        slot->info=(IfsFsVolumeInfoV2){0};
        return release_mount(slot,IFS_FS_ACCESS);
    }
#endif
    lock_registry();
    slot->token=token;
    slot->busy=0u;
    *info=measured;
    *volume=(void *)token;
    unlock_registry();
    return IFS_FS_OK;
}
static int unmount_volume(void *volume)
{
    HfsMount *slot;
    int rc=acquire_mount(volume,&slot);
    if (rc!=IFS_FS_OK) return rc;
    #ifndef IFS_HFS_FIRMWARE_BUILD
    if(slot->handles)return release_mount(slot,IFS_FS_BUSY);
    hr_drop_plan(slot);
    #endif
    hfs_catalogue_close_v2(&slot->catalog);
    slot->host=(IfsFsHostRuntimeV2){0};
    slot->info=(IfsFsVolumeInfoV2){0};
    lock_registry();
    slot->token=0u;
    slot->writable=0u;
    slot->mutation_fault=0u;
    slot->busy=0u;
    unlock_registry();
    return IFS_FS_OK;
}
static int query_volume(void *volume,IfsFsVolumeInfoV2 *info)
{
    HfsMount *slot;
    if (!info || info->structure_bytes<sizeof(*info)) return IFS_FS_INVALID;
    int rc=acquire_mount(volume,&slot);
    if (rc!=IFS_FS_OK) return rc;
    *info=slot->info;
    return release_mount(slot,IFS_FS_OK);
}
static int stat_file(void *volume,const char *path,IfsFsEntryV2 *entry)
{
    HfsMount *slot;
    int rc=acquire_mount(volume,&slot);
    if (rc!=IFS_FS_OK) return rc;
    return release_mount(slot,hfs_catalogue_stat_v2(&slot->catalog,path,entry));
}
static int list_file(void *volume,const char *path,uint32_t index,
                     IfsFsEntryV2 *entry)
{
    HfsMount *slot;
    int rc=acquire_mount(volume,&slot);
    if (rc!=IFS_FS_OK) return rc;
    return release_mount(slot,hfs_catalogue_list_v2(&slot->catalog,path,index,entry));
}
static int read_file(void *volume,const char *path,uint64_t offset,
                     void *destination,uint32_t length)
{
    HfsMount *slot;
    int rc=acquire_mount(volume,&slot);
    if (rc!=IFS_FS_OK) return rc;
    return release_mount(slot,hfs_catalogue_read_v2(&slot->catalog,path,offset,destination,length));
}
static int map_file(void *volume,const char *path,uint64_t first,
                    IfsFsExtentV2 *out,uint32_t capacity,uint32_t *count)
{
    if(!count)return IFS_FS_INVALID;
    *count=0u;
    HfsMount *slot;
    int rc=acquire_mount(volume,&slot);
    if(rc!=IFS_FS_OK)return rc;
    return release_mount(slot,hfs_catalogue_map_v2(&slot->catalog,path,
                         first,out,capacity,count));
}
static const IfsFsDefragOpsV2 defrag_ops={
    .header={IFS_FS_GROUP_ABI_V2,sizeof(IfsFsDefragOpsV2),
             IFS_FS_GROUP_DEFRAG,0u,
#ifdef IFS_HFS_FIRMWARE_BUILD
             IFS_FS_DEFRAG_MAP},
#else
             IFS_FS_DEFRAG_ALL},
#endif
    .map=map_file
#ifndef IFS_HFS_FIRMWARE_BUILD
    ,.plan=hr_plan,.execute=hr_execute,.verify=hr_verify,
    .recover=hr_recover,.release_plan=hr_release
#endif
};
#include "filesystem_identity_v2.h"

/* An HFS wrapper exclusively identifies its embedded HFS+ or HFSX volume. */
static int identify_format_v2(const IfsFsHostRuntimeV2 *h)
{
    uint8_t b[126];
    int rc = ifs_id_read(h, 1024u, b, sizeof b);
    if (rc) return rc;
    const uint16_t sig = ifs_id_be16(b), inner = ifs_id_be16(b+124);
    const int embedded = inner == 0x482bu || inner == 0x4858u;
    return sig == 0x4244u && !embedded ? IFS_FS_OK : IFS_FS_NOT_FOUND;
}

static const IfsFsIdentityCoreV2 core={
    {
        .header={IFS_FS_GROUP_ABI_V2,sizeof(IfsFsIdentityCoreV2),
                 IFS_FS_GROUP_CORE,0u,
                 IFS_FS_CORE_PROBE|IFS_FS_CORE_MOUNT|
                 IFS_FS_CORE_STAT|IFS_FS_CORE_LIST|IFS_FS_CORE_READ
#ifndef IFS_HFS_FIRMWARE_BUILD
                 |IFS_FS_CORE_CREATE|IFS_FS_CORE_WRITE|IFS_FS_CORE_REMOVE|IFS_FS_CORE_RENAME|IFS_FS_CORE_TRUNCATE
#endif
        },
        .probe=probe,.mount=mount_volume,.unmount=unmount_volume,
        .stat=stat_file,.directory_entry=list_file,.read=read_file
#ifndef IFS_HFS_FIRMWARE_BUILD
        ,.create=create_file,.write=write_file,.remove=remove_file,.rename=rename_file,.truncate=truncate_file
#endif
    },
    IFS_FS_IDENTITY_TAG_V2, identify_format_v2
};
#ifndef IFS_HFS_FIRMWARE_BUILD
/* Classic HFS empty-volume creation. Use 512-byte logical B-tree nodes
 * and a separately sized allocation heap. All media transfers go through
 * the Common V2 lease, including 4Kn read-modify-write of the MDB.
 * The bounded first profile uses printable MacRoman (ASCII subset). */
enum { HFS_FMT_NODE=512u, HFS_FMT_HEAP=16384u, HFS_FMT_BITMAP=8192u,
       HFS_FMT_MAP_OFFSET=4096u };
/* Linux holds the MDB buffer locked while updating the volume bitmap.
 * Don't let those two structures share the same 4 KiB buffer, even
 * on a disk advertising 512-byte sectors. drVBMSt counts 512-byte units. */
_Static_assert(HFS_FMT_MAP_OFFSET+HFS_FMT_BITMAP<=HFS_FMT_HEAP,
               "volume bitmap overlaps allocation area");
static void store16(uint8_t *p,uint32_t x)
{p[0]=(uint8_t)(x>>8);p[1]=(uint8_t)x;}
static void store32(uint8_t *p,uint32_t x)
{store16(p,x>>16);store16(p+2,x);}
static int format_write(const IfsFsHostRuntimeV2 *h,uint64_t at,const void *p,uint32_t n)
{
    if(h->cancelled && h->cancelled(h->context))return IFS_FS_BUSY;
    return ifs_fs_host_write_bytes_v2(h,at,p,n);
}
static void format_tree(uint8_t *p,uint32_t nodes,int catalog)
{
    memset(p,0,HFS_FMT_NODE);
    p[8]=1u;store16(p+10,3u);
    if(catalog) {
        store16(p+14,1u);store32(p+16,1u);store32(p+20,2u);
        store32(p+24,1u);store32(p+28,1u);
    }
    store16(p+32,HFS_FMT_NODE);store16(p+34,catalog?37u:7u);
    store32(p+36,nodes);store32(p+40,nodes-(catalog?2u:1u));
    p[248]=catalog?0xc0u:0x80u;
    store16(p+510,14u);store16(p+508,120u);
    store16(p+506,248u);store16(p+504,504u);
}
static uint32_t format_key(uint8_t *p,uint32_t parent,const char *name,uint32_t n)
{
    /* The one-byte key length excludes itself, but each record's data
     * begins on an even boundary. The reserved byte stays zero. */
    p[0]=(uint8_t)(6u+n);store32(p+2,parent);p[6]=(uint8_t)n;
    memcpy(p+7,name,n);
    return (8u+n)&~1u;
}
static int used_block(const uint8_t *map,uint32_t b)
{return (map[b/8u] & (uint8_t)(0x80u>>(b%8u)))!=0u;}
static int append_record(uint8_t *node,uint32_t *offset,uint32_t ordinal,
                         const uint8_t *record,uint32_t bytes)
{
    if(*offset>512u-2u*(ordinal+2u) ||
       bytes>512u-2u*(ordinal+2u)-*offset)return IFS_FS_NO_SPACE;
    store16(node+510u-2u*ordinal,*offset);
    memcpy(node+*offset,record,bytes);
    *offset+=bytes;
    store16(node+508u-2u*ordinal,*offset);
    return IFS_FS_OK;
}
static uint32_t mutation_time(const IfsFsHostRuntimeV2 *h)
{
    uint64_t seconds=h->realtime_ns?h->realtime_ns(h->context)/1000000000ull:0u;
    return seconds<=UINT32_MAX-2082844800u?(uint32_t)seconds+2082844800u:2082844800u;
}
#include "hfs_native_mutation.h"

#include "hfs_relocation.h"
#include "hfs_metadata.h"
#include "hfs_handles.h"
/* Validate the complete supported native catalogue and bitmap before
 * exposing allocator space, including the partition's non-data regions. */
static int allocation_map(void *volume,uint64_t first,IfsFsAllocationRangeV2 *ranges,
                          uint32_t capacity,uint32_t *written)
{
    if(!written)return IFS_FS_INVALID;
    *written=0u;
    HfsMount *slot;int rc=acquire_mount(volume,&slot);
    if(rc!=IFS_FS_OK)return rc;
    if(!ranges||!capacity||first>slot->host.volume_bytes)
        return release_mount(slot,IFS_FS_INVALID);
    if(slot->reloc_state==2u||slot->mutation_fault)
        return release_mount(slot,IFS_FS_BUSY);
    Hx *x=slot->host.allocate(slot->host.context,sizeof(*x));
    if(!x)return release_mount(slot,IFS_FS_NO_MEMORY);
    memset(x,0,sizeof(*x));rc=hx_load(x,slot);
    if(rc!=IFS_FS_OK)goto done;
    uint64_t base=slot->catalog.allocation_start,end=base+(uint64_t)x->blocks*x->unit,
             limit=slot->host.volume_bytes,at=first;
    if(end>limit){rc=IFS_FS_CORRUPT;goto done;}
    if(at==limit){rc=IFS_FS_END;goto done;}
    while(at<limit && *written<capacity){
        if(hr_cancelled(&slot->host)){rc=IFS_FS_BUSY;goto done;}
        uint64_t next;uint32_t state;
        if(at<base){next=base;state=IFS_FS_SPACE_RESERVED;}
        else if(at>=end){next=limit;state=IFS_FS_SPACE_RESERVED;}
        else {
            uint32_t block=(uint32_t)((at-base)/x->unit);
            int used=used_block(x->map,block);
            state=used?IFS_FS_SPACE_ALLOCATED:IFS_FS_SPACE_FREE;
            ++block;
            while(block<x->blocks && used_block(x->map,block)==used)++block;
            next=base+(uint64_t)block*x->unit;
        }
        ranges[(*written)++]=(IfsFsAllocationRangeV2){at,next-at,state,0u};
        at=next;
    }
done:
    hx_dispose(x);slot->host.release(slot->host.context,x);
    if(rc!=IFS_FS_OK)*written=0u;
    return release_mount(slot,rc);
}
static const IfsFsAllocationOpsV2 allocation_group={
    .header={IFS_FS_GROUP_ABI_V2,sizeof(IfsFsAllocationOpsV2),
             IFS_FS_GROUP_ALLOCATION,0u,IFS_FS_ALLOCATION_ALL},
    .map=allocation_map
};


/* Initialize the B-tree allocation map, including continuation map nodes
 * when an allocation block contains more than 2048 logical B-tree nodes. */
static int format_initial_tree(const IfsFsHostRuntimeV2 *h,uint64_t at,uint8_t *tree,uint32_t unit,int cat)
{
    uint32_t total=unit/512u,base=cat?2u:1u,maps=hx_mapnodes(total),used=base+maps;
    if(used>total)return IFS_FS_NO_SPACE;
    uint8_t *hdr=tree;store32(hdr+40,total-used);
    memset(hdr+248,0,256);
    for(uint32_t i=0;i<used&&i<2048u;++i)hdr[248+i/8u]|=(uint8_t)(0x80u>>(i%8u));
    if(maps)store32(hdr,base);
    int rc=format_write(h,at,tree,base*512u);if(rc)return rc;
    for(uint32_t i=0;i<maps;++i){
        uint8_t node[512]={0};if(i+1<maps)store32(node,base+i+1);
        node[8]=2;store16(node+10,1);store16(node+510,14);store16(node+508,506);
        uint32_t first=2048u+i*3936u;
        for(uint32_t j=0;j<3936u&&first+j<used;++j)node[14+j/8u]|=(uint8_t)(0x80u>>(j%8u));
        rc=format_write(h,at+(uint64_t)(base+i)*512u,node,512u);if(rc)return rc;
    }
    return IFS_FS_OK;
}
static int format_impl(const IfsFsHostRuntimeV2 *h,const char *label)
{
    const uint64_t available=h->volume_bytes-HFS_FMT_HEAP-1024u;
    uint32_t unit=h->volume_bytes<32ull*1024u*1024u?1024u:4096u;
    while(available/unit>UINT16_MAX)unit*=2u;
    const uint32_t blocks=(uint32_t)(available/unit);
    uint32_t n=(uint32_t)strlen(label),now=2082844800u;
    if(h->realtime_ns) {
        uint64_t t=h->realtime_ns(h->context)/1000000000ull;
        if(t<=UINT32_MAX-2082844800u)now+=(uint32_t)t;
    }
    uint8_t *tree=h->allocate(h->context,1024u);
    if(!tree)return IFS_FS_NO_MEMORY;
    uint8_t bitmap[HFS_FMT_BITMAP]={0},mdb[512]={0};
    int rc;
    /* Invalidate primary and alternate MDB before writing allocation
     * records. Zero every reserved sector ahead of the allocation heap. */
    for(uint32_t at=0u;at<HFS_FMT_HEAP;at+=sizeof(bitmap)) {
        rc=format_write(h,at,bitmap,sizeof(bitmap));
        if(rc!=IFS_FS_OK)goto done;
    }
    rc=format_write(h,h->volume_bytes-1024u,bitmap,1024u);
    if(rc!=IFS_FS_OK)goto done;
    if(h->flush(h->context)!=0){rc=IFS_FS_IO_ERROR;goto done;}

    /* Allocation blocks zero and one own the extent and catalog trees.
     * Reserve nonexistent bitmap positions so they cannot be allocated. */
    bitmap[0]=0xc0u;
    for(uint32_t bit=blocks;bit<HFS_FMT_BITMAP*8u;++bit)
        bitmap[bit/8u]|=(uint8_t)(0x80u>>(bit%8u));
    rc=format_write(h,HFS_FMT_MAP_OFFSET,bitmap,sizeof(bitmap));
    if(rc!=IFS_FS_OK)goto done;
    memset(tree,0,1024u);
    format_tree(tree,unit/HFS_FMT_NODE,0);
    rc=format_initial_tree(h,HFS_FMT_HEAP,tree,unit,0);
    if(rc!=IFS_FS_OK)goto done;
    memset(tree,0,1024u);
    format_tree(tree,unit/HFS_FMT_NODE,1);
    /* Two ordered catalogue records: root directory and its mandatory
     * thread record. The classic folder structure is 70 bytes; the
     * thread stores the parent's CNID followed by a Str31 name. */
    uint8_t *leaf=tree+HFS_FMT_NODE;
    leaf[8]=0xffu;leaf[9]=1u;store16(leaf+10,2u);
    uint32_t at=14u;store16(leaf+510,at);
    uint8_t *value=leaf+at+format_key(leaf+at,1u,label,n);
    value[0]=1u;store32(value+6,2u);
    store32(value+10,now);store32(value+14,now);
    at=(uint32_t)(value-leaf)+70u;store16(leaf+508,at);
    value=leaf+at+format_key(leaf+at,2u,"",0u);
    value[0]=3u;store32(value+10,1u);
    value[14]=(uint8_t)n;memcpy(value+15,label,n);
    at=(uint32_t)(value-leaf)+46u;store16(leaf+506,at);
    rc=format_initial_tree(h,HFS_FMT_HEAP+unit,tree,unit,1);
    if(rc!=IFS_FS_OK)goto done;
    if(h->flush(h->context)!=0){rc=IFS_FS_IO_ERROR;goto done;}

    store16(mdb,0x4244u);store32(mdb+2,now);store32(mdb+6,now);
    store16(mdb+10,0x100u);store16(mdb+14,HFS_FMT_MAP_OFFSET/512u);
    store16(mdb+16,2u);store16(mdb+18,blocks);
    store32(mdb+20,unit);store32(mdb+24,unit);
    store16(mdb+28,HFS_FMT_HEAP/512u);store32(mdb+30,16u);
    store16(mdb+34,blocks-2u);mdb[36]=(uint8_t)n;memcpy(mdb+37,label,n);
    store32(mdb+70,1u);store32(mdb+74,unit);store32(mdb+78,unit);
    store32(mdb+130,unit);store16(mdb+136,1u);
    store32(mdb+146,unit);store16(mdb+150,1u);store16(mdb+152,1u);
    /* The original boot blocks remain zero on newly formatted data media.
     * Never initialize a private recovery record in this native region. */
    rc=format_write(h,h->volume_bytes-1024u,mdb,sizeof(mdb));
    if(rc!=IFS_FS_OK)goto done;
    if(h->flush(h->context)!=0){rc=IFS_FS_IO_ERROR;goto done;}
    rc=format_write(h,1024u,mdb,sizeof(mdb));
    if(rc!=IFS_FS_OK)goto done;
    if(h->flush(h->context)!=0) {
        memset(mdb,0,sizeof(mdb));
        (void)ifs_fs_host_write_bytes_v2(h,1024u,mdb,sizeof(mdb));
        (void)ifs_fs_host_write_bytes_v2(h,h->volume_bytes-1024u,mdb,sizeof(mdb));
        (void)h->flush(h->context);rc=IFS_FS_IO_ERROR;goto done;
    }
    uint32_t observed=0u;
    rc=probe(h,&observed);
    if(rc!=IFS_FS_OK)goto done;
    if(observed!=1u){rc=IFS_FS_CORRUPT;goto done;}
    HfsCatalogueV2 check;
    rc=hfs_catalogue_open_v2(h,&check);
    if(rc==IFS_FS_OK)hfs_catalogue_close_v2(&check);
done:
    h->release(h->context,tree);
    return rc;
}
static int format_volume(const IfsFsHostRuntimeV2 *h,uint32_t variant,
                          const char *label,uint32_t flags)
{
    if(!ifs_fs_host_v2_valid(h))return IFS_FS_INVALID;
    if((h->capabilities&IFS_FS_HOST_READ_ONLY) ||
       !(h->capabilities&IFS_FS_HOST_EXCLUSIVE) ||
       !(h->capabilities&IFS_FS_HOST_DURABLE))return IFS_FS_ACCESS;
    if(variant!=1u || flags || h->logical_sector_bytes>4096u ||
       h->volume_bytes%512u || h->volume_bytes<400ull*1024u ||
       h->volume_bytes>2ull*1024u*1024u*1024u*1024u)return IFS_FS_UNSUPPORTED;
    if(!label || !*label)label="Untitled";
    uint8_t native_label[28]={0};uint32_t n=0;
    int conversion=hfs_name_encode(label,strlen(label),native_label,27u,&n,0);
    if(conversion)return conversion;
    label=(const char*)native_label;
    lock_registry();
    if(formatting){unlock_registry();return IFS_FS_BUSY;}
    for(unsigned i=0u;i<HFS_MAX_MOUNTS;++i)
        if(mounts[i].token || mounts[i].busy) {
            unlock_registry();return IFS_FS_BUSY;
        }
    formatting=1u;unlock_registry();
    const int rc=format_impl(h,label);
    lock_registry();formatting=0u;unlock_registry();
    return rc;
}
#endif

/* Classic HFS has no universal Unicode label encoding. Qualify the
 * ASCII subset rather than misreport a script-specific name as UTF-8. */
static int volume_label(void *volume,char *out,uint32_t cap,uint32_t *bytes)
{
    if(!bytes)return IFS_FS_INVALID;
    *bytes=0u;
    if(!out || !cap)return IFS_FS_INVALID;
    HfsMount *slot;
    int rc=acquire_mount(volume,&slot);
    if(rc!=IFS_FS_OK)return rc;
    rc=hfs_name_decode(slot->catalog.label,slot->catalog.label_length,out,cap,bytes,0);
    return release_mount(slot,rc);
}
static const IfsFsVolumeOpsV2 volume_ops={
    .header={IFS_FS_GROUP_ABI_V2,sizeof(IfsFsVolumeOpsV2),
             IFS_FS_GROUP_VOLUME,0u,IFS_FS_VOLUME_QUERY|IFS_FS_VOLUME_LABEL_GET
#ifndef IFS_HFS_FIRMWARE_BUILD
             |IFS_FS_VOLUME_FORMAT|IFS_FS_VOLUME_LABEL_SET|IFS_FS_VOLUME_SYNC|IFS_FS_VOLUME_CHECK|IFS_FS_VOLUME_REPAIR
#endif
    },
    .query=query_volume,.label=volume_label
#ifndef IFS_HFS_FIRMWARE_BUILD
    ,.format=format_volume,.set_label=hx_label_set,.sync=hx_sync,.check=hx_check,.repair=hx_repair
#endif
};
static const IfsFsGroupHeaderV2 *query(
    uint32_t id,uint32_t minimum,uint32_t maximum)
{
    if(minimum>IFS_FS_GROUP_ABI_V2 || maximum<IFS_FS_GROUP_ABI_V2)
        return NULL;
    if(id==IFS_FS_GROUP_CORE)return &core.base.header;
    if(id==IFS_FS_GROUP_VOLUME)return &volume_ops.header;
    if(id==IFS_FS_GROUP_DEFRAG)return &defrag_ops.header;
#ifndef IFS_HFS_FIRMWARE_BUILD
    if(id==IFS_FS_GROUP_ALLOCATION)return &allocation_group.header;
    if(id==IFS_FS_GROUP_HANDLES)return &hx_handles_ops.header;
    if(id==IFS_FS_GROUP_METADATA)return &hx_metadata_ops.header;
    if(id==IFS_FS_GROUP_STREAMS)return &hx_stream_ops.header;
    if(id==IFS_FS_GROUP_FORMAT_PROFILE)return &hx_format_ops.header;
#endif
    return NULL;
}
__attribute__((used,retain,section(".ifsmeta")))
static const char identity[]="IFS-MODULE:hfs:common2";
static const IfsPartitionModuleV2 api = {
    {
    .abi_version=IFS_FS_COMMON_ABI_V2,
    .structure_bytes=sizeof(IfsPartitionModuleV2),
    .format_id="hfs",
    #ifdef IFS_HFS_FIRMWARE_BUILD
    .runtime_profiles=IFS_FS_PROFILE_FREESTANDING|IFS_FS_PROFILE_FIRMWARE,
#else
    .runtime_profiles=(IFS_FS_PROFILE_HOSTED | IFS_FS_PROFILE_FREESTANDING | IFS_FS_PROFILE_FIRMWARE),
#endif
    .group_mask=IFS_FS_GROUP_BIT(IFS_FS_GROUP_CORE)|
                IFS_FS_GROUP_BIT(IFS_FS_GROUP_VOLUME)|
                IFS_FS_GROUP_BIT(IFS_FS_GROUP_DEFRAG)
#ifndef IFS_HFS_FIRMWARE_BUILD
                |IFS_FS_GROUP_BIT(IFS_FS_GROUP_ALLOCATION)|IFS_FS_GROUP_BIT(IFS_FS_GROUP_HANDLES)|IFS_FS_GROUP_BIT(IFS_FS_GROUP_METADATA)|
                 IFS_FS_GROUP_BIT(IFS_FS_GROUP_STREAMS)|IFS_FS_GROUP_BIT(IFS_FS_GROUP_FORMAT_PROFILE)
#endif
                ,
    .query_group=query
},
    IFS_PARTITION_PROVIDER_V2
};
__attribute__((visibility("default")))
const IfsFsModuleApiV2 *infiltrator_filesystem_api_v2(void) {return &api.base;}
