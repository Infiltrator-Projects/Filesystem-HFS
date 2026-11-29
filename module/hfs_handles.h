/* SPDX-License-Identifier: GPL-3.0-or-later
 * CNID-bound handles. Classic HFS does not use POSIX hidden hard links:
 * removing an open object returns BUSY; renaming retains its CNID.
 * Each token is globally non-recycled and belongs to a single mount.
 */
static HxHandle *hx_handle(HfsMount *s,void *token,unsigned dir)
{
    for(HxHandle *h=s->handles;h;h=h->next)
        if(h->token==(uintptr_t)token&&h->dir==dir)return h;
    return NULL;
}
static int hx_open_common(void *v,const char *path,uint32_t flags,unsigned dir,void **out)
{
    if(!out||!path||(!dir&&!ifs_fs_open_flags_valid(flags)))return IFS_FS_INVALID;
    *out=NULL;
    HfsMount *s;Hx *x;int rc=hx_session(v,&s,&x,!!(flags&IFS_FS_OPEN_WRITE),0);if(rc)return rc;
    HxRec *r=NULL;rc=hx_record_path(x,path,&r);
    HxHandle *h=NULL;
    if(rc==IFS_FS_NOT_FOUND&&(flags&IFS_FS_OPEN_CREATE))rc=IFS_FS_OK;
    else if(!rc&&r&&(flags&IFS_FS_OPEN_EXCLUSIVE))rc=IFS_FS_EXISTS;
    if(!rc&&r&&hx_value(r)[0]!=(dir?1:2))rc=IFS_FS_INVALID;
    if(!rc&&r&&(flags&IFS_FS_OPEN_WRITE)&&(hx_value(r)[2]&1))rc=IFS_FS_ACCESS;
    if(!rc){
        h=hx_alloc(x,sizeof(*h));if(!h)rc=IFS_FS_NO_MEMORY;
        else{
            memset(h,0,sizeof(*h));lock_registry();
            if(next_token==UINTPTR_MAX)rc=IFS_FS_NO_SPACE;else h->token=++next_token;
            unlock_registry();
        }
    }
    if(!rc&&!r){
        rc=hx_create(x,path,IFS_FS_ENTRY_FILE);
        if(!rc)rc=hx_record_path(x,path,&r);
        if(!rc)rc=hx_commit(x);
    }else if(!rc&&(flags&IFS_FS_OPEN_TRUNCATE)){
        rc=hx_data_rec(x,r,0,0,NULL,0,1);if(!rc)rc=hx_commit(x);
    }
    if(!rc){h->id=hx_id(r);h->flags=flags;h->dir=dir;h->next=s->handles;s->handles=h;*out=(void*)h->token;}
    else hx_free(x,h);
    return hx_end(s,x,rc);
}
static int hx_open(void *v,const char *p,uint32_t f,void **h){return hx_open_common(v,p,f,0,h);}
static int hx_open_dir(void *v,const char *p,void **h){return hx_open_common(v,p,IFS_FS_OPEN_READ,1,h);}
static int hx_close_common(void *v,void *token,unsigned dir)
{
    HfsMount *s;int rc=acquire_mount(v,&s);if(rc)return rc;
    HxHandle **p=&s->handles;
    while(*p&&((*p)->token!=(uintptr_t)token||(*p)->dir!=dir))p=&(*p)->next;
    if(!*p)rc=IFS_FS_INVALID;
    else{HxHandle *h=*p;*p=h->next;s->host.release(s->host.context,h);}
    return release_mount(s,rc);
}
static int hx_close(void *v,void *h){return hx_close_common(v,h,0);}
static int hx_close_dir(void *v,void *h){return hx_close_common(v,h,1);}
static int hx_pread(void *v,void *token,uint64_t off,void *buf,uint32_t cap,uint32_t *read)
{
    if(!read||(!buf&&cap))return IFS_FS_INVALID;
    *read=0;HfsMount *s;Hx *x;int rc=hx_session(v,&s,&x,0,0);if(rc)return rc;
    HxHandle *h=hx_handle(s,token,0);
    if(!h)rc=IFS_FS_INVALID;
    else if(!(h->flags&IFS_FS_OPEN_READ))rc=IFS_FS_ACCESS;
    else{
        HxRec *r=hx_byid(x,h->id);
        if(!r||hx_value(r)[0]!=2)rc=IFS_FS_CORRUPT;
        else{
            uint8_t *d=hx_value(r);uint64_t size=be32(d+26);
            uint32_t n=off>=size?0:(size-off<cap?(uint32_t)(size-off):cap);
            HxFork f={0};
            if(n){rc=hx_file_fork(x,d,0,&f);if(!rc)rc=hx_fread(x,&f,off,buf,n);hx_fork_free(x,&f);}
            if(!rc)*read=n;
        }
    }
    return hx_end(s,x,rc);
}
static int hx_handle_write(void *v,void *token,uint64_t off,const void *buf,uint32_t n,int resize)
{
    HfsMount *s;Hx *x;int rc=hx_session(v,&s,&x,1,0);if(rc)return rc;
    HxHandle *h=hx_handle(s,token,0);
    if(!h)rc=IFS_FS_INVALID;
    else if(!(h->flags&IFS_FS_OPEN_WRITE))rc=IFS_FS_ACCESS;
    else{
        HxRec *r=hx_byid(x,h->id);
        if(!r)rc=IFS_FS_CORRUPT;
        else{rc=hx_data_rec(x,r,0,off,buf,n,resize);if(!rc)rc=hx_commit(x);}
    }
    return hx_end(s,x,rc);
}
static int hx_pwrite(void *v,void *h,uint64_t off,const void *b,uint32_t n,uint32_t *written)
{
    if(!written||(!b&&n))return IFS_FS_INVALID;
    *written=0;int rc=hx_handle_write(v,h,off,b,n,0);if(!rc)*written=n;return rc;
}
static int hx_resize(void *v,void *h,uint64_t len){return hx_handle_write(v,h,len,NULL,0,1);}
static int hx_handle_sync(void *v,void *token,uint32_t flags)
{
    if(flags&~IFS_FS_SYNC_ALL)return IFS_FS_INVALID;
    HfsMount *s;int rc=acquire_mount(v,&s);if(rc)return rc;
    if(!hx_handle(s,token,0))rc=IFS_FS_INVALID;
    else if(s->writable&&s->host.flush(s->host.context))rc=IFS_FS_IO_ERROR;
    return release_mount(s,rc);
}
static int hx_next_dir(void *v,void *token,IfsFsEntryV2 *e)
{
    if(!e||e->structure_bytes<sizeof(*e)||!e->name)return IFS_FS_INVALID;
    HfsMount *s;Hx *x;int rc=hx_session(v,&s,&x,0,0);if(rc)return rc;
    HxHandle *h=hx_handle(s,token,1);
    if(!h)rc=IFS_FS_INVALID;
    else{
        rc=IFS_FS_END;uint32_t k=0;
        for(uint32_t i=0;i<x->cat.n;++i){
            HxRec *r=&x->cat.r[i];uint8_t *d=hx_value(r);
            if(be32(r->raw+2)!=h->id||d[0]>2)continue;
            if(k++!=h->index)continue;
            uint32_t n=0;rc=hfs_name_decode(r->raw+7,r->raw[6],e->name,e->name_capacity,&n,1);
            if(!rc){e->name_bytes=n;e->type=d[0]==1?IFS_FS_ENTRY_DIRECTORY:IFS_FS_ENTRY_FILE;
                e->size_bytes=d[0]==1?0:be32(d+26);e->attributes=d[0]==1?be16(d+2):d[2];++h->index;}
            break;
        }
    }
    return hx_end(s,x,rc);
}
static const IfsFsHandlesV2 hx_handles_ops={
    .header={IFS_FS_GROUP_ABI_V2,sizeof(hx_handles_ops),IFS_FS_GROUP_HANDLES,0,IFS_FS_HANDLE_ALL},
    .open=hx_open,.close=hx_close,.pread=hx_pread,.pwrite=hx_pwrite,.resize=hx_resize,.sync=hx_handle_sync,
    .open_dir=hx_open_dir,.next_dir=hx_next_dir,.close_dir=hx_close_dir
};
