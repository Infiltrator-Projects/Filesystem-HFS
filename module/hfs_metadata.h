/* SPDX-License-Identifier: GPL-3.0-or-later
 * The classic catalogue has native Finder data, lock flags, creation,
 * modification and backup dates, and two forks. It does not have POSIX
 * uid/gid, Unix link records, arbitrary xattrs or ACLs.
 */
static int hx_session(void *volume,HfsMount **slot,Hx **out,int write,int repair)
{
    *out=NULL;
    int rc=acquire_mount(volume,slot);if(rc)return rc;
    HfsMount *v=*slot;
    if(write&&(!v->writable||!hr_host_writable(&v->host)))return release_mount(v,IFS_FS_ACCESS);
    if(write&&v->reloc_plan)return release_mount(v,IFS_FS_BUSY);
    if(write&&(v->reloc_state==2||(!repair&&v->mutation_fault)))return release_mount(v,IFS_FS_IO_ERROR);
    Hx *x=v->host.allocate(v->host.context,sizeof(*x));
    if(!x)return release_mount(v,IFS_FS_NO_MEMORY);
    memset(x,0,sizeof(*x));x->repair_mode=repair;
    rc=hx_load(x,v);
    if(rc){hx_dispose(x);v->host.release(v->host.context,x);return release_mount(v,rc);}
    *out=x;return IFS_FS_OK;
}
static int hx_end(HfsMount *slot,Hx *x,int rc)
{hx_dispose(x);slot->host.release(slot->host.context,x);return release_mount(slot,rc);}
static int hx_record_path(Hx *x,const char *path,HxRec **r)
{
    if(!path)return IFS_FS_INVALID;
    if(!strcmp(path,"/")){*r=hx_byid(x,2);return *r?IFS_FS_OK:IFS_FS_CORRUPT;}
    uint8_t name[31];uint32_t par,n;
    return hx_path(x,path,0,&par,name,&n,r);
}
static int64_t hx_decode_time(uint32_t t)
{return ((int64_t)t-INT64_C(2082844800))*INT64_C(1000000000);}
static int hx_encode_time(int64_t ns,uint32_t *out)
{
    int64_t sec=ns/INT64_C(1000000000)+INT64_C(2082844800);
    if(sec<0||sec>UINT32_MAX)return IFS_FS_INVALID;
    *out=(uint32_t)sec;return IFS_FS_OK;
}
static int hx_metadata_get(void *v,const char *path,IfsFsMetadataV2 *out)
{
    if(!out||out->structure_bytes<sizeof(*out))return IFS_FS_INVALID;
    HfsMount *slot;Hx *x;int rc=hx_session(v,&slot,&x,0,0);if(rc)return rc;
    HxRec *r;rc=hx_record_path(x,path,&r);
    if(!rc){
        uint8_t *d=hx_value(r);int dir=d[0]==1;
        *out=(IfsFsMetadataV2){.structure_bytes=sizeof(*out),
          .mask=IFS_FS_METADATA_CREATED|IFS_FS_METADATA_MODIFIED|IFS_FS_METADATA_ATTRIBUTES,
          .created_ns=hx_decode_time(be32(d+(dir?10u:44u))),
          .modified_ns=hx_decode_time(be32(d+(dir?14u:48u))),
          .attributes=dir?be16(d+2):d[2]};
    }
    return hx_end(slot,x,rc);
}
static int hx_metadata_set(void *v,const char *path,const IfsFsMetadataV2 *m)
{
    if(!m||m->structure_bytes<sizeof(*m)||!m->mask||(m->mask&~IFS_FS_METADATA_ALL))return IFS_FS_INVALID;
    if(m->mask&~(IFS_FS_METADATA_CREATED|IFS_FS_METADATA_MODIFIED|IFS_FS_METADATA_ATTRIBUTES))return IFS_FS_UNSUPPORTED;
    HfsMount *slot;Hx *x;int rc=hx_session(v,&slot,&x,1,0);if(rc)return rc;
    HxRec *r;rc=hx_record_path(x,path,&r);
    if(!rc){
        uint8_t *d=hx_value(r);int dir=d[0]==1;uint32_t time;
        if(m->mask&IFS_FS_METADATA_CREATED){rc=hx_encode_time(m->created_ns,&time);if(!rc)store32(d+(dir?10u:44u),time);}
        if(!rc&&(m->mask&IFS_FS_METADATA_MODIFIED)){rc=hx_encode_time(m->modified_ns,&time);if(!rc)store32(d+(dir?14u:48u),time);}
        if(!rc&&(m->mask&IFS_FS_METADATA_ATTRIBUTES)){
            if(dir){if(m->attributes>65535u)rc=IFS_FS_INVALID;else store16(d+2,m->attributes);}
            else{
                if(m->attributes>255u)rc=IFS_FS_INVALID;
                else d[2]=(uint8_t)((d[2]&~0x41u)|(m->attributes&0x41u)); /* preserve thread and structural bits */
            }
        }
        if(!rc)rc=hx_commit(x);
    }
    return hx_end(slot,x,rc);
}
static int hx_attribute(uint8_t *d,const char *key,uint8_t *out,uint32_t *length,int set)
{
    int dir=d[0]==1;
    if(!strcmp(key,"com.apple.FinderInfo")){
        if(set){if(*length!=32u)return IFS_FS_INVALID;memcpy(d+(dir?22u:4u),out,16);memcpy(d+(dir?38u:56u),out+16,16);}
        else{memcpy(out,d+(dir?22u:4u),16);memcpy(out+16,d+(dir?38u:56u),16);*length=32;}
        return IFS_FS_OK;
    }
    unsigned offset=0;
    if(!strcmp(key,"hfs.type")&&!dir)offset=4;
    else if(!strcmp(key,"hfs.creator")&&!dir)offset=8;
    else if(!strcmp(key,"hfs.backup-date"))offset=dir?18u:52u;
    else return IFS_FS_NOT_FOUND;
    if(set){if(*length!=4)return IFS_FS_INVALID;memcpy(d+offset,out,4);}
    else{memcpy(out,d+offset,4);*length=4;}
    return IFS_FS_OK;
}
static int hx_xget(void *v,const char *path,const char *key,void *data,uint32_t cap,uint32_t *bytes)
{
    if(!key||!bytes||(!data&&cap))return IFS_FS_INVALID;
    *bytes=0;HfsMount *slot;Hx *x;int rc=hx_session(v,&slot,&x,0,0);if(rc)return rc;
    HxRec *r;rc=hx_record_path(x,path,&r);
    uint8_t tmp[32];uint32_t n=0;
    if(!rc)rc=hx_attribute(hx_value(r),key,tmp,&n,0);
    if(!rc){*bytes=n;if(cap<n)rc=IFS_FS_NO_SPACE;else memcpy(data,tmp,n);}
    return hx_end(slot,x,rc);
}
static int hx_xset(void *v,const char *path,const char *key,const void *data,uint32_t bytes,uint32_t flags)
{
    if(!key||!data||bytes>32u||flags)return IFS_FS_INVALID;
    HfsMount *slot;Hx *x;int rc=hx_session(v,&slot,&x,1,0);if(rc)return rc;
    HxRec *r;rc=hx_record_path(x,path,&r);
    uint8_t tmp[32];memcpy(tmp,data,bytes);
    if(!rc)rc=hx_attribute(hx_value(r),key,tmp,&bytes,1);
    if(!rc)rc=hx_commit(x);
    return hx_end(slot,x,rc);
}
static const IfsFsMetadataOpsV2 hx_metadata_ops={
    .header={IFS_FS_GROUP_ABI_V2,sizeof(hx_metadata_ops),IFS_FS_GROUP_METADATA,0,
        IFS_FS_META_GET_TIMES|IFS_FS_META_SET_TIMES|IFS_FS_META_GET_XATTR|IFS_FS_META_SET_XATTR},
    .get=hx_metadata_get,.set=hx_metadata_set,.get_xattr=hx_xget,.set_xattr=hx_xset
};
static const char hx_resource[]="com.apple.ResourceFork";
static int hx_stream_list(void *v,const char *path,uint32_t index,char *name,uint32_t cap,uint32_t *bytes)
{
    if(!bytes||(!name&&cap))return IFS_FS_INVALID;
    *bytes=0;HfsMount *slot;Hx *x;int rc=hx_session(v,&slot,&x,0,0);if(rc)return rc;
    HxRec *r;rc=hx_record_path(x,path,&r);
    if(!rc){
        if(hx_value(r)[0]!=2||index)rc=IFS_FS_END;
        else if(cap<sizeof(hx_resource))rc=IFS_FS_NO_SPACE;
        else{memcpy(name,hx_resource,sizeof(hx_resource));*bytes=sizeof(hx_resource)-1u;}
    }
    return hx_end(slot,x,rc);
}
static int hx_stream_read(void *v,const char *path,const char *stream,uint64_t offset,void *data,uint32_t len,uint32_t *bytes)
{
    if(!stream||!bytes||(!data&&len))return IFS_FS_INVALID;
    *bytes=0;if(strcmp(stream,hx_resource))return IFS_FS_NOT_FOUND;
    HfsMount *slot;Hx *x;int rc=hx_session(v,&slot,&x,0,0);if(rc)return rc;
    HxRec *r;rc=hx_record_path(x,path,&r);
    if(!rc){
        uint8_t *d=hx_value(r);if(d[0]!=2)rc=IFS_FS_INVALID;
        else{
            uint32_t size=be32(d+36);
            if(offset<size&&len){
                if(len>size-offset)len=(uint32_t)(size-offset);
                HxFork f={0};rc=hx_file_fork(x,d,1,&f);
                if(!rc)rc=hx_fread(x,&f,offset,data,len);
                hx_fork_free(x,&f);if(!rc)*bytes=len;
            }
        }
    }
    return hx_end(slot,x,rc);
}
static int hx_stream_write(void *v,const char *p,const char *stream,uint64_t at,const void *data,uint32_t len,uint32_t *bytes)
{
    if(!stream||!bytes||(!data&&len))return IFS_FS_INVALID;
    *bytes=0;if(strcmp(stream,hx_resource))return IFS_FS_UNSUPPORTED;
    int rc=hx_operation(v,p,NULL,5,at,data,len);if(!rc)*bytes=len;return rc;
}
static int hx_stream_remove(void *v,const char *p,const char *stream)
{if(!stream)return IFS_FS_INVALID;return strcmp(stream,hx_resource)?IFS_FS_NOT_FOUND:hx_operation(v,p,NULL,6,0,NULL,0);}
static const IfsFsStreamsOpsV2 hx_stream_ops={
    .header={IFS_FS_GROUP_ABI_V2,sizeof(hx_stream_ops),IFS_FS_GROUP_STREAMS,0,IFS_FS_STREAM_ALL},
    .list=hx_stream_list,.read=hx_stream_read,.write=hx_stream_write,.remove=hx_stream_remove
};
static int hx_label_set(void *v,const char *label)
{
    if(!label)return IFS_FS_INVALID;
    uint8_t name[27];uint32_t n;int rc=hfs_name_encode(label,strlen(label),name,27,&n,0);if(rc)return rc;
    HfsMount *slot;Hx *x;rc=hx_session(v,&slot,&x,1,0);if(rc)return rc;
    HxRec *root=hx_byid(x,2);
    if(!root)rc=IFS_FS_CORRUPT;
    else{
        HxRec rec={0};uint32_t key=format_key(rec.raw,1,(const char*)name,n);
        rec.len=key+70u;memcpy(rec.raw+key,hx_value(root),70);
        for(uint32_t i=0;i<x->cat.n;){
            HxRec *r=&x->cat.r[i];
            if(hx_id(r)==2||(!r->raw[6]&&be32(r->raw+2)==2))hx_delete(&x->cat,i);else ++i;
        }
        rc=hx_insert(x,&x->cat,&rec,1);if(!rc)rc=hx_thread(x,2,1,name,n,1);
        if(!rc){memset(x->mdb+36,0,28);x->mdb[36]=(uint8_t)n;memcpy(x->mdb+37,name,n);rc=hx_commit(x);}
    }
    return hx_end(slot,x,rc);
}
static int hx_sync(void *volume)
{
    HfsMount *slot;int rc=acquire_mount(volume,&slot);if(rc)return rc;
    if(slot->writable&&slot->host.flush(slot->host.context))rc=IFS_FS_IO_ERROR;
    return release_mount(slot,rc);
}
/* Validate catalogue identity, parent topology, threads and valences
 * before repairing counters or reclaiming truly unowned allocations.
 * Duplicate CNIDs and ambiguous graphs never select an arbitrary winner. */
static int hx_integrity(Hx *x,int repair)
{
restart:;
    uint32_t files=0,dirs=0,rf=0,rd=0,maxid=15;
    for(uint32_t i=0;i<x->cat.n;++i){
        if(hx_cancel(x))return IFS_FS_BUSY;
        HxRec *r=&x->cat.r[i];uint8_t *d=hx_value(r);uint32_t id=hx_id(r),par=be32(r->raw+2);
        if(d[0]>2){
            HxRec *owner=hx_byid(x,par);
            if(!owner){++x->errors;if(repair){hx_delete(&x->cat,i);goto restart;}continue;}
            if(d[0]!=(hx_value(owner)[0]==1?3:4)||d[14]>31)return IFS_FS_CORRUPT;
            if(be32(d+10)!=be32(owner->raw+2)||d[14]!=owner->raw[6]||
               memcmp(d+15,owner->raw+7,d[14])){
                ++x->errors;if(repair){store32(d+10,be32(owner->raw+2));memset(d+14,0,32);d[14]=owner->raw[6];memcpy(d+15,owner->raw+7,d[14]);}
            }
            continue;
        }
        if(!id||!r->raw[6]||((id<16)&&id!=2))return IFS_FS_CORRUPT;
        for(uint32_t j=i+1;j<x->cat.n;++j)if(hx_id(&x->cat.r[j])==id)return IFS_FS_CORRUPT;
        if(id>maxid)maxid=id;
        if(id==2){if(par!=1||d[0]!=1)return IFS_FS_CORRUPT;}
        else{
            /* An absent immediate parent is unambiguous: reconnect this
             * object, preserving the entire subtree and both forks. A
             * cycle or a non-directory parent remains an unsafe graph. */
            if(!hx_byid(x,par)){
                ++x->errors;
                if(repair){
                    uint8_t name[31];static const char hex[]="0123456789ABCDEF";
                    memcpy(name,"Recovered-",10);for(unsigned k=0;k<8;++k)name[10+k]=(uint8_t)hex[(id>>(28-4*k))&15];
                    uint32_t len=18;unsigned suffix=0;
                    while(hx_find(x,2,name,len)){if(suffix==255)return IFS_FS_EXISTS;++suffix;name[18]='-';name[19]=(uint8_t)hex[suffix>>4];name[20]=(uint8_t)hex[suffix&15];len=21;}
                    HxRec copy={0};uint32_t key=format_key(copy.raw,2,(const char*)name,len);
                    copy.len=key+(d[0]==1?70u:102u);memcpy(copy.raw+key,d,copy.len-key);
                    unsigned dir=d[0]==1;if(!dir)copy.raw[key+2]|=2;
                    for(uint32_t j=0;j<x->cat.n;){HxRec *a=&x->cat.r[j];if(hx_id(a)==id||(!a->raw[6]&&be32(a->raw+2)==id))hx_delete(&x->cat,j);else ++j;}
                    int rc=hx_insert(x,&x->cat,&copy,1);if(!rc)rc=hx_thread(x,id,2,name,len,dir);if(rc)return rc;
                    goto restart;
                }
            }
            for(uint32_t p=par,k=0;p!=2;++k){
                HxRec *parent=hx_byid(x,p);
                if(!parent)break; /* immediate-parent pass reconnects the ancestor */
                if(hx_value(parent)[0]!=1||p==id||k>=x->cat.n)return IFS_FS_CORRUPT;
                p=be32(parent->raw+2);
            }
        }
        if(d[0]==1){
            uint32_t children=0;
            for(uint32_t j=0;j<x->cat.n;++j)if(be32(x->cat.r[j].raw+2)==id&&hx_value(&x->cat.r[j])[0]<=2)++children;
            if(children>32767u)return IFS_FS_CORRUPT;
            if(be16(d+4)!=children){++x->errors;if(repair)store16(d+4,children);}
            if(id!=2){++dirs;if(par==2)++rd;}
        }else{++files;if(par==2)++rf;}
        if(d[0]==1||(d[2]&2)){
            int found=0;
            for(uint32_t j=0;j<x->cat.n;++j)if(be32(x->cat.r[j].raw+2)==id&&!x->cat.r[j].raw[6]){found=1;break;}
            if(!found){
                ++x->errors;
                if(repair){uint8_t name[31];uint32_t n=r->raw[6];memcpy(name,r->raw+7,n);
                    int rc=hx_thread(x,id,par,name,n,d[0]==1);if(rc)return rc;
                    /* insertion may shift this index, so restart after
                     * the unique missing thread has been restored. */
                    goto restart;}
            }
        }
    }
    if(be16(x->mdb+12)!=rf||be16(x->mdb+82)!=rd||be32(x->mdb+84)!=files||be32(x->mdb+88)!=dirs){
        ++x->errors;if(repair){store16(x->mdb+12,rf);store16(x->mdb+82,rd);store32(x->mdb+84,files);store32(x->mdb+88,dirs);}
    }
    if(be32(x->mdb+30)<=maxid){if(maxid==UINT32_MAX)return IFS_FS_CORRUPT;++x->errors;if(repair)store32(x->mdb+30,maxid+1);}
    return IFS_FS_OK;
}
static int hx_check_common(void *volume,uint32_t flags,uint64_t *errors,int repair)
{
    if(!errors||flags)return IFS_FS_INVALID;
    *errors=0;HfsMount *slot;Hx *x;int rc=hx_session(volume,&slot,&x,repair,1);if(rc){if(rc==IFS_FS_CORRUPT)*errors=1;return rc;}
    rc=hx_integrity(x,repair);
    if(!rc&&repair&&(x->errors||slot->mutation_fault)){rc=hx_commit(x);if(!rc)slot->mutation_fault=0;}
    if(rc==IFS_FS_CORRUPT)++x->errors;
    *errors=x->errors;return hx_end(slot,x,rc);
}
static int hx_check(void *v,uint32_t f,uint64_t *n){return hx_check_common(v,f,n,0);}
static int hx_repair(void *v,uint32_t f,uint64_t *n){return hx_check_common(v,f,n,1);}
static int hx_format_profile(IfsFsFormatProfileV2 *p)
{
    if(!p||p->structure_bytes<sizeof(*p))return IFS_FS_INVALID;
    *p=(IfsFsFormatProfileV2){.structure_bytes=sizeof(*p),.flags=IFS_FS_FORMAT_ACCEPTS_LABEL,
      .format_variant=1,.probe_variant=1,.minimum_bytes=400ull*1024,
      .recommended_bytes=128ull*1024*1024,.maximum_bytes=2ull*1024*1024*1024*1024,.layout=IFS_FS_LAYOUT_MULTI_EXTENT};
    return IFS_FS_OK;
}
static const IfsFsFormatProfileOpsV2 hx_format_ops={
    .header={IFS_FS_GROUP_ABI_V2,sizeof(hx_format_ops),IFS_FS_GROUP_FORMAT_PROFILE,0,IFS_FS_FORMAT_PROFILE_DEFAULT},
    .get_default=hx_format_profile
};
