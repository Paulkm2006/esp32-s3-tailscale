#include "ml_derp_map.h"
#include <string.h>
#ifdef ESP_PLATFORM
#include "lwip/sockets.h"
#else
#include <arpa/inet.h>
#endif

bool ml_derp_parse_region_id(const char *text,uint16_t *region) {
    if(!text || !*text || !region) return false;
    unsigned n=0;
    for(const char *p=text;*p;++p) {
        if(*p<'0' || *p>'9') return false;
        n=n*10+(unsigned)(*p-'0'); if(n>65535) return false;
    }
    if(!n) return false;
    *region=(uint16_t)n; return true;
}
static bool number(const cJSON *v,int min,int max,int *out) {
    if(!cJSON_IsNumber(v) || v->valuedouble<min || v->valuedouble>max || v->valuedouble!=(int)v->valuedouble) return false;
    *out=(int)v->valuedouble; return true;
}
static bool text_field(const cJSON *obj,const char *key,char *dest,size_t capacity) {
    const cJSON *v=cJSON_GetObjectItemCaseSensitive(obj,key);
    if(!v || cJSON_IsNull(v)) { dest[0]=0; return true; }
    if(!cJSON_IsString(v) || strlen(v->valuestring)>=capacity) return false;
    for(const unsigned char *p=(const unsigned char *)v->valuestring;*p;++p) if(*p<=32 || *p>=127) return false;
    strcpy(dest,v->valuestring); return true;
}
static bool parse_region(const cJSON *obj,ml_derp_region_t *r) {
    int id;
    if(!cJSON_IsObject(obj) || !number(cJSON_GetObjectItemCaseSensitive(obj,"RegionID"),1,65535,&id)) return false;
    memset(r,0,sizeof(*r));r->region_id=(uint16_t)id;
    if(!text_field(obj,"RegionCode",r->code,sizeof(r->code))) r->code[0]=0;
    r->avoid=cJSON_IsTrue(cJSON_GetObjectItemCaseSensitive(obj,"Avoid"));
    const cJSON *nodes=cJSON_GetObjectItemCaseSensitive(obj,"Nodes"),*v;
    if(!cJSON_IsArray(nodes)) return true;
    cJSON_ArrayForEach(v,nodes) {
        if(r->node_count==ML_MAX_DERP_NODES) break;
        ml_derp_node_t node={.stun_port=3478,.derp_port=443};
        if(!text_field(v,"HostName",node.hostname,sizeof(node.hostname)) || !node.hostname[0]) continue;
        bool valid_host=true;
        for(const char *p=node.hostname;*p;++p) if(!((*p>='a'&&*p<='z') || (*p>='A'&&*p<='Z') || (*p>='0'&&*p<='9') || *p=='.' || *p=='-' || *p==':')) valid_host=false;
        if(!valid_host) continue;
        unsigned char address[16];
        if(!text_field(v,"IPv4",node.ipv4,sizeof(node.ipv4)) || (node.ipv4[0] && inet_pton(AF_INET,node.ipv4,address)!=1)) strcpy(node.ipv4,"none");
        if(!text_field(v,"IPv6",node.ipv6,sizeof(node.ipv6)) || (node.ipv6[0] && inet_pton(AF_INET6,node.ipv6,address)!=1)) strcpy(node.ipv6,"none");
        const cJSON *port=cJSON_GetObjectItemCaseSensitive(v,"DERPPort");int p;
        if(port && !cJSON_IsNull(port)) {
            if(!number(port,0,65535,&p)) continue;
            if(p) node.derp_port=(uint16_t)p;
        }
        port=cJSON_GetObjectItemCaseSensitive(v,"STUNPort");
        if(port && !cJSON_IsNull(port)) {
            if(!number(port,-1,65535,&p)) continue;
            node.stun_disabled=p<0;
            if(p>0) node.stun_port=(uint16_t)p;
        }
        node.stun_only=cJSON_IsTrue(cJSON_GetObjectItemCaseSensitive(v,"STUNOnly"));
        const cJSON *cert=cJSON_GetObjectItemCaseSensitive(v,"CertName");
        node.unsupported_cert=cert && !cJSON_IsNull(cert) && (!cJSON_IsString(cert) || (cert->valuestring[0] && strcmp(cert->valuestring,node.hostname)));
        r->nodes[r->node_count++]=node;
    }
    return true;
}
bool ml_derp_map_parse(const cJSON *map,uint16_t preferred,ml_derp_region_t *regions,uint8_t *count) {
    const cJSON *all=cJSON_GetObjectItemCaseSensitive(map,"Regions");
    if(!cJSON_IsObject(all)) return false;
    *count=0;
    /* The pinned region must survive truncation of the much larger official map. */
    for(unsigned pass=0;pass<2;++pass) {
        const cJSON *v;
        cJSON_ArrayForEach(v,all) {
            int id;
            if(!number(cJSON_GetObjectItemCaseSensitive(v,"RegionID"),1,65535,&id) || ((id==preferred)!=(pass==0))) continue;
            bool duplicate=false;
            for(unsigned i=0;i<*count;++i) if(regions[i].region_id==id) duplicate=true;
            if(duplicate) continue;
            if(*count==ML_MAX_DERP_REGIONS) return true;
            if(parse_region(v,&regions[*count])) ++*count;
        }
    }
    return true;
}
bool ml_derp_map_select(const ml_derp_region_t *regions,size_t count,uint16_t preferred,ml_derp_node_t *node) {
    for(size_t i=0;i<count;++i) {
        const ml_derp_region_t *r=&regions[i];
        if(r->region_id!=preferred) continue;
        for(unsigned j=0;j<r->node_count;++j) {
            const ml_derp_node_t *n=&r->nodes[j];
            if(!n->stun_only && !n->unsupported_cert && n->hostname[0] && !(strcmp(n->ipv4,"none")==0 && strcmp(n->ipv6,"none")==0)) { *node=*n; return true; }
        }
        return false;
    }
    return false;
}
