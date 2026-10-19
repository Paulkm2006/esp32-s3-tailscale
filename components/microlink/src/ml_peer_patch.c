#include "ml_peer_patch.h"
#include <string.h>
#ifdef ESP_PLATFORM
#include "lwip/sockets.h"
#else
#include <arpa/inet.h>
#endif

static bool integer(const cJSON *v,uint64_t max,uint64_t *n) {
    if(!cJSON_IsNumber(v) || v->valuedouble<0 || v->valuedouble>(double)max || v->valuedouble!=(uint64_t)v->valuedouble) return false;
    *n=(uint64_t)v->valuedouble;return true;
}
static bool endpoint(const char *s,uint32_t *ip,uint16_t *port,bool *ipv6) {
    if(!s) return false;
    char addr[46];const char *colon;size_t len;
    *ipv6=s[0]=='[';
    if(*ipv6) {
        const char *end=strchr(s,']');
        if(!end || end[1]!=':') return false;
        len=(size_t)(end-s-1);++s;colon=end+1;
    } else {
        colon=strrchr(s,':');if(!colon) return false;len=(size_t)(colon-s);
    }
    if(!len || len>=sizeof(addr)) return false;
    memcpy(addr,s,len);addr[len]=0;unsigned char bytes[16];
    if(inet_pton(*ipv6?AF_INET6:AF_INET,addr,bytes)!=1) return false;
    unsigned n=0;const char *p=colon+1;
    if(!*p) return false;
    for(;*p;++p) { if(*p<'0'||*p>'9') return false;n=n*10+(unsigned)(*p-'0');if(n>65535) return false; }
    if(!n) return false;
    *port=(uint16_t)n;
    if(!*ipv6) *ip=(uint32_t)bytes[0]<<24|(uint32_t)bytes[1]<<16|(uint32_t)bytes[2]<<8|bytes[3];
    return true;
}
bool ml_peer_patch_parse(const cJSON *json,ml_peer_patch_t *out) {
    memset(out,0,sizeof(*out));uint64_t id;
    if(!cJSON_IsObject(json) || !integer(cJSON_GetObjectItemCaseSensitive(json,"NodeID"),9007199254740991ULL,&id) || !id) return false;
    out->node_id=id;
    const cJSON *field;
    cJSON_ArrayForEach(field,json) {
        const char *key=field->string;
        if(!key) return false;
        if(!strcmp(key,"NodeID") || cJSON_IsNull(field)) continue;
        if(!strcmp(key,"Online")) { if(!cJSON_IsBool(field)) return false; }
        else if(!strcmp(key,"LastSeen")) { if(!cJSON_IsString(field)) return false; }
        else if(!strcmp(key,"CapMap")) { if(!cJSON_IsObject(field)) return false; }
        else if(!strcmp(key,"Cap")) { uint64_t cap;if(!integer(field,65535,&cap)) return false; }
        else if(!strcmp(key,"DERPRegion")) { uint64_t region;if(!integer(field,65535,&region)) return false;out->derp_region=(uint16_t)region; }
        else if(!strcmp(key,"Endpoints")) {
            if(!cJSON_IsArray(field)) return false;
            if(!cJSON_GetArraySize(field)) continue; /* Empty means unchanged. */
            out->endpoints_changed=true;const cJSON *ep;
            cJSON_ArrayForEach(ep,field) {
                uint32_t ip=0;uint16_t port=0;bool v6;
                if(!cJSON_IsString(ep) || !endpoint(ep->valuestring,&ip,&port,&v6)) return false;
                if(!v6 && out->endpoint_count<ML_PATCH_MAX_ENDPOINTS) {
                    unsigned i=out->endpoint_count++;out->endpoints[i].ip=ip;out->endpoints[i].port=port;
                }
            }
        } else return false;
    }
    return true;
}
