#include "router_policy.h"
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>
#ifdef ESP_PLATFORM
#include "freertos/FreeRTOS.h"
#include "freertos/semphr.h"
static StaticSemaphore_t mutex_storage;
static SemaphoreHandle_t mutex;
static void lock(void) { if (!mutex) mutex = xSemaphoreCreateMutexStatic(&mutex_storage); xSemaphoreTake(mutex, portMAX_DELAY); }
static void unlock(void) { xSemaphoreGive(mutex); }
#else
#include <pthread.h>
static pthread_mutex_t mutex = PTHREAD_MUTEX_INITIALIZER;
static void lock(void) { pthread_mutex_lock(&mutex); }
static void unlock(void) { pthread_mutex_unlock(&mutex); }
#endif

typedef struct { uint32_t lo, hi; } ip_range_t;
typedef struct { ip_range_t ip; uint16_t first, last; } acl_target_t;
typedef struct { uint16_t src_first,src_count,dst_first,dst_count; uint8_t protocols; } acl_t;
static router_config_t config;
static acl_t acl[ROUTER_ACL_MAX];
static ip_range_t acl_sources[ROUTER_ACL_RANGES_MAX];
static acl_target_t acl_targets[ROUTER_ACL_RANGES_MAX];
static unsigned acl_count;
static unsigned source_count,target_count;
static uint32_t revision;
static uint16_t dns_port;
/* Named incremental filters need separate lifetime tracking. Unsupported => deny. */
static bool incremental_unsupported;
static const char *acl_status="awaiting rules";
/* Permit only exact replies to locally generated ICMP probes, even when the
 * remote is not granted permission to initiate new inbound traffic. */
static struct { uint32_t peer,sent_ms; uint16_t id,seq; bool valid; } local_echo[16];
static unsigned echo_cursor;
static uint32_t now_ms(void) {
#ifdef ESP_PLATFORM
    return (uint32_t)xTaskGetTickCount()*portTICK_PERIOD_MS;
#else
    struct timespec t; timespec_get(&t,TIME_UTC);
    return (uint32_t)((uint64_t)t.tv_sec*1000+t.tv_nsec/1000000);
#endif
}

static uint32_t read32(const uint8_t *p) { return (uint32_t)p[0]<<24 | (uint32_t)p[1]<<16 | (uint32_t)p[2]<<8 | p[3]; }
static unsigned read16(const uint8_t *p) { return (unsigned)p[0]<<8 | p[1]; }
static bool parse_ip(const char *s, uint32_t *out) {
    if (!s || !*s) return false;
    uint32_t ip = 0;
    for (unsigned i=0; i<4; ++i) {
        if (*s<'0' || *s>'9') return false;
        unsigned n=0, digits=0;
        do { n=n*10+(*s++-'0'); if (++digits>3 || n>255) return false; } while (*s>='0' && *s<='9');
        ip=(ip<<8)|n;
        if (i<3 && *s++!='.') return false;
    }
    if (*s) return false;
    *out=ip; return true;
}
bool router_parse_cidr(const char *text, router_cidr_t *cidr) {
    if (!text || !cidr || strlen(text)>18) return false;
    char buf[19]; strcpy(buf,text);
    char *slash=strchr(buf,'/');
    if (!slash || !slash[1]) return false;
    *slash++=0;
    unsigned bits=0;
    for (const char *p=slash; *p; ++p) { if (*p<'0'||*p>'9') return false; bits=bits*10+(*p-'0'); if(bits>32) return false; }
    uint32_t ip; if (!parse_ip(buf,&ip)) return false;
    uint32_t mask=bits ? UINT32_MAX<<(32-bits) : 0;
    *cidr=(router_cidr_t){.network=ip&mask,.mask=mask,.bits=bits}; return true;
}
void router_format_cidr(const router_cidr_t *cidr, char text[19]) {
    uint32_t ip=cidr->network;
    snprintf(text,19,"%lu.%lu.%lu.%lu/%u",(unsigned long)(ip>>24),(unsigned long)((ip>>16)&255),(unsigned long)((ip>>8)&255),(unsigned long)(ip&255),cidr->bits % 33);
}
void router_policy_set(const router_config_t *c) { lock(); config=*c; ++revision; if(config.route_count>ROUTER_MAX_ROUTES) config.route_count=0; unlock(); }
void router_policy_get(router_config_t *c) { lock(); *c=config; unlock(); }
void router_policy_dns_port(uint16_t port) { lock(); if(dns_port!=port) { dns_port=port; ++revision; } unlock(); }
void router_policy_hostinfo(cJSON *h) {
    router_config_t c; router_policy_get(&c);
    cJSON *routes=cJSON_AddArrayToObject(h,"RoutableIPs");
    if(c.exit_enabled) {
        /* Official clients recognize exit nodes only when both defaults exist.
         * IPv6 is intentionally captured and dropped; this is an IPv4 exit. */
        cJSON_AddItemToArray(routes,cJSON_CreateString("0.0.0.0/0"));
        cJSON_AddItemToArray(routes,cJSON_CreateString("::/0"));
    }
    for(unsigned i=0;i<c.route_count;++i) { char s[19]; router_format_cidr(&c.routes[i],s); cJSON_AddItemToArray(routes,cJSON_CreateString(s)); }
    cJSON_AddBoolToObject(h,"IPForwardingBroken",false);
    lock(); uint16_t port=dns_port; unlock();
    if(port) {
        cJSON *services=cJSON_AddArrayToObject(h,"Services");
        cJSON *api=cJSON_CreateObject(),*dns=cJSON_CreateObject();
        cJSON_AddStringToObject(api,"Proto","peerapi4"); cJSON_AddNumberToObject(api,"Port",port);
        cJSON_AddStringToObject(dns,"Proto","peerapi-dns-proxy"); cJSON_AddNumberToObject(dns,"Port",1);
        cJSON_AddItemToArray(services,api); cJSON_AddItemToArray(services,dns);
    }
}
static bool range_parse(const char *s, ip_range_t *r) {
    if(!s) return false;
    if(!strcmp(s,"*")) { *r=(ip_range_t){0,UINT32_MAX}; return true; }
    if(strchr(s,':')) return false; /* IPv6 does not grant IPv4 access. */
    router_cidr_t c;
    if(strchr(s,'/')) { if(!router_parse_cidr(s,&c)) return false; *r=(ip_range_t){c.network,c.network|~c.mask}; return true; }
    const char *dash=strchr(s,'-');
    if(dash) { char a[16]; size_t n=(size_t)(dash-s); if(n>=sizeof(a)) return false; memcpy(a,s,n); a[n]=0; return parse_ip(a,&r->lo)&&parse_ip(dash+1,&r->hi)&&r->lo<=r->hi; }
    if(!parse_ip(s,&r->lo)) return false;
    r->hi=r->lo; return true;
}
static bool integer(const cJSON *v, unsigned max, unsigned *out) {
    if(!cJSON_IsNumber(v) || v->valuedouble<0 || v->valuedouble>max || v->valuedouble!=(unsigned)v->valuedouble) return false;
    *out=(unsigned)v->valuedouble; return true;
}
static bool compile_rules(const cJSON *rules) {
    if(!cJSON_IsArray(rules)) { acl_status="invalid rules"; return false; }
    source_count=target_count=0;
    const cJSON *rule;
    cJSON_ArrayForEach(rule,rules) {
        /* Capability-dependent source matches must never become wildcard grants. */
        if(cJSON_GetObjectItemCaseSensitive(rule,"SrcCaps") || cJSON_GetObjectItemCaseSensitive(rule,"CapMatch")) continue;
        const cJSON *srcs=cJSON_GetObjectItemCaseSensitive(rule,"SrcIPs");
        const cJSON *dsts=cJSON_GetObjectItemCaseSensitive(rule,"DstPorts");
        const cJSON *protos=cJSON_GetObjectItemCaseSensitive(rule,"IPProto");
        if(!cJSON_IsArray(srcs)||!cJSON_IsArray(dsts)) continue;
        acl_t group={.src_first=source_count,.dst_first=target_count};
        unsigned n=cJSON_IsArray(protos)?(unsigned)cJSON_GetArraySize(protos):0;
        if(protos && !cJSON_IsNull(protos) && !cJSON_IsArray(protos)) continue;
        if(!n) group.protocols=7; /* ICMP, TCP and UDP. */
        for(unsigned i=0;i<n;++i) {
            unsigned proto;
            if(!integer(cJSON_GetArrayItem(protos,i),255,&proto)) { acl_status="invalid protocol"; return false; }
            if(proto==1) group.protocols|=1;
            else if(proto==6) group.protocols|=2;
            else if(proto==17) group.protocols|=4;
        }
        if(!group.protocols) continue;
        const cJSON *src,*dst;
        cJSON_ArrayForEach(src,srcs) {
            ip_range_t sr; if(!cJSON_IsString(src)||!range_parse(src->valuestring,&sr)) continue;
            if(source_count==ROUTER_ACL_RANGES_MAX) { acl_status="source capacity exceeded"; return false; }
            acl_sources[source_count++]=sr; ++group.src_count;
        }
        if(!group.src_count) continue;
        cJSON_ArrayForEach(dst,dsts) {
                const cJSON *ip=cJSON_GetObjectItemCaseSensitive(dst,"IP");
                const cJSON *bits=cJSON_GetObjectItemCaseSensitive(dst,"Bits");
                const cJSON *ports=cJSON_GetObjectItemCaseSensitive(dst,"Ports");
                ip_range_t dr; unsigned first,last;
                if(!cJSON_IsString(ip)||!range_parse(ip->valuestring,&dr)) continue;
                if(bits && !cJSON_IsNull(bits)) {
                    unsigned b; if(!integer(bits,32,&b)) continue;
                    uint32_t mask=b ? UINT32_MAX<<(32-b):0; dr.lo &= mask; dr.hi=dr.lo|~mask;
                }
                if(!integer(cJSON_GetObjectItemCaseSensitive(ports,"First"),65535,&first)||!integer(cJSON_GetObjectItemCaseSensitive(ports,"Last"),65535,&last)||first>last) continue;
                if(target_count==ROUTER_ACL_RANGES_MAX) { acl_status="target capacity exceeded"; return false; }
                acl_targets[target_count++]=(acl_target_t){dr,(uint16_t)first,(uint16_t)last}; ++group.dst_count;
        }
        if(!group.dst_count) { source_count=group.src_first; continue; }
        if(acl_count==ROUTER_ACL_MAX) { acl_status="rule capacity exceeded"; return false; }
        acl[acl_count++]=group;
    }
    return true;
}
void router_policy_map(const cJSON *map, bool full) {
    lock();
    if(full) { acl_count=0; incremental_unsupported=false; acl_status="awaiting rules"; }
    const cJSON *filters=cJSON_GetObjectItemCaseSensitive(map,"PacketFilters");
    const cJSON *rules=cJSON_GetObjectItemCaseSensitive(map,"PacketFilter");
    if(full || (filters&&!cJSON_IsNull(filters)) || (rules&&!cJSON_IsNull(rules))) memset(local_echo,0,sizeof(local_echo));
    /* Do not claim v81 incremental ACL support. If received, fail closed. */
    if(filters && !cJSON_IsNull(filters)) { incremental_unsupported=true; acl_count=0; acl_status="unsupported incremental filters"; }
    if(rules&&!cJSON_IsNull(rules)&&!incremental_unsupported) {
        acl_count=0;
        if(!compile_rules(rules)) acl_count=0;
        else acl_status=acl_count?"ready":"deny all";
    }
    unlock();
}
static bool destination(uint32_t ip) {
    /* No multicast, loopback, link-local, unspecified or tailnet hairpin routing. */
    if((ip>>24)==0 || (ip>>24)==127 || (ip>>28)>=14 || (ip&0xffff0000)==0xa9fe0000 || (ip&0xffc00000)==0x64400000) return false;
    for(unsigned i=0;i<config.route_count;++i) if((ip&config.routes[i].mask)==config.routes[i].network) return true;
    return config.exit_enabled;
}
bool router_policy_destination(uint32_t ip) { lock(); bool yes=destination(ip); unlock(); return yes; }
static bool acl_flow(uint32_t src,uint32_t dst,unsigned proto,unsigned port) {
    bool yes=false;
    for (unsigned i=0;i<acl_count;++i) {
        acl_t *a=&acl[i];
        unsigned bit=proto==1?1:proto==6?2:proto==17?4:0;
        if(!(a->protocols&bit)) continue;
        bool source_match=false;
        for(unsigned j=0;j<a->src_count;++j) {
            ip_range_t *s=&acl_sources[a->src_first+j];
            if(src>=s->lo && src<=s->hi) { source_match=true; break; }
        }
        if(!source_match) continue;
        for(unsigned j=0;j<a->dst_count;++j) {
            acl_target_t *t=&acl_targets[a->dst_first+j];
            if(dst>=t->ip.lo && dst<=t->ip.hi && (proto==1 || (port>=t->first && port<=t->last))) { yes=true; break; }
        }
        if(yes) break;
    }
    return yes;
}
/* Match official PeerAPI authorization: TCP to 0.0.0.0:53 represents
 * autogroup:internet. Do not let access to the node alone grant exit DNS. */
bool router_policy_dns_allowed(uint32_t peer_ip) {
    lock(); bool yes=config.exit_enabled&&acl_flow(peer_ip,0,6,53); unlock(); return yes;
}
static bool allow_flow(uint32_t src,uint32_t dst,unsigned proto,unsigned port,uint32_t local_ip) {
    lock();
    bool yes=(dst==local_ip || destination(dst))&&acl_flow(src,dst,proto,port);
    if(!yes && dns_port && dst==local_ip && proto==6 && port==dns_port && config.exit_enabled)
        yes=acl_flow(src,0,6,53);
    unlock(); return yes;
}
bool router_policy_packet(const uint8_t *p, size_t len, uint32_t local_ip) {
    if(!p || len<20 || (p[0]>>4)!=4) return false;
    unsigned ihl=(p[0]&15)*4, total=read16(p+2), frag=read16(p+6);
    if(ihl<20 || ihl>len || total<ihl || total>len || (frag&0x3fff)) return false;
    unsigned proto=p[9], port=0;
    if(proto==6) { if(total<ihl+20 || (p[ihl+12]>>4)*4<20 || (p[ihl+12]>>4)*4>total-ihl) return false; port=read16(p+ihl+2); }
    else if(proto==17) { if(total<ihl+8 || read16(p+ihl+4)<8 || read16(p+ihl+4)>total-ihl) return false; port=read16(p+ihl+2); }
    else if(proto==1) { if(total<ihl+8) return false; }
    else return false; /* NAPT supports TCP, UDP and ICMP only. */
    uint32_t src=read32(p+12), dst=read32(p+16);
    if(proto==1 && p[ihl]==0 && p[ihl+1]==0 && dst==local_ip) {
        bool reply=false; uint32_t now=now_ms();
        lock();
        for(unsigned i=0;i<sizeof(local_echo)/sizeof(*local_echo);++i) {
            if(local_echo[i].valid && (uint32_t)(now-local_echo[i].sent_ms)>5000) local_echo[i].valid=false;
            if(local_echo[i].valid && local_echo[i].peer==src && local_echo[i].id==read16(p+ihl+4) && local_echo[i].seq==read16(p+ihl+6)) {
                local_echo[i].valid=false; reply=true; break;
            }
        }
        unlock();
        if(reply) return true;
    }
    return allow_flow(src,dst,proto,port,local_ip);
}
void router_policy_local_output(const uint8_t *p,size_t len,uint32_t local_ip) {
    if(!p || len<28 || p[0]>>4!=4 || p[9]!=1 || read32(p+12)!=local_ip || (read16(p+6)&0x3fff)) return;
    unsigned ihl=(p[0]&15)*4,total=read16(p+2);
    if(ihl<20 || ihl+8>len || total<ihl+8 || total>len || p[ihl]!=8 || p[ihl+1]!=0) return;
    lock();
    unsigned i=echo_cursor++%(sizeof(local_echo)/sizeof(*local_echo));
    local_echo[i].peer=read32(p+16); local_echo[i].sent_ms=now_ms();
    local_echo[i].id=read16(p+ihl+4); local_echo[i].seq=read16(p+ihl+6); local_echo[i].valid=true;
    unlock();
}
bool router_policy_reply(const uint8_t *p,size_t len,uint32_t local_ip) {
    if (!p || len<20 || p[0]>>4!=4) return false;
    unsigned ihl=(p[0]&15)*4, total=read16(p+2), proto=p[9], port=0;
    if (ihl<20 || ihl>len || total<ihl || total>len || (read16(p+6)&0x3fff)) return false;
    if (proto==6) { if (total<ihl+20) return false; port=read16(p+ihl); }
    else if (proto==17) { if (total<ihl+8) return false; port=read16(p+ihl); }
    else if (proto==1) { if (total<ihl+8) return false; }
    else return false;
    return allow_flow(read32(p+16),read32(p+12),proto,port,local_ip);
}

unsigned router_policy_acl_count(void) { lock(); unsigned n=acl_count; unlock(); return n; }
const char *router_policy_acl_status(void) { lock(); const char *s=acl_status; unlock(); return s; }
bool router_clamp_mss(uint8_t *p, size_t len, uint16_t max_mss) {
    if(!p || len<20 || (p[0]>>4)!=4) return false;
    unsigned ihl=(p[0]&15)*4, total=read16(p+2);
    if(ihl<20 || total>len || total<ihl) return false;
    if(p[9]!=6) return true;
    if(total<ihl+20) return false;
    uint8_t *tcp=p+ihl;
    unsigned hlen=(tcp[12]>>4)*4;
    if(hlen<20 || hlen>total-ihl) return false;
    if(!(tcp[13]&2)) return true;
    for(unsigned off=20;off<hlen;) {
        unsigned kind=tcp[off];
        if(!kind) break;
        if(kind==1) { ++off; continue; }
        if(off+2>hlen || tcp[off+1]<2 || off+tcp[off+1]>hlen) return false;
        if(kind==2) {
            if(tcp[off+1]!=4) return false;
            unsigned old=read16(tcp+off+2);
            if(old>max_mss) {
                unsigned sum=(~read16(tcp+16)&65535)+(~old&65535)+max_mss;
                sum=(sum&65535)+(sum>>16); sum=(sum&65535)+(sum>>16);
                unsigned checksum=~sum&65535;
                tcp[16]=checksum>>8; tcp[17]=checksum;
                tcp[off+2]=max_mss>>8; tcp[off+3]=max_mss;
            }
        }
        off+=tcp[off+1];
    }
    return true;
}

uint32_t router_policy_revision(void) { lock(); uint32_t v=revision; unlock(); return v; }
