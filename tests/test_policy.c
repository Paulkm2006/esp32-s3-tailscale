#include "router_policy.h"
#include "control_frames.h"
#include <assert.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#define LOCAL 0x64400001u
static void map(const char *text,bool full) { cJSON *j=cJSON_Parse(text); assert(j); router_policy_map(j,full); cJSON_Delete(j); }
static const char *allow_all="{\"PacketFilter\":[{\"SrcIPs\":[\"*\"],\"DstPorts\":[{\"IP\":\"*\",\"Ports\":{\"First\":0,\"Last\":65535}}]}]}";
static void write32(uint8_t *p,uint32_t v) { p[0]=v>>24;p[1]=v>>16;p[2]=v>>8;p[3]=v; }
static void packet(uint8_t p[64],uint32_t dst) {
    memset(p,0,64);p[0]=0x45;p[3]=40;p[8]=64;p[9]=6;
    write32(p+12,0x64400002);write32(p+16,dst);
    p[22]=0;p[23]=80;p[32]=0x50;p[33]=2;
}
static void test_policy(void) {
    router_cidr_t c;
    assert(router_parse_cidr("192.168.1.17/24",&c)&&c.network==0xc0a80100&&c.bits==24);
    char s[19];router_format_cidr(&c,s);assert(!strcmp(s,"192.168.1.0/24"));
    const char *bad[]={"1.2.3.4","1.2.3.4/","1.2.3.4/-1","1.2.3.4/33","1.2.3.256/24","1.2.3.4/24x","::/0"," 1.2.3.4/24","1.2.3./24","1.2.3.4.5/24"};
    for(unsigned i=0;i<sizeof(bad)/sizeof(*bad);++i)assert(!router_parse_cidr(bad[i],&c));
    assert(router_parse_cidr("0.0.0.0/0",&c)&&c.mask==0);
    assert(router_parse_cidr("255.255.255.255/32",&c)&&c.mask==0xffffffff);
    router_config_t cfg={0};router_policy_set(&cfg);
    uint8_t p[64];packet(p,0x08080808);
    router_policy_map(NULL,true);assert(!router_policy_packet(p,40,LOCAL));
    map(allow_all,true);assert(router_policy_acl_count()==1);assert(!router_policy_packet(p,40,LOCAL));
    cfg.exit_enabled=true;router_policy_set(&cfg);assert(router_policy_packet(p,40,LOCAL));
    cfg.exit_enabled=false;cfg.route_count=1;assert(router_parse_cidr("192.168.1.0/24",&cfg.routes[0]));router_policy_set(&cfg);
    packet(p,0xc0a80142);assert(router_policy_packet(p,40,LOCAL));
    packet(p,0xc0a80242);assert(!router_policy_packet(p,40,LOCAL));
    packet(p,LOCAL);assert(router_policy_packet(p,40,LOCAL));
    cfg.exit_enabled=true;router_policy_set(&cfg);
    uint32_t prohibited[]={0,0x7f000001,0xa9fe0101,0xe0000001,0xffffffff,0x64400003};
    for(unsigned i=0;i<sizeof(prohibited)/sizeof(*prohibited);++i) { packet(p,prohibited[i]);assert(!router_policy_packet(p,40,LOCAL)); }
    packet(p,0x08080808);p[6]=0x20;assert(!router_policy_packet(p,40,LOCAL));
    p[6]=0;p[7]=1;assert(!router_policy_packet(p,40,LOCAL));p[7]=0;
    for(unsigned n=0;n<40;++n) assert(!router_policy_packet(p,n,LOCAL));
    p[0]=0x65;assert(!router_policy_packet(p,40,LOCAL));p[0]=0x45;
    map("{\"PacketFilter\":[{\"SrcIPs\":[\"100.64.0.2/32\"],\"DstPorts\":[{\"IP\":\"8.8.8.8\",\"Ports\":{\"First\":443,\"Last\":443}}],\"IPProto\":[6]}]}",true);
    assert(!router_policy_packet(p,40,LOCAL));p[22]=1;p[23]=187;assert(router_policy_packet(p,40,LOCAL));
    uint8_t reply[64];memcpy(reply,p,sizeof(reply));write32(reply+12,0x08080808);write32(reply+16,0x64400002);reply[20]=1;reply[21]=187;
    assert(router_policy_reply(reply,40,LOCAL));reply[21]=188;assert(!router_policy_reply(reply,40,LOCAL));reply[21]=187;
    p[15]=3;assert(!router_policy_packet(p,40,LOCAL));p[15]=2;
    map("{\"KeepAlive\":true}",false);assert(router_policy_packet(p,40,LOCAL));
    map("{\"PacketFilter\":null}",false);assert(router_policy_packet(p,40,LOCAL));
    map("{\"PacketFilter\":[]}",false);assert(!router_policy_packet(p,40,LOCAL));assert(!router_policy_reply(reply,40,LOCAL));
    map(allow_all,true);map("{\"PacketFilters\":{\"x\":[]}}",false);assert(!router_policy_packet(p,40,LOCAL));
    map(allow_all,false);assert(!router_policy_packet(p,40,LOCAL));
    map(allow_all,true);assert(router_policy_packet(p,40,LOCAL));
    map("{}",true);assert(!router_policy_packet(p,40,LOCAL));
    map("{\"PacketFilter\":[{\"SrcIPs\":[\"100.64.0.1-100.64.0.3\"],\"DstPorts\":[{\"IP\":\"8.8.8.0/24\",\"Ports\":{\"First\":0,\"Last\":65535}}]}]}",true);assert(router_policy_packet(p,40,LOCAL));
    p[9]=17;p[3]=28;p[24]=0;p[25]=8;assert(router_policy_packet(p,28,LOCAL));p[25]=7;assert(!router_policy_packet(p,28,LOCAL));
    map("{\"PacketFilter\":[{\"SrcCaps\":[\"x\"],\"SrcIPs\":[\"*\"],\"DstPorts\":[{\"IP\":\"*\",\"Ports\":{\"First\":0,\"Last\":65535}}]}]}",true);assert(router_policy_acl_count()==0);
    cJSON *j=cJSON_CreateObject();router_policy_hostinfo(j);assert(cJSON_GetArraySize(cJSON_GetObjectItem(j,"RoutableIPs"))==3);cJSON_Delete(j);
    cfg.exit_enabled=false;cfg.route_count=0;router_policy_set(&cfg);j=cJSON_CreateObject();router_policy_hostinfo(j);assert(cJSON_GetArraySize(cJSON_GetObjectItem(j,"RoutableIPs"))==0);cJSON_Delete(j);
    /* Overflow must deny every rule, including rules compiled before overflow. */
    j=cJSON_CreateObject();cJSON *rules=cJSON_AddArrayToObject(j,"PacketFilter");
    cJSON *base=cJSON_Parse(allow_all);cJSON *rule=cJSON_GetArrayItem(cJSON_GetObjectItem(base,"PacketFilter"),0);
    for(int i=0;i<=ROUTER_ACL_MAX;++i)cJSON_AddItemToArray(rules,cJSON_Duplicate(rule,true));
    router_policy_map(j,true);assert(router_policy_acl_count()==0);cJSON_Delete(base);cJSON_Delete(j);
    /* Large source x destination sets must fit without Cartesian expansion. */
    cfg.exit_enabled=true;router_policy_set(&cfg);
    j=cJSON_Parse(allow_all);rule=cJSON_GetArrayItem(cJSON_GetObjectItem(j,"PacketFilter"),0);
    cJSON *srcs=cJSON_GetObjectItem(rule,"SrcIPs"),*dsts=cJSON_GetObjectItem(rule,"DstPorts");
    cJSON_DeleteItemFromArray(srcs,0);
    cJSON *target=cJSON_Duplicate(cJSON_GetArrayItem(dsts,0),true);
    cJSON_DeleteItemFromArray(dsts,0);
    for(unsigned i=1;i<=20;++i) {
        char ip[20];snprintf(ip,sizeof(ip),"100.64.0.%u",i);cJSON_AddItemToArray(srcs,cJSON_CreateString(ip));
        snprintf(ip,sizeof(ip),"8.8.8.%u",i);cJSON *t=cJSON_Duplicate(target,true);
        cJSON_ReplaceItemInObject(t,"IP",cJSON_CreateString(ip));cJSON_AddItemToArray(dsts,t);
    }
    router_policy_map(j,true);assert(router_policy_acl_count()==1);
    packet(p,0x08080808);assert(router_policy_packet(p,40,LOCAL));
    packet(p,0x08080830);assert(!router_policy_packet(p,40,LOCAL));
    packet(p,0x08080808);write32(p+12,0x64400030);assert(!router_policy_packet(p,40,LOCAL));
    /* Exhausting either range pool still revokes the entire policy. */
    for(unsigned i=20;i<=ROUTER_ACL_RANGES_MAX;++i)cJSON_AddItemToArray(srcs,cJSON_CreateString("100.64.0.2"));
    router_policy_map(j,true);assert(router_policy_acl_count()==0);
    cJSON_Delete(j);cJSON_Delete(target);
    j=cJSON_Parse(allow_all);rule=cJSON_GetArrayItem(cJSON_GetObjectItem(j,"PacketFilter"),0);
    dsts=cJSON_GetObjectItem(rule,"DstPorts");target=cJSON_Duplicate(cJSON_GetArrayItem(dsts,0),true);
    for(unsigned i=1;i<=ROUTER_ACL_RANGES_MAX;++i)cJSON_AddItemToArray(dsts,cJSON_Duplicate(target,true));
    router_policy_map(j,true);assert(router_policy_acl_count()==0);
    assert(!strcmp(router_policy_acl_status(),"target capacity exceeded"));
    cJSON_Delete(j);cJSON_Delete(target);
    /* Source sets and targets from different rules must never be combined. */
    map("{\"PacketFilter\":[{\"SrcIPs\":[\"100.64.0.2\"],\"DstPorts\":[{\"IP\":\"8.8.8.8\",\"Ports\":{\"First\":80,\"Last\":80}}],\"IPProto\":[6]},{\"SrcIPs\":[\"100.64.0.3\"],\"DstPorts\":[{\"IP\":\"1.1.1.1\",\"Ports\":{\"First\":443,\"Last\":443}}],\"IPProto\":[6]}]}",true);
    packet(p,0x08080808);assert(router_policy_packet(p,40,LOCAL));
    packet(p,0x01010101);assert(!router_policy_packet(p,40,LOCAL));
    p[22]=1;p[23]=187;assert(!router_policy_packet(p,40,LOCAL));
    write32(p+12,0x64400003);assert(router_policy_packet(p,40,LOCAL));
    /* Local ping replies must match peer, id and sequence, and are single-use. */
    map("{}",true);packet(p,0x64400002);p[3]=28;p[9]=1;p[20]=8;p[21]=0;p[24]=0x12;p[25]=0x34;p[26]=0;p[27]=1;write32(p+12,LOCAL);
    memcpy(reply,p,28);write32(reply+12,0x64400002);write32(reply+16,LOCAL);reply[20]=0;
    assert(!router_policy_packet(reply,28,LOCAL));router_policy_local_output(p,28,LOCAL);
    reply[27]=2;assert(!router_policy_packet(reply,28,LOCAL));reply[27]=1;
    write32(reply+12,0x64400003);assert(!router_policy_packet(reply,28,LOCAL));write32(reply+12,0x64400002);
    assert(router_policy_packet(reply,28,LOCAL));assert(!router_policy_packet(reply,28,LOCAL));
    router_policy_local_output(p,28,LOCAL);map("{\"PacketFilter\":[]}",false);assert(!router_policy_packet(reply,28,LOCAL));
}
static unsigned checksum(const uint8_t *p,size_t n) {
    unsigned sum=0;for(size_t i=0;i<n;i+=2) sum+=(unsigned)p[i]<<8 | (i+1<n?p[i+1]:0);
    while(sum>>16)sum=(sum&65535)+(sum>>16);return ~sum&65535;
}
static void test_mss(void) {
    uint8_t p[64];packet(p,0x08080808);p[3]=44;p[32]=0x60;p[40]=2;p[41]=4;p[42]=5;p[43]=180;
    /* Include IPv4 pseudoheader in TCP checksum verification. */
    uint8_t tcp[36]={0};memcpy(tcp,p+12,8);tcp[9]=6;tcp[11]=24;memcpy(tcp+12,p+20,24);
    unsigned before=checksum(tcp,sizeof(tcp));p[36]=before>>8;p[37]=before;
    assert(router_clamp_mss(p,44,1240));assert(p[42]==4&&p[43]==216);
    memcpy(tcp+12,p+20,24);assert(checksum(tcp,sizeof(tcp))==0);
    assert(router_clamp_mss(p,44,1240));assert(p[42]==4&&p[43]==216);
    p[41]=1;assert(!router_clamp_mss(p,44,1240));
}
static unsigned maps,frames;
static bool json_cb(void *ctx,const uint8_t *json,size_t n) { (void)ctx;assert(n==2&&!memcmp(json,"{}",2));++maps;return true; }
static bool h2_cb(void *ctx,uint8_t type,uint8_t flags,uint32_t id,const uint8_t *data,size_t n) {
    (void)flags;assert(type==0&&id==5);++frames;return control_maps_feed(ctx,data,n,json_cb,NULL);
}
static void test_frames(void) {
    uint8_t wire[]={0,0,12,0,0,0,0,0,5, 2,0,0,0,'{','}', 2,0,0,0,'{','}'};
    for(size_t split=0;split<=sizeof(wire);++split) {
        control_h2_t h={0};uint8_t buffer[32];control_maps_t m={.json=buffer,.capacity=sizeof(buffer)};maps=frames=0;
        assert(control_h2_feed(&h,wire,split,h2_cb,&m));assert(control_h2_feed(&h,wire+split,sizeof(wire)-split,h2_cb,&m));assert(frames==1&&maps==2);
    }
    control_h2_t h={0};uint8_t buffer[32];control_maps_t m={.json=buffer,.capacity=sizeof(buffer)};maps=frames=0;
    for(size_t i=0;i<sizeof(wire);++i)assert(control_h2_feed(&h,wire+i,1,h2_cb,&m));assert(maps==2);
    memset(&h,0,sizeof(h));wire[0]=1;assert(!control_h2_feed(&h,wire,9,h2_cb,&m));assert(!control_h2_feed(&h,wire,9,h2_cb,&m));
    uint8_t huge[]={255,255,255,255};m=(control_maps_t){.json=buffer,.capacity=sizeof(buffer)};assert(!control_maps_feed(&m,huge,4,json_cb,NULL));
    uint8_t empty[]={0,0,0,0};m=(control_maps_t){.json=buffer,.capacity=sizeof(buffer)};assert(!control_maps_feed(&m,empty,4,json_cb,NULL));
}
void test_derp_map(void);
void test_peer_patch(void);
void test_dns(void);
void test_derp_frames(void);
void test_wireguard_state(void);
void test_disco_box(void);
int main(void) { test_policy();test_mss();test_frames();test_derp_map();test_peer_patch();test_dns();test_derp_frames();test_wireguard_state();test_disco_box();puts("PASS: routing, ACL revocation/overflow, packet bounds, MSS checksums, control frames, pinned DERP selection, peer patches, PeerAPI DNS, streaming DERP frames, WireGuard replay/key promotion, cached DISCO crypto"); }
