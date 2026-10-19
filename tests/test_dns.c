#include "dns_protocol.h"
#include "router_policy.h"
#include <assert.h>
#include <stdio.h>
#include <string.h>

static const uint8_t query[]={0x12,0x34,1,0,0,1,0,0,0,0,0,0,7,'e','x','a','m','p','l','e',3,'c','o','m',0,0,1,0,1};
static int parse(const char *request) {
    uint8_t q[EXIT_DNS_QUERY_MAX]; size_t n;
    return exit_dns_http_query((const uint8_t *)request,strlen(request),q,&n);
}
void test_dns(void) {
    uint8_t wire[EXIT_DNS_HTTP_MAX+1],q[EXIT_DNS_QUERY_MAX],reply[100]; size_t n=0;
    assert(exit_dns_query_valid(query,sizeof(query)));
    for(size_t i=0;i<sizeof(query);++i) assert(!exit_dns_query_valid(query,i));
    memcpy(reply,query,sizeof(query));reply[2]=0x81;reply[3]=0x80;
    assert(exit_dns_reply_matches(query,sizeof(query),reply,sizeof(query)));
    reply[0]^=1;assert(!exit_dns_reply_matches(query,sizeof(query),reply,sizeof(query)));reply[0]^=1;
    reply[13]^=1;assert(!exit_dns_reply_matches(query,sizeof(query),reply,sizeof(query)));reply[13]^=1;
    reply[2]=1;assert(!exit_dns_reply_matches(query,sizeof(query),reply,sizeof(query)));
    memcpy(reply,query,sizeof(query));reply[12]=0xc0;assert(!exit_dns_query_valid(reply,sizeof(query)));
    memcpy(reply,query,sizeof(query));reply[2]|=0x80;assert(!exit_dns_query_valid(reply,sizeof(query)));
    int header=snprintf((char *)wire,sizeof(wire),"POST /dns-query HTTP/1.1\r\nHost: peer\r\nContent-Type: application/dns-message\r\nContent-Length: %zu\r\n\r\n",sizeof(query));
    memcpy(wire+header,query,sizeof(query));size_t full=(size_t)header+sizeof(query);
    for(size_t i=0;i<full;++i) assert(exit_dns_http_query(wire,i,q,&n)==0);
    assert(exit_dns_http_query(wire,full,q,&n)==200&&n==sizeof(query)&&!memcmp(q,query,n));
    assert(exit_dns_http_query(wire,full+1,q,&n)==400);
    const char *get="GET /dns-query?dns=EjQBAAABAAAAAAAAB2V4YW1wbGUDY29tAAABAAE HTTP/1.1\r\nHost: peer\r\n\r\n";
    assert(exit_dns_http_query((const uint8_t *)get,strlen(get),q,&n)==200&&n==sizeof(query)&&!memcmp(q,query,n));
    assert(exit_dns_http_keepalive((const uint8_t *)get,strlen(get)));
    const char *connection[]={"GET /dns-query HTTP/1.1\r\nConnection: close\r\n\r\n", "GET /dns-query HTTP/1.0\r\n\r\n", "GET /dns-query HTTP/1.1\r\nConnection: keep-alive, CLOSE\r\n\r\n", "GET /dns-query HTTP/1.0\r\nConnection: keep-alive\r\n\r\n"};
    for(unsigned i=0;i<4;++i) assert(exit_dns_http_keepalive((const uint8_t *)connection[i],strlen(connection[i]))==(i==3));
    assert(parse("GET /dns-query HTTP/1.1\r\n\r\n")==400);
    assert(parse("GET /other HTTP/1.1\r\n\r\n")==404);
    assert(parse("PUT /dns-query HTTP/1.1\r\n\r\n")==405);
    assert(parse("POST /dns-query HTTP/1.1\r\nContent-Length: 29\r\n\r\n")==415);
    assert(parse("POST /dns-query HTTP/1.1\r\nContent-Type: application/dns-message\r\nContent-Length: 1025\r\n\r\n")==413);
    assert(parse("POST /dns-query HTTP/1.1\r\nContent-Type: application/dns-message\r\nContent-Length: -1\r\n\r\n")==400);
    assert(parse("POST /dns-query HTTP/1.1\r\nContent-Length: 29\r\nContent-Length: 29\r\n\r\n")==400);
    assert(parse("POST /dns-query HTTP/1.1\r\nTransfer-Encoding: chunked\r\n\r\n")==400);
    assert(parse("GET /dns-query?dns=AAAA= HTTP/1.1\r\n\r\n")==400);
    assert(parse("GET /dns-query?dns=A HTTP/1.1\r\n\r\n")==400);
    assert(parse("GET /dns-query?dns=AB HTTP/1.1\r\n\r\n")==400);
    assert(exit_dns_http_query(wire,sizeof(wire),q,&n)==413);
    /* Match upstream's autogroup:internet sentinel rather than granting DNS
     * to a peer that can only reach the node or a specific public service. */
    router_config_t config={.exit_enabled=true}; router_policy_set(&config);router_policy_dns_port(52525);
    const char *rules[]={
        "{\"PacketFilter\":[{\"SrcIPs\":[\"100.64.0.2\"],\"DstPorts\":[{\"IP\":\"0.0.0.0/0\",\"Ports\":{\"First\":0,\"Last\":65535}}]}]}",
        "{\"PacketFilter\":[{\"SrcIPs\":[\"100.64.0.2\"],\"DstPorts\":[{\"IP\":\"100.64.0.1\",\"Ports\":{\"First\":0,\"Last\":65535}}]}]}",
        "{\"PacketFilter\":[{\"SrcIPs\":[\"100.64.0.2\"],\"DstPorts\":[{\"IP\":\"8.8.8.8\",\"Ports\":{\"First\":53,\"Last\":53}}]}]}"};
    for(unsigned i=0;i<3;++i) {
        cJSON *map=cJSON_Parse(rules[i]);assert(map);router_policy_map(map,true);cJSON_Delete(map);
        assert(router_policy_dns_allowed(0x64400002)==(i==0));
        assert(!router_policy_dns_allowed(0x64400003));
    }
    cJSON *map=cJSON_Parse(rules[0]);router_policy_map(map,true);cJSON_Delete(map);
    config.exit_enabled=false;router_policy_set(&config);assert(!router_policy_dns_allowed(0x64400002));
    cJSON *host=cJSON_CreateObject();router_policy_hostinfo(host);
    cJSON *services=cJSON_GetObjectItem(host,"Services");
    assert(cJSON_GetArraySize(services)==2);
    assert(!strcmp(cJSON_GetObjectItem(cJSON_GetArrayItem(services,0),"Proto")->valuestring,"peerapi4"));
    assert(!strcmp(cJSON_GetObjectItem(cJSON_GetArrayItem(services,1),"Proto")->valuestring,"peerapi-dns-proxy"));
    assert(cJSON_GetObjectItem(cJSON_GetArrayItem(services,0),"Port")->valueint==52525);cJSON_Delete(host);
    router_policy_dns_port(0);
    host=cJSON_CreateObject();router_policy_hostinfo(host);assert(!cJSON_GetObjectItem(host,"Services"));cJSON_Delete(host);
}
