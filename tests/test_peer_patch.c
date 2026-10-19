#include "ml_peer_patch.h"
#include <assert.h>
#include <stdio.h>
#include <string.h>

static bool parse(const char *json,ml_peer_patch_t *out) {
    cJSON *v=cJSON_Parse(json);assert(v);bool ok=ml_peer_patch_parse(v,out);cJSON_Delete(v);return ok;
}
void test_peer_patch(void) {
    ml_peer_patch_t p;
    assert(parse("{\"NodeID\":123,\"Online\":false,\"LastSeen\":\"2026-10-19T00:00:00Z\",\"Cap\":144,\"CapMap\":{}}",&p));
    assert(p.node_id==123 && !p.endpoints_changed && !p.derp_region);
    assert(parse("{\"NodeID\":123,\"DERPRegion\":901,\"Endpoints\":[\"192.0.2.10:41641\",\"[2001:db8::1]:41641\"]}",&p));
    assert(p.derp_region==901 && p.endpoints_changed && p.endpoint_count==1 && p.endpoints[0].ip==0xc000020a && p.endpoints[0].port==41641);
    assert(parse("{\"NodeID\":123,\"Endpoints\":[]}",&p)&&!p.endpoints_changed);
    assert(parse("{\"NodeID\":123,\"Endpoints\":[\"[2001:db8::1]:1\"]}",&p)&&p.endpoints_changed&&!p.endpoint_count);
    assert(parse("{\"NodeID\":9007199254740991,\"Key\":null}",&p));
    const char *bad[]={"{}","{\"NodeID\":0}","{\"NodeID\":1.5}","{\"NodeID\":9007199254740992}",
        "{\"NodeID\":1,\"Key\":\"changed\"}","{\"NodeID\":1,\"DiscoKey\":\"changed\"}",
        "{\"NodeID\":1,\"KeyExpiry\":\"2026-10-19T00:00:00Z\"}","{\"NodeID\":1,\"Expired\":true}",
        "{\"NodeID\":1,\"IsJailed\":true}","{\"NodeID\":1,\"FutureAuthorization\":true}",
        "{\"NodeID\":1,\"DERPRegion\":65536}","{\"NodeID\":1,\"Online\":1}",
        "{\"NodeID\":1,\"Endpoints\":[\"999.0.0.1:123\"]}","{\"NodeID\":1,\"Endpoints\":[\"192.0.2.1:65536\"]}",
        "{\"NodeID\":1,\"Endpoints\":[\"192.0.2.1:0\"]}","{\"NodeID\":1,\"Endpoints\":[\"192.0.2.1:1garbage\"]}",
        "{\"NodeID\":1,\"Endpoints\":[\"[2001:::1]:123\"]}","{\"NodeID\":1,\"Endpoints\":[null]}"};
    for(unsigned i=0;i<sizeof(bad)/sizeof(*bad);++i) assert(!parse(bad[i],&p));
    cJSON *root=cJSON_CreateObject(),*endpoints=cJSON_AddArrayToObject(root,"Endpoints");cJSON_AddNumberToObject(root,"NodeID",123);
    for(unsigned i=0;i<12;++i) {char ep[32];snprintf(ep,sizeof(ep),"192.0.2.%u:123",i+1);cJSON_AddItemToArray(endpoints,cJSON_CreateString(ep));}
    assert(ml_peer_patch_parse(root,&p)&&p.endpoint_count==ML_PATCH_MAX_ENDPOINTS);
    cJSON_AddItemToArray(endpoints,cJSON_CreateString("malformed"));assert(!ml_peer_patch_parse(root,&p));cJSON_Delete(root);
}
