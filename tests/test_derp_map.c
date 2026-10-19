#include "ml_derp_map.h"
#include <assert.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static cJSON *region(unsigned id,const char *host) {
    cJSON *r=cJSON_CreateObject();cJSON_AddNumberToObject(r,"RegionID",id);
    cJSON *nodes=cJSON_AddArrayToObject(r,"Nodes"),*n=cJSON_CreateObject();
    cJSON_AddStringToObject(n,"HostName",host);cJSON_AddItemToArray(nodes,n);return r;
}
void test_derp_map(void) {
    uint16_t id=0;
    assert(ml_derp_parse_region_id("901",&id)&&id==901);
    assert(ml_derp_parse_region_id("65535",&id)&&id==65535);
    const char *bad[]={"0","-1","+901",""," 901","901x","65536","9999999999999999999999"};
    for(unsigned i=0;i<sizeof(bad)/sizeof(*bad);++i) assert(!ml_derp_parse_region_id(bad[i],&id));
    ml_derp_region_t *out=calloc(ML_MAX_DERP_REGIONS,sizeof(*out));assert(out);
    cJSON *map=cJSON_CreateObject(),*all=cJSON_AddObjectToObject(map,"Regions");
    for(unsigned i=1;i<=40;++i) {char key[10];snprintf(key,sizeof(key),"%u",i);cJSON_AddItemToObject(all,key,region(i,"official.example"));}
    cJSON *custom=region(901,"stun.example"),*nodes=cJSON_GetObjectItem(custom,"Nodes");
    cJSON_AddBoolToObject(cJSON_GetArrayItem(nodes,0),"STUNOnly",true);
    cJSON *n=cJSON_CreateObject();cJSON_AddStringToObject(n,"HostName","custom.example");
    cJSON_AddStringToObject(n,"IPv4","192.0.2.10");cJSON_AddStringToObject(n,"IPv6","none");
    cJSON_AddNumberToObject(n,"DERPPort",8443);cJSON_AddNumberToObject(n,"STUNPort",-1);cJSON_AddItemToArray(nodes,n);
    cJSON_AddItemToObject(all,"901",custom);uint8_t count=0;
    assert(ml_derp_map_parse(map,901,out,&count)&&count==ML_MAX_DERP_REGIONS&&out[0].region_id==901);
    ml_derp_node_t selected;
    assert(ml_derp_map_select(out,count,901,&selected));
    assert(!strcmp(selected.hostname,"custom.example")&&!strcmp(selected.ipv4,"192.0.2.10")&&selected.derp_port==8443&&selected.stun_disabled);
    assert(!ml_derp_map_select(out,count,902,&selected)); /* Do not substitute region 9. */
    assert(ml_derp_map_select(out,count,9,&selected)&&selected.derp_port==443);
    cJSON *unchanged=cJSON_Parse("{\"Regions\":null}");
    assert(!ml_derp_map_parse(unchanged,901,out,&count)&&count==ML_MAX_DERP_REGIONS);cJSON_Delete(unchanged);
    /* TLS overrides must never turn off certificate checks or change identity silently. */
    cJSON_AddStringToObject(n,"CertName","sha256-raw:not-supported");
    assert(ml_derp_map_parse(map,901,out,&count));assert(!ml_derp_map_select(out,count,901,&selected));
    cJSON_DeleteItemFromObject(n,"CertName");cJSON_ReplaceItemInObject(n,"DERPPort",cJSON_CreateNumber(65536));
    assert(ml_derp_map_parse(map,901,out,&count));assert(!ml_derp_map_select(out,count,901,&selected));
    cJSON_ReplaceItemInObject(n,"DERPPort",cJSON_CreateNumber(0));
    cJSON_ReplaceItemInObject(n,"IPv4",cJSON_CreateString("invalid"));
    assert(ml_derp_map_parse(map,901,out,&count));assert(!ml_derp_map_select(out,count,901,&selected));
    cJSON_ReplaceItemInObject(n,"IPv6",cJSON_CreateString("2001:db8::10"));
    assert(ml_derp_map_parse(map,901,out,&count));assert(ml_derp_map_select(out,count,901,&selected)&&selected.derp_port==443);
    cJSON_ReplaceItemInObject(n,"HostName",cJSON_CreateString("evil\r\nHost: other"));
    assert(ml_derp_map_parse(map,901,out,&count));assert(!ml_derp_map_select(out,count,901,&selected));
    cJSON_Delete(map);
    map=cJSON_Parse("{\"Regions\":{}}");assert(ml_derp_map_parse(map,901,out,&count)&&count==0);
    assert(!ml_derp_map_select(out,count,901,&selected));cJSON_Delete(map);free(out);
}
