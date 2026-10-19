#include "app_config.h"
#include "nvs.h"
#include <string.h>
#include <stdio.h>
/* Explicit fields avoid persisting compiler-dependent struct padding. */
void app_config_load(app_config_t *c) {
    memset(c,0,sizeof(*c));
    strcpy(c->hostname,"esp32-exit");
    c->derp_region=9;
    nvs_handle_t n; if(nvs_open("router",NVS_READONLY,&n)!=ESP_OK) return;
    size_t sz=sizeof(c->ssid); nvs_get_str(n,"ssid",c->ssid,&sz);
    sz=sizeof(c->password); nvs_get_str(n,"password",c->password,&sz);
    sz=sizeof(c->authkey); nvs_get_str(n,"authkey",c->authkey,&sz);
    sz=sizeof(c->hostname); nvs_get_str(n,"hostname",c->hostname,&sz);
    uint8_t v=0; nvs_get_u8(n,"enabled",&v); c->enabled=v==1;
    v=0; nvs_get_u8(n,"exit",&v); c->router.exit_enabled=v==1;
    v=0; nvs_get_u8(n,"derp_only",&v); c->derp_only=v==1;
    nvs_get_u16(n,"derp_region",&c->derp_region); if(!c->derp_region) c->derp_region=9;
    for(unsigned i=0;i<ROUTER_MAX_ROUTES;++i) {
        char key[12],text[19]; snprintf(key,sizeof(key),"route%u",i); sz=sizeof(text);
        if(nvs_get_str(n,key,text,&sz)==ESP_OK && router_parse_cidr(text,&c->router.routes[c->router.route_count]) && c->router.routes[c->router.route_count].bits>0) ++c->router.route_count;
    }
    nvs_close(n);
}
esp_err_t app_config_save(const app_config_t *c) {
    nvs_handle_t n; esp_err_t e=nvs_open("router",NVS_READWRITE,&n); if(e!=ESP_OK) return e;
#define SAVE(expr) do { e=(expr); if(e!=ESP_OK) goto done; } while(0)
    SAVE(nvs_set_str(n,"ssid",c->ssid)); SAVE(nvs_set_str(n,"password",c->password));
    SAVE(nvs_set_str(n,"authkey",c->authkey)); SAVE(nvs_set_str(n,"hostname",c->hostname));
    SAVE(nvs_set_u8(n,"enabled",c->enabled)); SAVE(nvs_set_u8(n,"exit",c->router.exit_enabled));
    SAVE(nvs_set_u8(n,"derp_only",c->derp_only));
    SAVE(nvs_set_u16(n,"derp_region",c->derp_region));
    for(unsigned i=0;i<ROUTER_MAX_ROUTES;++i) {
        char key[12],text[19]; snprintf(key,sizeof(key),"route%u",i);
        if(i<c->router.route_count) { router_format_cidr(&c->router.routes[i],text); SAVE(nvs_set_str(n,key,text)); }
        else { e=nvs_erase_key(n,key); if(e!=ESP_OK && e!=ESP_ERR_NVS_NOT_FOUND) goto done; }
    }
    SAVE(nvs_commit(n));
done:
    nvs_close(n); return e;
#undef SAVE
}
