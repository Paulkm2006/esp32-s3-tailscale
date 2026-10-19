#include <stdio.h>
#include <string.h>
#include <time.h>
#include <ctype.h>
#include "app_config.h"
#include "wifi_manager.h"
#include "ping_command.h"
#include "peer_dns.h"
#include "microlink_internal.h"
#include "esp_console.h"
#include "esp_event.h"
#include "esp_heap_caps.h"
#include "esp_netif.h"
#include "esp_psram.h"
#include "esp_sntp.h"
#include "esp_system.h"
#include "esp_wifi.h"
#include "nvs_flash.h"
#include "psa/crypto.h"
#include "lwip/netif.h"
#include "lwip/tcpip.h"
#include "wireguardif.h"

static app_config_t config;
static microlink_t *vpn;
static SemaphoreHandle_t config_mutex;
static EventGroupHandle_t network_events;
static esp_netif_t *station;
static bool rebind_pending;
#define WIFI_READY BIT0
#define TIME_READY BIT1

static int save(const app_config_t *next) {
    esp_err_t err=app_config_save(next);
    if(err!=ESP_OK) { printf("NVS save failed: %s\n",esp_err_to_name(err)); return 1; }
    config=*next; return 0;
}
static void advertise(void) {
    router_policy_set(&config.router);
    if(vpn) { ml_coord_cmd_t cmd=ML_CMD_UPDATE_ENDPOINTS; if(xQueueSend(vpn->coord_cmd_queue,&cmd,0)!=pdTRUE) puts("Control queue busy; update will retry."); }
}
static void time_synced(struct timeval *tv) { (void)tv; xEventGroupSetBits(network_events,TIME_READY); }
static void wifi_event(void *arg, esp_event_base_t base, int32_t id, void *data) {
    (void)arg;
    if(base==IP_EVENT && id==IP_EVENT_STA_GOT_IP) {
        ip_event_got_ip_t *e=data;
        printf("\nWiFi: " IPSTR "\n",IP2STR(&e->ip_info.ip));
        xSemaphoreTake(config_mutex,portMAX_DELAY);
        rebind_pending=true;
        xSemaphoreGive(config_mutex);
        xEventGroupSetBits(network_events,WIFI_READY);
    }
}
static void vpn_worker(void *unused) {
    (void)unused;
    /* Stable storage: microlink retains pointers to authkey and hostname. */
    static app_config_t active;
    for(;;) {
        EventBits_t bits=xEventGroupGetBits(network_events);
        xSemaphoreTake(config_mutex,portMAX_DELAY);
        if(!vpn && config.enabled && config.authkey[0] && (bits&(WIFI_READY|TIME_READY))==(WIFI_READY|TIME_READY)) {
            active=config;
            microlink_config_t cfg={.auth_key=active.authkey,.device_name=active.hostname,
                .enable_derp=true,.enable_disco=true,.enable_stun=true,.max_peers=CONFIG_ML_MAX_PEERS,.derp_region=active.derp_region};
            vpn=microlink_init(&cfg);
            if(vpn) {
                vpn->force_derp=active.derp_only;
                if(microlink_start(vpn)!=ESP_OK) {
                    puts("VPN task startup failed; reboot to retry.");
                    config.enabled=false; /* Keep allocated context alive until reboot. */
                } else { app_peer_dns_start(vpn,station); puts("Tailscale connecting..."); }
            } else puts("VPN initialization failed; retrying.");
            rebind_pending=false;
        } else if(vpn && rebind_pending && (bits&WIFI_READY)) {
            microlink_rebind(vpn);
            rebind_pending=false;
        }
        xSemaphoreGive(config_mutex);
        vTaskDelay(pdMS_TO_TICKS(1000));
    }
}
static int cmd_wifi(int argc,char **argv) {
    if(argc==2 && !strcmp(argv[1],"list")) {
        puts("Scanning 2.4 GHz APs...");
        esp_err_t err=wifi_manager_list();
        if(err!=ESP_OK) { printf("WiFi scan failed: %s\n",esp_err_to_name(err)); return 1; }
        return 0;
    }
    if(argc==2 && !strcmp(argv[1],"status")) {
        wifi_ap_record_t ap;
        if(esp_wifi_sta_get_ap_info(&ap)==ESP_OK) {
            esp_netif_ip_info_t ip; esp_netif_get_ip_info(station,&ip);
            printf("SSID: %.*s, RSSI: %d dBm, IPv4: " IPSTR "\n",32,ap.ssid,ap.rssi,IP2STR(&ip.ip));
        } else puts("WiFi disconnected");
        return 0;
    }
    if(argc==2 && !strcmp(argv[1],"disconnect")) {
        esp_err_t err=wifi_manager_disconnect();
        if(err!=ESP_OK) { printf("WiFi error: %s\n",esp_err_to_name(err)); return 1; }
        puts("WiFi disconnect requested."); return 0;
    }
    if(argc==2 && !strcmp(argv[1],"reconnect")) {
        xSemaphoreTake(config_mutex,portMAX_DELAY);
        esp_err_t err=wifi_manager_connect(config.ssid,config.password);
        xSemaphoreGive(config_mutex);
        if(err!=ESP_OK) { printf("WiFi reconnect failed: %s\n",esp_err_to_name(err)); return 1; }
        puts("WiFi reconnect requested using saved credentials."); return 0;
    }
    if(argc>=3 && argc<=4 && !strcmp(argv[1],"connect")) {
        size_t ssid=strlen(argv[2]), pass=argc==4?strlen(argv[3]):0;
        if(!ssid || ssid>32 || pass>64 || (pass && pass<8)) { puts("SSID: 1..32 bytes; password: empty or 8..64 bytes."); return 1; }
        xSemaphoreTake(config_mutex,portMAX_DELAY);
        app_config_t next=config;
        strcpy(next.ssid,argv[2]); strcpy(next.password,argc==4?argv[3]:"");
        int ret=save(&next);
        if(!ret) { esp_err_t e=wifi_manager_connect(config.ssid,config.password); if(e!=ESP_OK) { printf("WiFi error: %s\n",esp_err_to_name(e)); ret=1; } else puts("WiFi configuration saved; connection requested..."); }
        xSemaphoreGive(config_mutex); return ret;
    }
    puts("wifi connect \"SSID\" \"PASSWORD\" | wifi reconnect | wifi disconnect | wifi list | wifi status"); return 1;
}
static void status(void) {
    xSemaphoreTake(config_mutex,portMAX_DELAY);
    char ip[16]="0.0.0.0";
    if(vpn) microlink_ip_to_str(microlink_get_vpn_ip(vpn),ip);
    printf("Hostname: %s\nAuth key: %s\nAutostart: %s\nWiFi: %s; clock: %s\nVPN state: %d; IPv4: %s\nExit IPv4 (IPv6 blocked): %s; transport: %s\nACL entries: %u/%d\n",
        config.hostname,config.authkey[0]?"configured":"unset",config.enabled?"on":"off",
        (xEventGroupGetBits(network_events)&WIFI_READY)?"connected":"disconnected",
        (xEventGroupGetBits(network_events)&TIME_READY)?"synced":"waiting for SNTP",
        vpn?(int)microlink_get_state(vpn):-1,ip,config.router.exit_enabled?"on":"off",
        config.derp_only?"DERP only":"auto (direct + DERP fallback)",router_policy_acl_count(),ROUTER_ACL_MAX);
    if(vpn) {
        EventBits_t bits=xEventGroupGetBits(vpn->events);
        printf("WireGuard: %s; DERP: %s; peers: %d/%d\n",(bits&ML_EVT_WG_READY)?"ready":"initializing",(bits&ML_EVT_DERP_CONNECTED)?"connected":"connecting",microlink_get_peer_count(vpn),CONFIG_ML_MAX_PEERS);
        ml_wg_mgr_print_status(vpn);
        ml_derp_print_status(vpn);
        app_peer_dns_status();
    }
    printf("DERP configured region: %u%s\n",config.derp_region,vpn&&vpn->config.derp_region!=config.derp_region?" (reboot pending)":"");
    printf("ACL status: %s\n",router_policy_acl_status());
    for(unsigned i=0;i<config.router.route_count;++i) { char route[19]; router_format_cidr(&config.router.routes[i],route); printf("Route: %s\n",route); }
    printf("Free internal RAM: %u; largest block: %u; free PSRAM: %u\n",(unsigned)heap_caps_get_free_size(MALLOC_CAP_INTERNAL|MALLOC_CAP_8BIT),(unsigned)heap_caps_get_largest_free_block(MALLOC_CAP_INTERNAL|MALLOC_CAP_8BIT),(unsigned)heap_caps_get_free_size(MALLOC_CAP_SPIRAM));
    xSemaphoreGive(config_mutex);
}
static int cmd_tailscale(int argc,char **argv) {
    if(argc==2 && !strcmp(argv[1],"status")) { status(); return 0; }
    if(argc==3 && !strcmp(argv[1],"derp") && !strcmp(argv[2],"list")) {
        if(vpn) ml_derp_print_regions(vpn); else puts("Start Tailscale to download its DERPMap.");
        return 0;
    }
    if(argc==2 && !strcmp(argv[1],"peers")) {
        xSemaphoreTake(config_mutex,portMAX_DELAY);
        if(vpn) for(int i=0;i<microlink_get_peer_count(vpn);++i) {
            microlink_peer_info_t p; if(microlink_get_peer_info(vpn,i,&p)!=ESP_OK) continue;
            char ip[16]; microlink_ip_to_str(p.vpn_ip,ip);
            printf("%s %-32s %s; WG %s\n",ip,p.hostname,(p.direct_path&&!config.derp_only)?"direct":"DERP / pending",ml_wg_mgr_peer_is_up(vpn,p.vpn_ip)?"up":"pending");
        }
        xSemaphoreGive(config_mutex); return 0;
    }
    xSemaphoreTake(config_mutex,portMAX_DELAY);
    app_config_t next=config; int ret=1; bool update=false, restart=false;
    if(argc==4 && !strcmp(argv[1],"derp") && !strcmp(argv[2],"region")) {
        uint16_t region;
        if(!ml_derp_parse_region_id(argv[3],&region)) puts("DERP region must be an integer 1..65535.");
        else {
            next.derp_region=region; ret=save(&next);
            if(!ret) printf("DERP region %u saved; %s\n",region,vpn?"run reboot to apply.":"will apply when Tailscale starts.");
        }
    } else if(argc==3 && !strcmp(argv[1],"authkey")) {
        if(strlen(argv[2])>=sizeof(next.authkey) || strncmp(argv[2],"tskey-auth-",11)) puts("Expected tskey-auth-... (maximum 255 bytes).");
        else { strcpy(next.authkey,argv[2]); ret=save(&next); if(!ret) puts(vpn?"Auth key saved; run reboot to apply.":"Auth key saved; run tailscale up."); }
    } else if(argc==3 && !strcmp(argv[1],"hostname")) {
        size_t n=strlen(argv[2]); bool valid=n>0&&n<sizeof(next.hostname)&&argv[2][0]!='-'&&argv[2][n-1]!='-';
        for(size_t i=0;i<n;++i) if(!isalnum((unsigned char)argv[2][i])&&argv[2][i]!='-') valid=false;
        if(!valid) puts("Hostname must contain 1..63 letters, digits or hyphens, without a leading/trailing hyphen.");
        else { strcpy(next.hostname,argv[2]); ret=save(&next); if(!ret) puts(vpn?"Hostname saved; run reboot to apply.":"Hostname saved."); }
    } else if(argc==2 && !strcmp(argv[1],"up")) {
        if(!next.authkey[0]) puts("Set tailscale authkey first.");
        else { next.enabled=true; ret=save(&next); if(!ret) puts("Tailscale autostart enabled; waiting for WiFi and SNTP."); }
    } else if(argc==2 && !strcmp(argv[1],"down")) {
        next.enabled=false; ret=save(&next); restart=!ret;
    } else if(argc==3 && !strcmp(argv[1],"exit") && (!strcmp(argv[2],"on")||!strcmp(argv[2],"off"))) {
        next.router.exit_enabled=!strcmp(argv[2],"on"); ret=save(&next); update=!ret;
    } else if(argc==3 && !strcmp(argv[1],"transport") && (!strcmp(argv[2],"auto")||!strcmp(argv[2],"derp"))) {
        next.derp_only=!strcmp(argv[2],"derp"); ret=save(&next); update=!ret;
        if(!ret && vpn) { vpn->force_derp=config.derp_only; ml_wg_mgr_update_transport(vpn); }
    } else puts("tailscale authkey KEY | hostname NAME | up | down | exit on|off | transport auto|derp | derp list | derp region ID | status | peers");
    if(update) { advertise(); puts("Saved and applied locally; route announcement pending control synchronization."); }
    xSemaphoreGive(config_mutex);
    if(restart) { puts("Tailscale disabled; rebooting..."); fflush(stdout); vTaskDelay(pdMS_TO_TICKS(100)); esp_restart(); }
    return ret;
}
static int cmd_route(int argc,char **argv) {
    if(argc==2&&!strcmp(argv[1],"list")) {
        router_config_t c; router_policy_get(&c);
        puts("Configured route advertisements (approval is managed in Tailscale admin):");
        if(c.exit_enabled) puts("  0.0.0.0/0  exit, IPv4 forwarding\n  ::/0       exit, IPv6 blocked");
        for(unsigned i=0;i<c.route_count;++i) { char text[19]; router_format_cidr(&c.routes[i],text); printf("  %s  subnet\n",text); }
        if(!c.exit_enabled&&!c.route_count) puts("  (none)");
        return 0;
    }
    xSemaphoreTake(config_mutex,portMAX_DELAY);
    app_config_t next=config; int ret=1;
    if(argc==2&&!strcmp(argv[1],"clear")) { next.router.route_count=0; ret=save(&next); }
    else if(argc==3&&(!strcmp(argv[1],"add")||!strcmp(argv[1],"del"))) {
        router_cidr_t c;
        if(!router_parse_cidr(argv[2],&c)||!c.bits || (c.network&0xffc00000)==0x64400000 || c.bits<8 || (c.network>>24)==0 || (c.network>>24)==127 || (c.network>>28)>=14 || (c.network&0xffff0000)==0xa9fe0000) puts("Use a unicast IPv4 subnet /8../32; use tailscale exit for the default route.");
        else {
            unsigned i=0; for(;i<next.router.route_count;++i) if(next.router.routes[i].network==c.network&&next.router.routes[i].bits==c.bits) break;
            if(!strcmp(argv[1],"add")) {
                if(i<next.router.route_count) ret=0;
                else if(i==ROUTER_MAX_ROUTES) puts("Route table full.");
                else { next.router.routes[next.router.route_count++]=c; ret=save(&next); }
            } else if(i==next.router.route_count) puts("Route not found.");
            else { memmove(&next.router.routes[i],&next.router.routes[i+1],(next.router.route_count-i-1)*sizeof(c)); --next.router.route_count; ret=save(&next); }
        }
    } else puts("route add IPv4/CIDR | del IPv4/CIDR | clear | list");
    if(!ret) { advertise(); puts("Route policy saved and applied; approve advertised routes in Tailscale admin."); }
    xSemaphoreGive(config_mutex); return ret;
}
static int cmd_ping(int argc,char **argv) { return app_ping_command(argc,argv,vpn); }
static int cmd_reboot(int argc,char **argv) { (void)argc;(void)argv; fflush(stdout); esp_restart(); return 0; }
void app_main(void) {
    /* Preserve credentials on NVS errors; report instead of silently erasing. */
    ESP_ERROR_CHECK(nvs_flash_init());
    ESP_ERROR_CHECK(psa_crypto_init()==PSA_SUCCESS?ESP_OK:ESP_FAIL);
    config_mutex=xSemaphoreCreateMutex(); network_events=xEventGroupCreate();
    assert(config_mutex&&network_events);
    app_config_load(&config); router_policy_set(&config.router);
    printf("\nESP32-S3 Tailscale IPv4 router; PSRAM: %u bytes\n",(unsigned)esp_psram_get_size());
    ESP_ERROR_CHECK(esp_netif_init()); ESP_ERROR_CHECK(esp_event_loop_create_default());
    station=esp_netif_create_default_wifi_sta(); assert(station);
    wifi_init_config_t w=WIFI_INIT_CONFIG_DEFAULT(); ESP_ERROR_CHECK(esp_wifi_init(&w));
    ESP_ERROR_CHECK(esp_wifi_set_storage(WIFI_STORAGE_RAM)); ESP_ERROR_CHECK(esp_wifi_set_mode(WIFI_MODE_STA));
    ESP_ERROR_CHECK(wifi_manager_init(network_events,WIFI_READY));
    ESP_ERROR_CHECK(esp_event_handler_register(IP_EVENT,IP_EVENT_STA_GOT_IP,wifi_event,NULL));
    esp_sntp_setoperatingmode(SNTP_OPMODE_POLL); esp_sntp_setservername(0,"time.cloudflare.com");
    esp_sntp_setservername(1,"pool.ntp.org"); esp_sntp_set_time_sync_notification_cb(time_synced); esp_sntp_init();
    if(config.ssid[0]) ESP_ERROR_CHECK(wifi_manager_connect(config.ssid,config.password));
    assert(xTaskCreate(vpn_worker,"vpn_start",8192,NULL,3,NULL)==pdPASS);
    esp_console_repl_t *repl=NULL; esp_console_repl_config_t r=ESP_CONSOLE_REPL_CONFIG_DEFAULT();
    r.prompt="esp-ts>"; r.max_cmdline_length=384; r.max_history_len=1; r.task_stack_size=8192;
    ESP_ERROR_CHECK(esp_console_new_repl_stdio(&r,&repl));
    ESP_ERROR_CHECK(esp_console_register_help_command());
    const esp_console_cmd_t commands[]={
        {.command="wifi",.help="connect SSID [PASSWORD] | reconnect | disconnect | list | status",.func=cmd_wifi},
        {.command="tailscale",.help="authkey KEY | hostname NAME | up | down | exit on|off | transport auto|derp | derp list | derp region ID | status | peers",.func=cmd_tailscale},
        {.command="route",.help="add CIDR | del CIDR | clear | list",.func=cmd_route},
        {.command="reboot",.help="Restart and apply saved credentials",.func=cmd_reboot},
        {.command="ping",.help="IPv4 [count: 1..10] (ICMP over WiFi or WireGuard)",.func=cmd_ping},
    };
    for(unsigned i=0;i<sizeof(commands)/sizeof(commands[0]);++i) ESP_ERROR_CHECK(esp_console_cmd_register(&commands[i]));
    puts("Type help. Credentials are echoed on this local serial console; no history file is stored.");
    ESP_ERROR_CHECK(esp_console_start_repl(repl));
}
