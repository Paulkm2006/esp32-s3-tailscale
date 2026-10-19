#include "ping_command.h"
#include "microlink_internal.h"
#include "ping/ping_sock.h"
#include "lwip/netif.h"
#include "lwip/tcpip.h"
#include <stdio.h>
#include <stdlib.h>

static void ping_success(esp_ping_handle_t handle, void *arg) {
    (void)arg;
    uint16_t seq=0; uint32_t size=0,elapsed=0; uint8_t ttl=0;
    ip_addr_t address;
    esp_ping_get_profile(handle,ESP_PING_PROF_SEQNO,&seq,sizeof(seq));
    esp_ping_get_profile(handle,ESP_PING_PROF_SIZE,&size,sizeof(size));
    esp_ping_get_profile(handle,ESP_PING_PROF_TIMEGAP,&elapsed,sizeof(elapsed));
    esp_ping_get_profile(handle,ESP_PING_PROF_TTL,&ttl,sizeof(ttl));
    esp_ping_get_profile(handle,ESP_PING_PROF_IPADDR,&address,sizeof(address));
    char text[IPADDR_STRLEN_MAX]; ipaddr_ntoa_r(&address,text,sizeof(text));
    printf("%lu bytes from %s: seq=%u ttl=%u time=%lu ms\n",(unsigned long)size,text,seq,ttl,(unsigned long)elapsed);
}
static void ping_timeout(esp_ping_handle_t handle, void *arg) {
    (void)arg; uint16_t seq=0;
    esp_ping_get_profile(handle,ESP_PING_PROF_SEQNO,&seq,sizeof(seq));
    printf("Request timeout: seq=%u\n",seq);
}
static void ping_end(esp_ping_handle_t handle, void *arg) {
    uint32_t sent=0,received=0;
    esp_ping_get_profile(handle,ESP_PING_PROF_REQUEST,&sent,sizeof(sent));
    esp_ping_get_profile(handle,ESP_PING_PROF_REPLY,&received,sizeof(received));
    printf("%lu transmitted, %lu received, %lu%% loss\n",(unsigned long)sent,(unsigned long)received,
           (unsigned long)(sent?100*(sent-received)/sent:0));
    xSemaphoreGive((SemaphoreHandle_t)arg);
}
int app_ping_command(int argc, char **argv, microlink_t *vpn) {
    ip4_addr_t address;
    if ((argc!=2 && argc!=3) || !ip4addr_aton(argv[1],&address)) {
        puts("Usage: ping IPv4 [count: 1..10] (default 4)"); return 1;
    }
    unsigned count=4;
    if (argc==3) {
        char *end; long n=strtol(argv[2],&end,10);
        if (!argv[2][0] || *end || n<1 || n>10) { puts("Count must be 1..10."); return 1; }
        count=(unsigned)n;
    }
    uint32_t ip=ntohl(address.addr);
    if (!(ip>>24) || (ip>>24)==127 || (ip>>28)>=14) { puts("Use a unicast IPv4 address."); return 1; }
    esp_ping_config_t config=ESP_PING_DEFAULT_CONFIG();
    IP_SET_TYPE_VAL(config.target_addr,IPADDR_TYPE_V4);
    ip4_addr_copy(*ip_2_ip4(&config.target_addr),address);
    config.count=count; config.data_size=32;
    bool tailnet=(ip&0xffc00000)==0x64400000;
    if (tailnet) {
        config.timeout_ms=2000; /* DERP may cross continents or be switching paths. */
        if (!vpn || !vpn->wg_netif) { puts("WireGuard is not ready."); return 1; }
        if (ip==vpn->vpn_ip) { puts("Use a remote peer address to test the tunnel."); return 1; }
        esp_err_t err=ml_wg_mgr_trigger_handshake(vpn,ip);
        if (err!=ESP_OK) { printf("Peer unavailable: %s\n",esp_err_to_name(err)); return 1; }
        puts("Waiting up to 5 seconds for a WireGuard session...");
        for (unsigned i=0;i<50 && !ml_wg_mgr_peer_is_up(vpn,ip);++i) vTaskDelay(pdMS_TO_TICKS(100));
        if (!ml_wg_mgr_peer_is_up(vpn,ip)) puts("Handshake pending; ICMP may time out.");
        LOCK_TCPIP_CORE();
        config.interface=netif_get_index((struct netif *)vpn->wg_netif);
        UNLOCK_TCPIP_CORE();
    }
    SemaphoreHandle_t done=xSemaphoreCreateBinary();
    if (!done) return 1;
    esp_ping_callbacks_t callbacks={.cb_args=done,.on_ping_success=ping_success,.on_ping_timeout=ping_timeout,.on_ping_end=ping_end};
    esp_ping_handle_t handle=NULL;
    esp_err_t err=esp_ping_new_session(&config,&callbacks,&handle);
    if (err==ESP_OK) {
        printf("PING %s via %s, %u packets\n",argv[1],tailnet?"WireGuard":"WiFi",count);
        err=esp_ping_start(handle);
        if (err==ESP_OK) xSemaphoreTake(done,portMAX_DELAY);
        esp_ping_delete_session(handle);
    }
    vSemaphoreDelete(done);
    if (err!=ESP_OK) printf("Ping failed: %s\n",esp_err_to_name(err));
    return err==ESP_OK?0:1;
}
