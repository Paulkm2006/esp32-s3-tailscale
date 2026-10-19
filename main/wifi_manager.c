#include "wifi_manager.h"
#include <string.h>
#include <stdio.h>
#include <stdatomic.h>
#include "esp_event.h"
#include "esp_log.h"
#include "esp_timer.h"
#include "esp_wifi.h"
#include "freertos/queue.h"
#include "freertos/semphr.h"
#include "freertos/task.h"

#define STA_STARTED BIT0
#define STA_STOPPED BIT1
#define STA_LOST BIT2
#define STA_ASSOCIATED BIT3
#define RETRY_MIN_MS 1000
#define RETRY_MAX_MS 30000

static const char *TAG="wifi_manager";
static QueueHandle_t commands;
static EventGroupHandle_t events, network;
static EventBits_t ready;
static atomic_uint disconnect_reason;
static atomic_bool scan_pending,scan_busy;
static SemaphoreHandle_t scan_done;
static esp_err_t scan_result;
typedef struct {
    bool wanted;
    wifi_config_t wifi;
} wifi_request_t;

static uint64_t now_ms(void) { return esp_timer_get_time()/1000; }

/* Callbacks only publish state; they never initiate another connection. */
static void on_wifi_event(void *arg,esp_event_base_t base,int32_t id,void *data) {
    (void)arg; (void)base;
    if(id==WIFI_EVENT_STA_START) xEventGroupSetBits(events,STA_STARTED);
    else if(id==WIFI_EVENT_STA_CONNECTED) xEventGroupSetBits(events,STA_ASSOCIATED);
    else if(id==WIFI_EVENT_STA_STOP) {
        xEventGroupClearBits(events,STA_ASSOCIATED);
        xEventGroupClearBits(network,ready);
        xEventGroupSetBits(events,STA_STOPPED);
    } else if(id==WIFI_EVENT_STA_DISCONNECTED) {
        const wifi_event_sta_disconnected_t *e=data;
        atomic_store(&disconnect_reason,e->reason);
        xEventGroupClearBits(events,STA_ASSOCIATED);
        xEventGroupClearBits(network,ready);
        xEventGroupSetBits(events,STA_LOST);
    }
}

static esp_err_t stop_wifi(bool *running) {
    if(*running) {
        xEventGroupClearBits(events,STA_STOPPED);
        esp_err_t err=esp_wifi_stop();
        if(err!=ESP_OK && err!=ESP_ERR_WIFI_NOT_STARTED) return err;
        if(err==ESP_OK && !(xEventGroupWaitBits(events,STA_STOPPED,pdTRUE,pdFALSE,pdMS_TO_TICKS(5000))&STA_STOPPED))
            return ESP_ERR_TIMEOUT;
        *running=false;
    }
    /* STA_STOP follows all older disconnect events on the default event loop. */
    xEventGroupClearBits(events,STA_STARTED|STA_STOPPED|STA_LOST|STA_ASSOCIATED);
    xEventGroupClearBits(network,ready);
    return ESP_OK;
}
static esp_err_t start_wifi(bool *running) {
    xEventGroupClearBits(events,STA_STARTED);
    esp_err_t err=esp_wifi_start();
    if(err!=ESP_OK) return err;
    *running=true;
    if(!(xEventGroupWaitBits(events,STA_STARTED,pdTRUE,pdFALSE,pdMS_TO_TICKS(5000))&STA_STARTED))
        return ESP_ERR_TIMEOUT;
    return esp_wifi_set_ps(WIFI_PS_NONE);
}
static esp_err_t apply_request(wifi_request_t *request,bool *running) {
    esp_err_t err=stop_wifi(running);
    if(err!=ESP_OK || !request->wanted) return err;
    err=esp_wifi_set_config(WIFI_IF_STA,&request->wifi);
    if(err!=ESP_OK) return err;
    err=start_wifi(running);
    if(err!=ESP_OK) return err;
    return esp_wifi_connect();
}
static const char *auth_name(wifi_auth_mode_t mode) {
    switch(mode) {
    case WIFI_AUTH_OPEN: return "OPEN";
    case WIFI_AUTH_WEP: return "WEP";
    case WIFI_AUTH_WPA_PSK: return "WPA-PSK";
    case WIFI_AUTH_WPA2_PSK: return "WPA2-PSK";
    case WIFI_AUTH_WPA_WPA2_PSK: return "WPA/WPA2-PSK";
    case WIFI_AUTH_ENTERPRISE: return "WPA2-EAP";
    case WIFI_AUTH_WPA3_PSK: return "WPA3-SAE";
    case WIFI_AUTH_WPA2_WPA3_PSK: return "WPA2/WPA3-PSK";
    case WIFI_AUTH_WAPI_PSK: return "WAPI-PSK";
    case WIFI_AUTH_OWE: return "OWE";
    case WIFI_AUTH_WPA3_ENT_192: return "WPA3-EAP-192";
    case WIFI_AUTH_DPP: return "DPP";
    case WIFI_AUTH_WPA3_ENTERPRISE: return "WPA3-EAP";
    case WIFI_AUTH_WPA2_WPA3_ENTERPRISE: return "WPA2/WPA3-EAP";
    case WIFI_AUTH_WPA_ENTERPRISE: return "WPA-EAP";
    default: return "UNKNOWN";
    }
}
static esp_err_t list_aps(bool *running,bool wanted) {
    bool associated=*running && (xEventGroupGetBits(events)&STA_ASSOCIATED);
    esp_err_t err;
    if(!associated) {
        /* Cancel an in-progress join before scanning. A connected station can
         * scan in the background without dropping its existing connection. */
        err=stop_wifi(running);
        if(err!=ESP_OK) return err;
        err=start_wifi(running);
        if(err!=ESP_OK) return err;
    }
    wifi_scan_config_t scan={.show_hidden=true,.scan_type=WIFI_SCAN_TYPE_ACTIVE,
        .scan_time.active={.min=0,.max=120}};
    err=esp_wifi_scan_start(&scan,true);
    if(err==ESP_OK) {
        uint16_t total=0;
        err=esp_wifi_scan_get_ap_num(&total);
        if(err==ESP_OK) {
            if(!total) puts("No 2.4 GHz APs found.");
            else puts(" #  RSSI  CH  AUTH              BSSID              SSID");
            for(uint16_t i=0;i<total && err==ESP_OK;++i) {
                /* Read one record at a time to avoid an AP array on the heap. */
                wifi_ap_record_t ap;
                err=esp_wifi_scan_get_ap_record(&ap);
                if(err!=ESP_OK) break;
                char ssid[33];
                size_t n=strnlen((char *)ap.ssid,32);
                for(size_t j=0;j<n;++j) ssid[j]=(ap.ssid[j]<32 || ap.ssid[j]==127)?'?':(char)ap.ssid[j];
                ssid[n]=0;
                printf("%2u %5d %3u  %-17s %02x:%02x:%02x:%02x:%02x:%02x  %s\n",
                    (unsigned)i+1,ap.rssi,ap.primary,auth_name(ap.authmode),
                    ap.bssid[0],ap.bssid[1],ap.bssid[2],ap.bssid[3],ap.bssid[4],ap.bssid[5],n?ssid:"(hidden)");
            }
            if(err==ESP_OK) printf("Found %u AP(s).\n",(unsigned)total);
        }
    }
    /* Also releases remaining records on errors and on empty scans. */
    esp_wifi_clear_ap_list();
    if(!associated) {
        esp_err_t restore;
        if(wanted) {
            restore=esp_wifi_connect();
            if(restore!=ESP_OK) xEventGroupSetBits(events,STA_LOST);
        } else restore=stop_wifi(running);
        if(restore!=ESP_OK) {
            ESP_LOGE(TAG,"WiFi state restore after scan failed: %s",esp_err_to_name(restore));
            if(err==ESP_OK) err=restore;
        }
    }
    return err;
}

static void wifi_task(void *unused) {
    (void)unused;
    bool running=false,wanted=false;
    uint32_t retry_ms=RETRY_MIN_MS;
    uint64_t retry_at=0;
    wifi_request_t request;
    for(;;) {
        if(xQueueReceive(commands,&request,pdMS_TO_TICKS(100))==pdTRUE) {
            wanted=request.wanted;
            retry_at=0; retry_ms=RETRY_MIN_MS;
            esp_err_t err=apply_request(&request,&running);
            if(err!=ESP_OK) {
                /* Do not reconnect after an incomplete stop/start transition.
                 * A subsequent command can recover without concurrent calls. */
                wanted=false;
                ESP_LOGE(TAG,"WiFi request failed: %s",esp_err_to_name(err));
            }
            memset(&request,0,sizeof(request));
        }
        if(atomic_exchange(&scan_pending,false)) {
            retry_at=0;
            scan_result=list_aps(&running,wanted);
            xSemaphoreGive(scan_done);
        }
        EventBits_t bits=xEventGroupWaitBits(events,STA_LOST,pdTRUE,pdFALSE,0);
        if(!wanted || !running) continue;
        if(xEventGroupGetBits(network)&ready) {
            retry_at=0; retry_ms=RETRY_MIN_MS;
            continue;
        }
        if(bits&STA_LOST) {
            retry_at=now_ms()+retry_ms;
            ESP_LOGW(TAG,"WiFi disconnected (reason %u); retry in %lu ms",atomic_load(&disconnect_reason),(unsigned long)retry_ms);
            if(retry_ms<RETRY_MAX_MS) {
                retry_ms*=2;
                if(retry_ms>RETRY_MAX_MS) retry_ms=RETRY_MAX_MS;
            }
        }
        if(retry_at && now_ms()>=retry_at) {
            retry_at=0;
            /* Only this task can issue a connect, after DISCONNECTED. */
            esp_err_t err=esp_wifi_connect();
            if(err!=ESP_OK) {
                ESP_LOGW(TAG,"WiFi retry failed: %s",esp_err_to_name(err));
                retry_at=now_ms()+retry_ms;
            }
        }
    }
}

esp_err_t wifi_manager_init(EventGroupHandle_t network_events,EventBits_t ready_bit) {
    if(commands || !network_events || !ready_bit) return ESP_ERR_INVALID_ARG;
    network=network_events; ready=ready_bit;
    events=xEventGroupCreate();
    commands=xQueueCreate(1,sizeof(wifi_request_t));
    scan_done=xSemaphoreCreateBinary();
    if(!events || !commands || !scan_done) return ESP_ERR_NO_MEM;
    esp_err_t err=esp_event_handler_register(WIFI_EVENT,ESP_EVENT_ANY_ID,on_wifi_event,NULL);
    if(err!=ESP_OK) return err;
    return xTaskCreate(wifi_task,"wifi_manager",4096,NULL,4,NULL)==pdPASS?ESP_OK:ESP_ERR_NO_MEM;
}

esp_err_t wifi_manager_connect(const char *ssid,const char *password) {
    if(!commands || !ssid || !password) return ESP_ERR_INVALID_STATE;
    size_t ssid_len=strlen(ssid),password_len=strlen(password);
    if(!ssid_len || ssid_len>32 || password_len>64) return ESP_ERR_INVALID_ARG;
    wifi_request_t request={.wanted=true};
    memcpy(request.wifi.sta.ssid,ssid,ssid_len);
    memcpy(request.wifi.sta.password,password,password_len);
    request.wifi.sta.pmf_cfg.capable=true;
    request.wifi.sta.threshold.authmode=password_len?WIFI_AUTH_WPA2_PSK:WIFI_AUTH_OPEN;
    BaseType_t queued=xQueueOverwrite(commands,&request);
    memset(&request,0,sizeof(request));
    return queued==pdPASS?ESP_OK:ESP_FAIL;
}
esp_err_t wifi_manager_disconnect(void) {
    if(!commands) return ESP_ERR_INVALID_STATE;
    const wifi_request_t request={0};
    return xQueueOverwrite(commands,&request)==pdPASS?ESP_OK:ESP_FAIL;
}

esp_err_t wifi_manager_list(void) {
    if(!commands || !scan_done) return ESP_ERR_INVALID_STATE;
    bool expected=false;
    if(!atomic_compare_exchange_strong(&scan_busy,&expected,true)) return ESP_ERR_INVALID_STATE;
    atomic_store(&scan_pending,true);
    xSemaphoreTake(scan_done,portMAX_DELAY);
    esp_err_t result=scan_result;
    atomic_store(&scan_busy,false);
    return result;
}
