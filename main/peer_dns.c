#include "peer_dns.h"
#include "dns_protocol.h"
#include "microlink_internal.h"
#include "router_policy.h"
#include "esp_heap_caps.h"
#include "esp_random.h"
#include "lwip/sockets.h"
#include "lwip/netif.h"
#include "lwip/tcpip.h"
#include <errno.h>
#include <fcntl.h>
#include <stdatomic.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#define DNS_PORT 52525
#define CLIENTS 4
#define REPLY_CAP (EXIT_DNS_REPLY_MAX+192)
static microlink_t *context;
static esp_netif_t *station_netif;
static atomic_uint queries,answers,failed,denied,busy,listen_port;
static atomic_uint upstream_last_ms,upstream_max_ms;
static struct {
    int fd;
    uint32_t peer,since;
    size_t used,sent,reply_len;
    bool keepalive;
    uint8_t request[EXIT_DNS_HTTP_MAX],reply[REPLY_CAP];
} *clients;
static uint32_t milliseconds(void) { return xTaskGetTickCount()*portTICK_PERIOD_MS; }
static void close_client(unsigned i) { close(clients[i].fd); clients[i].fd=-1; }
static void nonblocking(int fd,bool on) { int flags=fcntl(fd,F_GETFL,0); if(flags>=0) fcntl(fd,F_SETFL,on?flags|O_NONBLOCK:flags&~O_NONBLOCK); }
static bool bind_device(int fd,const char *name) {
    struct ifreq iface={0}; snprintf(iface.ifr_name,sizeof(iface.ifr_name),"%s",name);
    return setsockopt(fd,SOL_SOCKET,SO_BINDTODEVICE,&iface,sizeof(iface))==0;
}
static bool exact_io(int fd,uint8_t *buf,size_t n,bool writing) {
    while(n) {
        int got=writing?send(fd,buf,n,0):recv(fd,buf,n,0);
        if(got<=0) return false;
        buf+=got; n-=(size_t)got;
    }
    return true;
}
static int upstream_socket(int type,const struct sockaddr_in *remote) {
    int fd=socket(AF_INET,type,0);
    if(fd<0) return -1;
    char name[IFNAMSIZ];
    if(esp_netif_get_netif_impl_name(station_netif,name)!=ESP_OK || !bind_device(fd,name)) { close(fd); return -1; }
    struct timeval timeout={.tv_sec=2};
    setsockopt(fd,SOL_SOCKET,SO_RCVTIMEO,&timeout,sizeof(timeout));
    setsockopt(fd,SOL_SOCKET,SO_SNDTIMEO,&timeout,sizeof(timeout));
    nonblocking(fd,true);
    int rc=connect(fd,(const struct sockaddr *)remote,sizeof(*remote));
    if(rc<0&&errno==EINPROGRESS) {
        fd_set wf; FD_ZERO(&wf); FD_SET(fd,&wf);
        struct timeval wait={.tv_sec=2}; int error=0; socklen_t n=sizeof(error);
        rc=select(fd+1,NULL,&wf,NULL,&wait)>0 && getsockopt(fd,SOL_SOCKET,SO_ERROR,&error,&n)==0 && !error?0:-1;
    }
    if(rc<0) { close(fd); return -1; }
    nonblocking(fd,false); return fd;
}
static size_t resolve(uint8_t *query,size_t qlen,uint8_t *reply) {
    esp_netif_dns_info_t info;
    if(esp_netif_get_dns_info(station_netif,ESP_NETIF_DNS_MAIN,&info)!=ESP_OK || !IP_IS_V4(&info.ip)) return 0;
    uint32_t server=info.ip.u_addr.ip4.addr,host=ntohl(server);
    if(!server || (host&0xffc00000)==0x64400000) return 0;
    struct sockaddr_in remote={.sin_family=AF_INET,.sin_port=htons(53),.sin_addr.s_addr=server};
    uint8_t saved[2]={query[0],query[1]}; esp_fill_random(query,2);
    size_t result=0;
    int fd=upstream_socket(SOCK_DGRAM,&remote);
    if(fd>=0) {
        if(send(fd,query,qlen,0)==(ssize_t)qlen) {
            int n=recv(fd,reply,EXIT_DNS_REPLY_MAX,0);
            if(n>0&&exit_dns_reply_matches(query,qlen,reply,(size_t)n)) result=(size_t)n;
        }
        close(fd);
    }
    if(result && (reply[2]&2)) {
        result=0; fd=upstream_socket(SOCK_STREAM,&remote);
        if(fd>=0) {
            uint8_t prefix[2]={qlen>>8,qlen};
            if(exact_io(fd,prefix,2,true)&&exact_io(fd,query,qlen,true)&&exact_io(fd,prefix,2,false)) {
                size_t n=(size_t)prefix[0]<<8|prefix[1];
                if(n<=EXIT_DNS_REPLY_MAX&&exact_io(fd,reply,n,false)&&exit_dns_reply_matches(query,qlen,reply,n)) result=n;
            }
            close(fd);
        }
    }
    query[0]=saved[0]; query[1]=saved[1];
    if(result) { reply[0]=saved[0]; reply[1]=saved[1]; }
    return result;
}
static void response(unsigned i,int status,const uint8_t *body,size_t n) {
    int header=snprintf((char *)clients[i].reply,REPLY_CAP,
        "HTTP/1.1 %d %s\r\nContent-Type: %s\r\nContent-Length: %u\r\nConnection: %s\r\nCache-Control: no-store\r\n\r\n",
        status,status==200?"OK":"Error",status==200?"application/dns-message":"text/plain",(unsigned)n,
        status==200&&clients[i].keepalive?"keep-alive":"close");
    if(status!=200) clients[i].keepalive=false;
    if(header<0 || (size_t)header+n>REPLY_CAP) { close_client(i); return; }
    if(n) memcpy(clients[i].reply+header,body,n);
    clients[i].reply_len=(size_t)header+n; clients[i].sent=0;
    clients[i].since=milliseconds();
}
static void serve_query(unsigned i,uint8_t *query,uint8_t *answer) {
    size_t length=0;
    int code=exit_dns_http_query(clients[i].request,clients[i].used,query,&length);
    if(!code) { if(clients[i].used==EXIT_DNS_HTTP_MAX) response(i,413,NULL,0); return; }
    if(code!=200) { response(i,code,NULL,0); return; }
    clients[i].keepalive=exit_dns_http_keepalive(clients[i].request,clients[i].used);
    if(!router_policy_dns_allowed(clients[i].peer)) { ++denied; response(i,403,NULL,0); return; }
    ++queries;
    uint32_t start=milliseconds();
    size_t n=resolve(query,length,answer);
    unsigned elapsed=milliseconds()-start;
    atomic_store(&upstream_last_ms,elapsed);
    if(elapsed>atomic_load(&upstream_max_ms)) atomic_store(&upstream_max_ms,elapsed);
    if(!router_policy_dns_allowed(clients[i].peer)) { ++denied; response(i,403,NULL,0); }
    else if(n) { ++answers; response(i,200,answer,n); }
    else { ++failed; response(i,502,NULL,0); }
}
static void dns_task(void *unused) {
    (void)unused;
    clients=heap_caps_calloc(CLIENTS,sizeof(*clients),MALLOC_CAP_SPIRAM|MALLOC_CAP_8BIT);
    uint8_t *query=malloc(EXIT_DNS_QUERY_MAX),*answer=malloc(EXIT_DNS_REPLY_MAX);
    if(!clients||!query||!answer) goto done;
    for(unsigned i=0;i<CLIENTS;++i) clients[i].fd=-1;
    for(;;) {
        xEventGroupWaitBits(context->events,ML_EVT_WG_READY,pdFALSE,pdTRUE,portMAX_DELAY);
        char device[IFNAMSIZ]; uint32_t address;
        LOCK_TCPIP_CORE();
        struct netif *netif=context->wg_netif;
        address=netif?netif_ip4_addr(netif)->addr:0;
        if(netif) netif_index_to_name(netif_get_index(netif),device);
        UNLOCK_TCPIP_CORE();
        if(!address) { vTaskDelay(pdMS_TO_TICKS(500)); continue; }
        int listener=socket(AF_INET,SOCK_STREAM,0);
        struct sockaddr_in local={.sin_family=AF_INET,.sin_port=htons(DNS_PORT),.sin_addr.s_addr=address};
        if(listener<0 || !bind_device(listener,device) || bind(listener,(struct sockaddr *)&local,sizeof(local))<0 || listen(listener,CLIENTS)<0) {
            if(listener>=0) close(listener);
            vTaskDelay(pdMS_TO_TICKS(1000)); continue;
        }
        nonblocking(listener,true); atomic_store(&listen_port,DNS_PORT); router_policy_dns_port(DNS_PORT);
        printf("\nExit DNS: PeerAPI listening on port %u (WireGuard only).\n",DNS_PORT);
        for(;;) {
            fd_set rf,wf; FD_ZERO(&rf); FD_ZERO(&wf); int max=listener;
            bool accept_ready=false;
            for(unsigned i=0;i<CLIENTS;++i) if(clients[i].fd<0 || (!clients[i].used&&!clients[i].reply_len)) accept_ready=true;
            if(accept_ready) FD_SET(listener,&rf);
            for(unsigned i=0;i<CLIENTS;++i) if(clients[i].fd>=0) {
                int fd=clients[i].fd;
                if((uint32_t)(milliseconds()-clients[i].since)>8000) { close_client(i); continue; }
                if(clients[i].reply_len) FD_SET(fd,&wf); else FD_SET(fd,&rf);
                if(fd>max) max=fd;
            }
            struct timeval wait={.tv_usec=200000};
            if(select(max+1,&rf,&wf,NULL,&wait)<0) { if(errno==EINTR) continue; break; }
            if(FD_ISSET(listener,&rf)) {
                unsigned slot=0; while(slot<CLIENTS&&clients[slot].fd>=0) ++slot;
                if(slot==CLIENTS) {
                    for(unsigned j=0;j<CLIENTS;++j) if(!clients[j].used&&!clients[j].reply_len&&!FD_ISSET(clients[j].fd,&rf) &&
                        (slot==CLIENTS || (uint32_t)(milliseconds()-clients[j].since)>(uint32_t)(milliseconds()-clients[slot].since))) slot=j;
                }
                /* Leave new connections in the listen backlog while all four
                 * slots are busy; never evict a socket with unread requests. */
                if(slot==CLIENTS) { ++busy; goto process_clients; }
                struct sockaddr_in remote; socklen_t size=sizeof(remote);
                int fd=accept(listener,(struct sockaddr *)&remote,&size);
                if(fd>=0) {
                    uint32_t peer=ntohl(remote.sin_addr.s_addr);
                    if(!router_policy_dns_allowed(peer)) { ++denied; close(fd); }
                    else {
                        unsigned i=slot;
                        if(clients[i].fd>=0) close_client(i);
                        nonblocking(fd,true); memset(&clients[i],0,sizeof(clients[i]));
                        clients[i].fd=fd; clients[i].peer=peer; clients[i].since=milliseconds();
                    }
                }
            }
process_clients:
            for(unsigned i=0;i<CLIENTS;++i) if(clients[i].fd>=0) {
                int fd=clients[i].fd;
                if(FD_ISSET(fd,&rf)) {
                    int n=recv(fd,clients[i].request+clients[i].used,EXIT_DNS_HTTP_MAX-clients[i].used,0);
                    if(n>0) { clients[i].used+=(size_t)n; serve_query(i,query,answer); }
                    else if(!n || (errno!=EAGAIN&&errno!=EWOULDBLOCK)) close_client(i);
                }
                if(clients[i].fd>=0&&FD_ISSET(fd,&wf)) {
                    int n=send(fd,clients[i].reply+clients[i].sent,clients[i].reply_len-clients[i].sent,0);
                    if(n>0) {
                        clients[i].sent+=(size_t)n;
                        if(clients[i].sent==clients[i].reply_len) {
                            if(clients[i].keepalive) { clients[i].used=clients[i].sent=clients[i].reply_len=0; clients[i].since=milliseconds(); }
                            else close_client(i);
                        }
                    }
                    else if(!n || (errno!=EAGAIN&&errno!=EWOULDBLOCK)) close_client(i);
                }
            }
        }
        router_policy_dns_port(0); atomic_store(&listen_port,0); close(listener);
        for(unsigned i=0;i<CLIENTS;++i) if(clients[i].fd>=0) close_client(i);
    }
done:
    free(clients); free(query); free(answer); vTaskDelete(NULL);
}
void app_peer_dns_start(microlink_t *vpn,esp_netif_t *station) {
    if(context) return;
    context=vpn; station_netif=station;
    if(xTaskCreate(dns_task,"exit_dns",6144,NULL,3,NULL)!=pdPASS) { context=NULL; puts("Exit DNS task startup failed."); }
}
void app_peer_dns_status(void) {
    printf("Exit DNS PeerAPI: %u; queries/answers/errors/denied/busy: %u/%u/%u/%u/%u\n",
        atomic_load(&listen_port),atomic_load(&queries),atomic_load(&answers),atomic_load(&failed),atomic_load(&denied),atomic_load(&busy));
    printf("DNS upstream last/max: %u/%u ms\n",atomic_load(&upstream_last_ms),atomic_load(&upstream_max_ms));
}
