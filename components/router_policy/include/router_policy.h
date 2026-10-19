#pragma once
#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>
#include "cJSON.h"
#define ROUTER_MAX_ROUTES 8
#define ROUTER_ACL_MAX 128
#define ROUTER_ACL_RANGES_MAX 256

typedef struct { uint32_t network, mask; uint8_t bits; } router_cidr_t;
typedef struct { bool exit_enabled; uint8_t route_count; router_cidr_t routes[ROUTER_MAX_ROUTES]; } router_config_t;
bool router_parse_cidr(const char *text, router_cidr_t *cidr);
void router_format_cidr(const router_cidr_t *cidr, char text[19]);
void router_policy_set(const router_config_t *config);
void router_policy_get(router_config_t *config);
void router_policy_hostinfo(cJSON *hostinfo);
/* Publish only a listener that has successfully bound to the WG interface. */
void router_policy_dns_port(uint16_t port);
bool router_policy_dns_allowed(uint32_t peer_ip);
/* full=true starts a new control-map session and clears stale permissions. */
void router_policy_map(const cJSON *map, bool full);
bool router_policy_packet(const uint8_t *packet, size_t len, uint32_t local_ip);
/* Record a successfully transmitted local ICMP echo (first 80 bytes suffice). */
void router_policy_local_output(const uint8_t *header, size_t len, uint32_t local_ip);
bool router_policy_destination(uint32_t ip);
unsigned router_policy_acl_count(void);
const char *router_policy_acl_status(void);
/* Clamp TCP SYN MSS in place and update its checksum. Reject malformed options. */
bool router_clamp_mss(uint8_t *packet, size_t len, uint16_t max_mss);

uint32_t router_policy_revision(void);

/* Inspect up to the first 80 bytes of an IPv4 reply; len is its complete size. */
bool router_policy_reply(const uint8_t *header, size_t len, uint32_t local_ip);
