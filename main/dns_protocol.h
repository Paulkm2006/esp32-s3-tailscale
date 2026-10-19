#pragma once
#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>
#define EXIT_DNS_QUERY_MAX 1024
#define EXIT_DNS_REPLY_MAX 4096
#define EXIT_DNS_HTTP_MAX 3072
/* 0: incomplete, 200: decoded query, other: HTTP error status. */
int exit_dns_http_query(const uint8_t *request,size_t length,uint8_t *query,size_t *query_length);
bool exit_dns_http_keepalive(const uint8_t *request,size_t length);
bool exit_dns_query_valid(const uint8_t *query,size_t length);
bool exit_dns_reply_matches(const uint8_t *query,size_t qlen,const uint8_t *reply,size_t rlen);
