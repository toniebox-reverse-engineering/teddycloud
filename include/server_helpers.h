#pragma once

#include <stdbool.h>
#include <stdint.h>
#include <stddef.h>

#include "core/net.h"
#include "http/http_server.h"

typedef struct
{
    error_t (*multipart_start)(void *ctx, const char *name, const char *filename);
    error_t (*multipart_add)(void *ctx, void *data, size_t length);
    error_t (*multipart_end)(void *ctx);
} multipart_cbr_t;

error_t multipart_handle(HttpConnection *connection, multipart_cbr_t *cbr, void *multipart_ctx);

int urldecode(char *dest, size_t dest_max, const char *src);
/* false when the key is missing or its decoded value does not fit into data */
bool queryGet(const char *query, const char *key, char *data, size_t data_len);
bool queryGetMulti(const char *query, const char *key, char *data, size_t data_len, size_t skip_len);
/* how often key is given; queryGetMulti also returns false for a value that does not fit, this tells the two apart */
size_t queryCount(const char *query, const char *key);
char_t *ipAddrToString(const IpAddr *ipAddr, char_t *str);
char_t *ipv6AddrToString(const Ipv6Addr *ipAddr, char_t *str);
char_t *ipv4AddrToString(Ipv4Addr ipAddr, char_t *str);
void time_format(time_t time, char_t *buffer);
void time_format_current(char_t *buffer);
char *custom_asprintf(const char *fmt, ...);

error_t httpServerUriNotFoundCallback(HttpConnection *connection, const char_t *uri);
error_t httpServerUriErrorCallback(HttpConnection *connection, const char_t *uri, error_t error);
error_t httpServerUriUnauthorizedCallback(HttpConnection *connection, const char_t *uri);

bool resolveSpecialPathPrefix(char **path, settings_t *settings);
