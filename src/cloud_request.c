

#include "error_text.h"
#include <errno.h>  // for error_t
#include <stdint.h> // for uint8_t
#include <stdio.h>  // for snprintf
#include <stdlib.h> // for NULL, size_t
#include <string.h> // for strlen, strcpy, strncpy, strchr, strncmp

#include "cloud_request.h"    // for req_cbr_t, cloud_request, cloud_reques...
#include "compiler_port.h"    // for char_t, int_t, uint_t
#include "core/net.h"         // for IpAddr, (anonymous struct)::(anonymous)
#include "debug.h"            // for TRACE_INFO, TRACE_ERROR, TRACE_DEBUG
#include "error.h"            // for error2text, NO_ERROR, ERROR_ADDRESS_NO...
#include "handler.h"          // for cbr_ctx_t
#include "handler_api.h"      // for stats_update
#include "http/http_client.h" // for httpClientAddHeaderField, httpClientDi...
#include "http/http_common.h" // for HTTP_VERSION_1_1
#include "mqtt.h"             // for mqtt_sendEvent
#include "net_config.h"       // for client_ctx_t, TONIE_AUTH_TOKEN_LENGTH
#include "os_port.h"          // for osAllocMem, osFreeMem, FALSE, TRUE
#include "platform.h"         // for resolve_free, resolve_get_ip, resolve_...
#include "rand.h"             // for rand_get_algo, rand_get_context
#include "settings.h"         // for settings_t, get_settings, settings_cert_t
#include "str_ext.h"          // for split_url
#include "stdbool.h"          // for bool, true, false
#include "tls.h"              // for TlsContext, _TlsContext (ptr only)
#include "tls_adapter.h"      // for tls_context_key_log_init

#define MAX_REDIRECTS 5
#define REDIRECT_PART_SIZE 2048

error_t httpClientTlsInitCallbackBase(HttpClientContext *context,
                                      TlsContext *tlsContext, const char *client_ca, const char *client_crt, const char *client_key)
{
    TRACE_DEBUG("Initializing TLS...\r\n");
    error_t error;

    // Select client operation mode
    error = tlsSetConnectionEnd(tlsContext, TLS_CONNECTION_END_CLIENT);
    // Any error to report?
    if (error)
        return error;

    // Set the PRNG algorithm to be used
    error = tlsSetPrng(tlsContext, rand_get_algo(), rand_get_context());
    // Any error to report?
    if (error)
        return error;

    if (client_ca != NULL)
    {
        // Import the list of trusted CA certificates
        error = tlsSetTrustedCaList(tlsContext, client_ca, strlen(client_ca));
        // Any error to report?
        if (error)
            return error;
    }

    if (client_crt != NULL && client_key != NULL)
    {
        // Import the client's certificate
        error = tlsLoadCertificate(tlsContext, 0, client_crt, strlen(client_crt), client_key, strlen(client_key), NULL);
        // Any error to report?
        if (error)
            return error;
    }

    tls_context_key_log_init(tlsContext);

    tlsContext->serverName = (char *)strdup(context->serverName);

    TRACE_DEBUG("Initializing TLS done\r\n");

    // Successful processing
    return NO_ERROR;
}
error_t httpClientTlsInitCallbackNoCA(HttpClientContext *context,
                                      TlsContext *tlsContext, void *param)
{
    return httpClientTlsInitCallbackBase(context, tlsContext, NULL, NULL, NULL);
}
/* the server certificate checked against the CA list of the request (cbr_ctx_t.trusted_ca) */
static error_t httpClientTlsInitCallbackTrustedCa(HttpClientContext *context,
                                                  TlsContext *tlsContext, void *param)
{
    req_cbr_t *cbr = context->sourceCtx;
    return httpClientTlsInitCallbackBase(context, tlsContext, ((cbr_ctx_t *)cbr->ctx)->trusted_ca, NULL, NULL);
}
error_t httpClientTlsInitCallbackClientAuthTonies(HttpClientContext *context,
                                                  TlsContext *tlsContext, void *param)
{
    req_cbr_t *cbr_ctx = context->sourceCtx;
    client_ctx_t *client_ctx = ((cbr_ctx_t *)cbr_ctx->ctx)->client_ctx;
    settings_t *settings = client_ctx->settings;

    const char *client_ca = settings->internal.client.ca;
    const char *client_crt = settings->internal.client.crt;
    const char *client_key = settings->internal.client.key;

    bool ca_missing = (client_ca == NULL || osStrlen(client_ca) == 0);
    bool crt_missing = (client_crt == NULL || osStrlen(client_crt) == 0);
    bool key_missing = (client_key == NULL || osStrlen(client_key) == 0);

    if (settings->internal.overlayNumber != 0 && (ca_missing || crt_missing || key_missing))
    {
        TRACE_WARNING("Missing certificates for overlay %s, fallback to global certificates\r\n", settings->internal.overlayUniqueId);
        if (ca_missing)
        {
            TRACE_WARNING(" ca.der (%s) missing\r\n", settings->core.client_cert.file.ca);
        }
        if (crt_missing)
        {
            TRACE_WARNING(" client.der (%s) missing\r\n", settings->core.client_cert.file.crt);
        }
        if (key_missing)
        {
            TRACE_WARNING(" private.der (%s) missing\r\n", settings->core.client_cert.file.key);
        }

        settings = get_settings();
        client_ca = settings->internal.client.ca;
        client_crt = settings->internal.client.crt;
        client_key = settings->internal.client.key;

        ca_missing = (client_ca == NULL || osStrlen(client_ca) == 0);
        crt_missing = (client_crt == NULL || osStrlen(client_crt) == 0);
        key_missing = (client_key == NULL || osStrlen(client_key) == 0);
    }

    if (ca_missing || crt_missing || key_missing)
    {
        TRACE_ERROR("Failed to get certificates:\r\n");
        if (ca_missing)
        {
            TRACE_ERROR(" ca.der (%s) missing\r\n", settings->core.client_cert.file.ca);
        }
        if (crt_missing)
        {
            TRACE_ERROR(" client.der (%s) missing\r\n", settings->core.client_cert.file.crt);
        }
        if (key_missing)
        {
            TRACE_ERROR(" private.der (%s) missing\r\n", settings->core.client_cert.file.key);
        }
        return ERROR_FAILURE;
    }
    return httpClientTlsInitCallbackBase(context, tlsContext, client_ca, client_crt, client_key);
}

int_t cloud_request_get(const char *server, int port, const char *uri, const char *queryString, const uint8_t *hash, req_cbr_t *cbr)
{
    return cloud_request(server, port, true, uri, queryString, "GET", NULL, 0, hash, cbr);
}

int_t cloud_request_post(const char *server, int port, const char *uri, const char *queryString, const uint8_t *body, size_t bodyLen, const uint8_t *hash, req_cbr_t *cbr)
{
    return cloud_request(server, port, true, uri, queryString, "POST", body, bodyLen, hash, cbr);
}

char_t *ipv4AddrToString(Ipv4Addr ipAddr, char_t *str);

static error_t web_request_redirected(const char *server, int port, bool https, const char *uri, const char *queryString, const char *method, const uint8_t *body, size_t bodyLen, const uint8_t *hash, req_cbr_t *cbr, bool isCloud, bool printTextData, uint32_t *statusCode, int redirects);

int_t cloud_request(const char *server, int port, bool https, const char *uri, const char *queryString, const char *method, const uint8_t *body, size_t bodyLen, const uint8_t *hash, req_cbr_t *cbr)
{
    return web_request(server, port, https, uri, queryString, method, body, bodyLen, hash, cbr, true, true, NULL);
}
error_t web_request(const char *server, int port, bool https, const char *uri, const char *queryString, const char *method, const uint8_t *body, size_t bodyLen, const uint8_t *hash, req_cbr_t *cbr, bool isCloud, bool printTextData, uint32_t *statusCode)
{
    return web_request_redirected(server, port, https, uri, queryString, method, body, bodyLen, hash, cbr, isCloud, printTextData, statusCode, 0);
}

/* redirects: how many were followed to get here */
static error_t web_request_redirected(const char *server, int port, bool https, const char *uri, const char *queryString, const char *method, const uint8_t *body, size_t bodyLen, const uint8_t *hash, req_cbr_t *cbr, bool isCloud, bool printTextData, uint32_t *statusCode, int redirects)
{
    cbr_ctx_t *cbr_ctx = (cbr_ctx_t *)cbr->ctx;
    client_ctx_t *client_ctx = cbr_ctx->client_ctx;
    settings_t *settings;
    error_t error = NO_ERROR;

    if (client_ctx == NULL)
    {
        settings = get_settings();
    }
    else
    {
        settings = client_ctx->settings;
    }

    if (isCloud)
    {
        if (!settings->cloud.enabled)
        {
            TRACE_INFO("Cloud requests generally blocked in settings\r\n");
            stats_update("cloud_blocked", 1);
            return ERROR_ADDRESS_NOT_FOUND;
        }

        mqtt_sendEvent("CloudRequest", uri, client_ctx);
    }
    HttpClientContext httpClientContext;

    if (isCloud)
    {
        if (!server)
        {
            server = settings->cloud.remote_hostname;
        }
        if (port <= 0)
        {
            port = settings->cloud.remote_port;
        }

        stats_update("cloud_requests", 1);
    }
    TRACE_INFO("Connecting to HTTP server %s:%d...\r\n",
               server, port);

    httpClientInit(&httpClientContext);
    httpClientContext.sourceCtx = cbr;
    httpClientContext.serverName = server;

    if (https)
    {
        HttpClientTlsInitCallback callback = httpClientTlsInitCallbackNoCA;
        if (isCloud)
        {
            callback = httpClientTlsInitCallbackClientAuthTonies;
        }
        else if (cbr_ctx->trusted_ca != NULL)
        {
            callback = httpClientTlsInitCallbackTrustedCa;
        }
        error = httpClientRegisterTlsInitCallback(&httpClientContext, callback, NULL);
        if (error)
        {
            return error;
        }
    }

    error = httpClientSetVersion(&httpClientContext, HTTP_VERSION_1_1);
    if (error)
    {
        return error;
    }
    error = httpClientSetTimeout(&httpClientContext, settings->core.http_client_timeout);
    if (error)
    {
        return error;
    }

    void *resolve_ctx = resolve_host(server);
    if (!resolve_ctx)
    {
        TRACE_ERROR("Failed to resolve ipv4 address!\r\n");
        if (isCloud)
            stats_update("cloud_failed", 1);
        return ERROR_ADDRESS_NOT_FOUND;
    }

    int pos = 0;
    do
    {
        IpAddr ipAddr;
        if (!resolve_get_ip(resolve_ctx, pos, &ipAddr))
        {
            break;
        }
        bool success = FALSE;

        char_t host[129];

        ipv4AddrToString(ipAddr.ipv4Addr, host);
        TRACE_INFO("  trying IP: %s\n", host);

        /* Downloads of user supplied URLs (image cache, redirects) must not reach internal services (SSRF).
           The address checked is the one connected to, so a changing DNS answer can't get around it.
           Cloud requests go to the configured cloud host and are not affected. */
        if (!isCloud && !settings->core.allowPrivateFetch && !ipv4_is_public((const uint8_t *)&ipAddr.ipv4Addr))
        {
            TRACE_ERROR("Refusing to connect to non-public address %s (host '%s'), see core.allowPrivateFetch\r\n", host, server);
            error = ERROR_ACCESS_DENIED;
            break;
        }

        do
        {
            error = httpClientConnect(&httpClientContext, &ipAddr,
                                      port);
            // Any error to report?
            if (error)
            {
                // Debug message
                TRACE_ERROR("Failed to connect to HTTP server! HTTP=%s error=%s\r\n", httpstatus2text(error), error2text(error));
                if (isCloud)
                    stats_update("cloud_failed", 1);
                break;
            }

            // Create an HTTP request
            httpClientCreateRequest(&httpClientContext);
            if (isCloud)
            {
                // Disable keep-alive for cloud requests.
                // Quick and dirty solution for slow cloud communication https://github.com/toniebox-reverse-engineering/teddycloud/issues/310
                httpClientContext.keepAlive = false;
            }

            httpClientSetMethod(&httpClientContext, method);
            httpClientSetUri(&httpClientContext, uri);
            httpClientSetQueryString(&httpClientContext, queryString);
            if (body && bodyLen > 0)
            {
                error = httpClientSetContentLength(&httpClientContext, bodyLen);
                if (error)
                {
                    // Debug message
                    TRACE_ERROR("Failed to set content length! Error=%s\r\n", error2text(error));
                    if (isCloud)
                        stats_update("cloud_failed", 1);
                    break;
                }
            }

            // Add HTTP header fields
            char host_line[128];
            snprintf(host_line, sizeof(host_line), "%s:%d", server, port);
            httpClientAddHeaderField(&httpClientContext, "Host", host_line);

            if (hash)
            {
                char tmp[3];
                char auth_line[128];

                osStrcpy(auth_line, "BD ");

                for (int token_pos = 0; token_pos < TONIE_AUTH_TOKEN_LENGTH; token_pos++)
                {
                    osSprintf(tmp, "%02X", hash[token_pos]);
                    osStrcat(auth_line, tmp);
                }
                httpClientAddHeaderField(&httpClientContext, "Authorization", auth_line);
            }

            if (cbr_ctx->user_agent)
            {
                httpClientAddHeaderField(&httpClientContext, "User-Agent", cbr_ctx->user_agent);
            }

            if (cbr_ctx->range_start != 0)
            {
                char range_line[32];
                osSnprintf(range_line, sizeof(range_line), "bytes=%" PRIu32 "-", cbr_ctx->range_start);
                httpClientAddHeaderField(&httpClientContext, "Range", range_line);
                if (cbr_ctx->if_range != NULL && cbr_ctx->if_range[0] != '\0')
                {
                    httpClientAddHeaderField(&httpClientContext, "If-Range", cbr_ctx->if_range);
                }
            }

            if (cbr_ctx->if_none_match)
            {
                httpClientAddHeaderField(&httpClientContext, "If-None-Match", cbr_ctx->if_none_match);
            }

            // Send HTTP request header
            error = httpClientWriteHeader(&httpClientContext);
            // Any error to report?
            if (error)
            {
                // Debug message
                TRACE_ERROR("Failed to write HTTP request header, error=%s!\r\n", error2text(error));
                if (isCloud)
                    stats_update("cloud_failed", 1);
                break;
            }
            // Send HTTP request body
            if (body && bodyLen > 0)
            {
                size_t n;
                error = httpClientWriteBody(&httpClientContext, body, bodyLen, &n, 0);
                // Any error to report?
                if (error)
                {
                    // Debug message
                    TRACE_ERROR("Failed to write HTTP request body, error=%s!\r\n", error2text(error));
                    if (isCloud)
                        stats_update("cloud_failed", 1);
                    break;
                }
            }

            // Receive HTTP response header
            error = httpClientReadHeader(&httpClientContext);
            // Any error to report?
            if (error)
            {
                // Debug message
                TRACE_ERROR("Failed to read HTTP response header, error=%s!\r\n", error2text(error));
                if (isCloud)
                    stats_update("cloud_failed", 1);
                break;
            }

            success = TRUE;

            // Retrieve HTTP status code
            uint_t status = httpClientGetStatus(&httpClientContext);

            if (status)
            {
                if (status == 200 || status == 302)
                {
                    TRACE_DEBUG("HTTP code: %u\r\n", status);
                }
                else
                {
                    TRACE_INFO("HTTP code: %u\r\n", status);
                }

                if (statusCode)
                {
                    *statusCode = status;
                }

                if (status == 302 && redirects < MAX_REDIRECTS)
                {
                    // Extract location from response header
                    const char *location = httpClientGetHeaderField(&httpClientContext, "Location");
                    if (!location)
                    {
                        TRACE_ERROR("302 Found but no Location header present.\r\n");
                        error = ERROR_INVALID_RESPONSE;
                        break;
                    }

                    TRACE_INFO("Redirecting to: %s\r\n", location);

                    // Disconnect HTTP client
                    httpClientDisconnect(&httpClientContext);

                    char *uri_base = osAllocMem(3 * REDIRECT_PART_SIZE);
                    if (uri_base == NULL)
                    {
                        error = ERROR_OUT_OF_MEMORY;
                        break;
                    }
                    char *uri_path = &uri_base[REDIRECT_PART_SIZE];
                    char *query_string = &uri_path[REDIRECT_PART_SIZE];
                    // TODO: handling of relative URLs
                    /* path and query may be long (signed download links, e.g. GitHub release assets);
                       the host keeps the old limit of 255 characters */
                    if (!split_url(location, uri_base, uri_path, query_string, REDIRECT_PART_SIZE) || osStrlen(uri_base) >= 256)
                    {
                        TRACE_ERROR("Failed to parse redirect Location: %s\r\n", location);
                        osFreeMem(uri_base);
                        error = ERROR_INVALID_RESPONSE;
                        break;
                    }

                    TRACE_DEBUG("URI Base: %s\r\n", uri_base);
                    TRACE_DEBUG("URI Path: %s\r\n", uri_path);
                    TRACE_DEBUG("Query String: %s\r\n", query_string);

                    /* pass statusCode on, so the caller gets the status of the final response, not the 302 */
                    error = web_request_redirected(uri_base, 443, true, uri_path, query_string, "GET", NULL, 0, NULL, cbr, false, false, statusCode, redirects + 1);
                    osFreeMem(uri_base);
                    break;
                }
            }

            if (cbr && cbr->response)
            {
                cbr->response(cbr->ctx, &httpClientContext);
            }

            char content_type[64];

            strcpy(content_type, "");

            do
            {
                const char *header_name = NULL;
                const char *header_value = NULL;
                error_t ret = httpClientGetNextHeaderField(&httpClientContext, &header_name, &header_value);

                if (cbr && cbr->header)
                {
                    cbr->header(cbr->ctx, &httpClientContext, header_name, header_value);
                }

                if (ret != NO_ERROR)
                {
                    break;
                }

                if (!osStrcmp(header_name, "Content-Type"))
                {
                    osStrncpy(content_type, header_value, sizeof(content_type) - 1);
                    TRACE_DEBUG("Content-Type is %s\r\n", content_type);
                }
            } while (1);

            // Header field found?
            if (strlen(content_type) == 0)
            {
                TRACE_INFO("Content-Type header field not found!\r\n");
            }

            bool binary = true;
            if (!strncmp(content_type, "text", 4))
            {
                binary = false;
            }
            else if (!strncmp(content_type, "application/json", 16))
            {
                binary = false;
            }
            else
            {
                TRACE_INFO("Binary data, not dumping body\r\n");
            }

            size_t maxSize = 4096;
            uint8_t *buffer = osAllocMem(maxSize + 1);
            // Receive HTTP response body
            while (!error)
            {
                // Read data
                size_t length = 0;

                error = httpClientReadBody(&httpClientContext, buffer, maxSize, &length, 0);

                if (cbr && cbr->body)
                {
                    cbr->body(cbr->ctx, &httpClientContext, (const char *)buffer, length, error);
                }

                // Check status code
                if (!error)
                {
                    if (printTextData && !binary)
                    {
                        // Properly terminate the string with a NULL character
                        buffer[length] = '\0';
                        // Dump HTTP response body
                        TRACE_INFO("Response: '%s'\r\n", buffer);
                    }
                }
            }

            osFreeMem(buffer);

            // Any error to report?
            if (error != ERROR_END_OF_STREAM)
                break;

            // Close HTTP response body
            error = httpClientCloseBody(&httpClientContext);
            // Any error to report?
            if (error)
            {
                // Debug message
                TRACE_INFO("Failed to read HTTP response trailer!\r\n");
                if (isCloud)
                    stats_update("cloud_failed", 1);
                break;
            }

            // Gracefully disconnect from the HTTP server
            httpClientDisconnect(&httpClientContext);
            if (cbr && cbr->disconnect)
            {
                cbr->disconnect(cbr->ctx, &httpClientContext);
            }

            // Debug message
            TRACE_DEBUG("Connection closed\r\n");
        } while (0);

        if (success)
        {
            break;
        }
    } while (0);

    resolve_free(resolve_ctx);
    // Release HTTP client context
    httpClientDeinit(&httpClientContext);

    return error;
}
