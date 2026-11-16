#ifndef _HANDLER_H
#define _HANDLER_H
#include "debug.h"

#include "core/net.h"
#include "core/ethernet.h"
#include "core/ip.h"
#include "core/tcp.h"
#include "http/http_server.h"
#include "http/http_server_misc.h"

#include "proto/toniebox.pb.taf-header.pb-c.h"
#include "proto/toniebox.pb.freshness-check.fc-request.pb-c.h"
#include "proto/toniebox.pb.freshness-check.fc-response.pb-c.h"
#include "settings.h"
#include "cloud_request.h"

#include "contentJson.h"

#define CONTENT_LENGTH_UNKNOWN ((size_t)-1)

#define PROX_STATUS_IDLE 0
#define PROX_STATUS_CONN 1
#define PROX_STATUS_HEAD 2
#define PROX_STATUS_BODY 3
#define PROX_STATUS_DONE 4

typedef enum
{
    API_NONE = 0,
    V1_TIME,
    V1_OTA,
    V1_CLAIM,
    V2_CONTENT,
    V1_FRESHNESS_CHECK,
    V1_LOG,
    V1_CLOUDRESET,
    V3_FRESHNESS_CHECK,
    V3_CHECK_OTA,
    V3_OTA,
    V3_SETUP_STATUS,
    V3_CHAPTER,
    V3_CONTENT_META = 14,
} cloudapi_t;

typedef enum
{
    OTA_FIRMWARE_PD = 2,
    OTA_FIRMWARE_EU = 3,
    OTA_SERVICEPACK_CC3200 = 4,
    OTA_HTML_CONFIG = 5,
    OTA_SFX_BIN = 6,
} cloudapi_ota_t;

typedef struct
{
    cloudapi_ota_t fileId;

} ota_ctx_t;

typedef struct
{
    const char_t *uri;
    const char_t *queryString;
    char_t *user_agent;
    uint32_t range_start;   /* content: the box's Range start, 0: whole file */
    const char_t *if_range; /* content: the box's If-Range, NULL or empty: none */
    const char_t *if_none_match;
    const char_t *accept_encoding; /* sent as Accept-Encoding if set */
    cloudapi_t api;
    char_t *buffer;
    size_t bufferPos;
    size_t bufferLen;
    uint32_t status;
    FsFile *file;
    tonie_info_t *tonieInfo;
    void *customData;
    size_t customDataLen;
    HttpConnection *connection;
    client_ctx_t *client_ctx;
    bool_t cancel; /* set by a callback that wants no more of the response */
} cbr_ctx_t;

void fillBaseCtx(HttpConnection *connection, const char_t *uri, const char_t *queryString, cloudapi_t api, cbr_ctx_t *ctx, client_ctx_t *client_ctx);
req_cbr_t getCloudOtaCbr(HttpConnection *connection, const char_t *uri, const char_t *queryString, cloudapi_t api, cbr_ctx_t *ctx, client_ctx_t *client_ctx);
void cbrCloudOtaHeader(void *src_ctx, HttpClientContext *cloud_ctx, const char *header, const char *value);
void cbrCloudOtaBody(void *src_ctx, HttpClientContext *cloud_ctx, const char *payload, size_t length, error_t error);

req_cbr_t getGenericCbr(HttpConnection *connection, const char_t *uri, const char_t *queryString, cloudapi_t api, cbr_ctx_t *ctx, client_ctx_t *client_ctx);
void cbrGenericResponsePassthrough(void *src_ctx, HttpClientContext *cloud_ctx);
void cbrGenericHeaderPassthrough(void *src_ctx, HttpClientContext *cloud_ctx, const char *header, const char *value);
void cbrGenericBodyPassthrough(void *src_ctx, HttpClientContext *cloud_ctx, const char *payload, size_t length, error_t error);
void cbrGenericServerDiscoPassthrough(void *src_ctx, HttpClientContext *cloud_ctx);

req_cbr_t getCloudCbr(HttpConnection *connection, const char_t *uri, const char_t *queryString, cloudapi_t api, cbr_ctx_t *ctx, client_ctx_t *client_ctx);
void cbrCloudResponsePassthrough(void *src_ctx, HttpClientContext *cloud_ctx);
void cbrCloudHeaderPassthrough(void *src_ctx, HttpClientContext *cloud_ctx, const char *header, const char *value);
void cbrCloudBodyPassthrough(void *src_ctx, HttpClientContext *cloud_ctx, const char *payload, size_t length, error_t error);
void cbrCloudServerDiscoPassthrough(void *src_ctx, HttpClientContext *cloud_ctx);

char *strupr(char input[]);

#define TAF_HEADER_SIZE 4092

void getContentPathFromCharRUID(char ruid[17], char **pcontentPath, settings_t *settings);
void getContentPathFromUID(uint64_t uid, char **pcontentPath, settings_t *settings);
void setTonieboxSettings(TonieFreshnessCheckResponse *freshResp, settings_t *settings);
bool_t isValidTaf(const char *contentPath, bool checkHashAndSize);
/* Reads the protobuf header at the start of a TAF; NULL if there is none. Free it with
   toniebox_audio_file_header__free_unpacked. */
TonieboxAudioFileHeader *readTafHeader(FsFile *file, const char *path);
tonie_info_t *getTonieInfoFromUid(uint64_t uid, bool lock, settings_t *settings);
tonie_info_t *getTonieInfoFromRuid(char ruid[17], bool lock, settings_t *settings);
/* how getTonieInfoV2 checks the TAF before it calls it valid */
typedef enum
{
    TAF_VALIDATION_SETTING, /* hash and length if core.full_taf_validation, else the header */
    TAF_VALIDATION_FULL,    /* hash and length */
    TAF_VALIDATION_HEADER,  /* the header: the file was checked in full right before */
} taf_validation_t;
tonie_info_t *getTonieInfoV2(const char *contentPath, bool lock, taf_validation_t validation, settings_t *settings);
tonie_info_t *getTonieInfo(const char *contentPath, bool lock, settings_t *settings);
/* For a random pool (CT_SOURCE_TAP_RANDOM): points tonieInfo at one TAF of the pool and reads its
   header. With audio_id 0 and no sha1_prefix it picks anew at random; otherwise it picks the TAF a
   request that continues an earlier pick asks for (see tap_random_pick). False when no TAF fits. */
bool_t pickRandomTonieContent(tonie_info_t *tonieInfo, uint32_t audio_id, const uint8_t *sha1_prefix, settings_t *settings);
void saveTonieInfo(tonie_info_t *tonieInfo, bool unlock);
void freeTonieInfo(tonie_info_t *tonieInfo);

void httpPrepareHeader(HttpConnection *connection, const void *contentType, size_t contentLength);
error_t httpWriteResponseString(HttpConnection *connection, char_t *data, bool_t freeMemory);
error_t httpWriteResponse(HttpConnection *connection, void *data, size_t size, bool_t freeMemory);
error_t httpWriteString(HttpConnection *connection, const char_t *content);
error_t httpFlushStream(HttpConnection *connection);
error_t httpOkResponse(HttpConnection *connection);

void setLastUid(uint64_t uid, settings_t *settings);
void setLastRuid(char ruid[17], settings_t *settings);

char *getLibraryCachePathNoCreate(settings_t *settings, uint32_t audioId, bool_t shortPath);
char *getLibraryCachePath(settings_t *settings, uint32_t audioId, bool_t shortPath);
error_t moveTAF2Lib(tonie_info_t *tonieInfo, settings_t *settings, bool_t rootDir);

#endif