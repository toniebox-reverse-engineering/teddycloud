#include <time.h>

#include "error_text.h"
#include "toniesJson.h"
#include "fs_port.h"
#include "os_port.h"
#include "settings.h"
#include "cache.h"
#include "debug.h"
#include "cJSON.h"
#include "handler.h"
#include "cloud_request.h"
#include "server_helpers.h"
#include "mutex_manager.h"

#define TONIES_JSON_CACHED 1
#if TONIES_JSON_CACHED == 1
static bool toniesJsonInitialized = false;
static size_t toniesJsonCount = 0;
static toniesJson_item_t *toniesJsonCache = NULL;
static size_t toniesCustomJsonCount = 0;
static toniesJson_item_t *toniesCustomJsonCache = NULL;
static char *tonies_json_path = NULL;
static char *tonies_custom_json_path = NULL;
static char *tonies_json_tmp_path = NULL;

static bool toniesV2JsonInitialized = false;
static size_t toniesV2JsonCount = 0;
static toniesV2Json_item_t *toniesV2JsonCache = NULL;
static size_t toniesV2CustomJsonCount = 0;
static toniesV2Json_item_t *toniesV2CustomJsonCache = NULL;
static char *toniesV2_json_path = NULL;
static char *toniesV2_custom_json_path = NULL;
static char *toniesV2_json_tmp_path = NULL;
#endif

/* a list of box models in the config directory; NULL if it is missing or broken */
static cJSON *tonieboxes_readJson(const char *file)
{
    char *path = custom_asprintf("%s%c%s", settings_get_string("internal.configdirfull"), PATH_SEPARATOR, file);
    uint32_t fileSize = 0;
    fsGetFileSize(path, &fileSize);
    FsFile *fsFile = fileSize > 0 ? fsOpenFile(path, FS_FILE_MODE_READ) : NULL;
    osFreeMem(path);
    if (fsFile == NULL)
    {
        return NULL;
    }
    cJSON *boxesJson = NULL;
    char *data = osAllocMem(fileSize);
    if (data != NULL)
    {
        size_t pos = 0;
        size_t sizeRead;
        while (pos < fileSize && fsReadFile(fsFile, &data[pos], fileSize - pos, &sizeRead) == NO_ERROR && sizeRead > 0)
        {
            pos += sizeRead;
        }
        boxesJson = cJSON_ParseWithLengthOpts(data, pos, 0, 0);
        osFreeMem(data);
    }
    fsCloseFile(fsFile);
    return boxesJson;
}

char *tonieboxes_picture(const char *model)
{
    static const char *const files[] = {TONIEBOX_CUSTOM_JSON_FILE, TONIEBOX_JSON_FILE};
    char *picture = NULL;
    if (model == NULL || osStrlen(model) == 0)
    {
        return NULL;
    }
    for (size_t i = 0; i < sizeof(files) / sizeof(files[0]) && picture == NULL; i++)
    {
        cJSON *boxesJson = tonieboxes_readJson(files[i]);
        cJSON *boxJson;
        cJSON_ArrayForEach(boxJson, boxesJson)
        {
            cJSON *id = cJSON_GetObjectItemCaseSensitive(boxJson, "id");
            cJSON *img_src = cJSON_GetObjectItemCaseSensitive(boxJson, "img_src");
            if (cJSON_IsString(id) && !osStrcmp(id->valuestring, model) && cJSON_IsString(img_src) && osStrlen(img_src->valuestring) > 0)
            {
                cache_entry_t *cache = settings_get_bool("tonie_json.cache_images") ? cache_fetch_by_url(img_src->valuestring) : NULL;
                picture = strdup(cache != NULL ? cache->cached_url : img_src->valuestring);
                break;
            }
        }
        cJSON_Delete(boxesJson);
    }
    return picture;
}

/* the cache serves an image only after its entry was added; add the box images now, so that
   /cache/ URLs handed out by /api/tonieboxesJson before a restart keep working */
static void tonieboxes_cacheImages()
{
    if (!settings_get_bool("tonie_json.cache_images"))
    {
        return;
    }
    cJSON *boxesJson = tonieboxes_readJson(TONIEBOX_JSON_FILE);
    cJSON *boxJson;
    cJSON_ArrayForEach(boxJson, boxesJson)
    {
        cJSON *img_src = cJSON_GetObjectItemCaseSensitive(boxJson, "img_src");
        if (cJSON_IsString(img_src) && osStrlen(img_src->valuestring) > 0 && !cache_fetch_by_url(img_src->valuestring))
        {
            cache_add(img_src->valuestring);
        }
    }
    cJSON_Delete(boxesJson);
}

/* Set while tonies_update runs, under MUTEX_TONIES_JSON_CACHE. The startup
   update, the periodic task and /api/toniesJsonUpdate may ask at the same
   time, and two downloads into the same temp file would mix their bytes. */
static bool toniesJsonUpdateRunning = false;

#define HTTP_STATUS_NOT_MODIFIED 304
#define TONIES_JSON_ETAG_MAX 128
#define TONIES_JSON_UPDATE_POLL_MS 5000
#define TONIES_JSON_UPDATE_SHUTDOWN_WAIT_MS 30000
/* Spreads the checks of many instances (e.g. all restarted by the same image update) over 30 minutes. */
#define TONIES_JSON_UPDATE_JITTER_MS (30 * 60 * 1000)

typedef struct
{
    const char *tmp_path;
    char etag[TONIES_JSON_ETAG_MAX];
} tonies_download_t;

static char toniesJsonEtag[TONIES_JSON_ETAG_MAX] = "";

void tonies_init()
{
    /* lock tonies cache and update caches */
    mutex_lock(MUTEX_TONIES_JSON_CACHE);
    if (!toniesJsonInitialized)
    {
        toniesCustomJsonCount = 0;
        tonies_json_path = custom_asprintf("%s%c%s", settings_get_string("internal.configdirfull"), PATH_SEPARATOR, TONIES_JSON_FILE);
        tonies_custom_json_path = custom_asprintf("%s%c%s", settings_get_string("internal.configdirfull"), PATH_SEPARATOR, TONIES_CUSTOM_JSON_FILE);
        tonies_json_tmp_path = custom_asprintf("%s%c%s", settings_get_string("internal.configdirfull"), PATH_SEPARATOR, TONIES_JSON_TMP_FILE);

        tonies_readJson(tonies_custom_json_path, &toniesCustomJsonCache, &toniesCustomJsonCount);
        tonies_readJson(tonies_json_path, &toniesJsonCache, &toniesJsonCount);
        tonieboxes_cacheImages();
        toniesJsonInitialized = true;
    }

    if (!toniesV2JsonInitialized)
    {
        toniesV2CustomJsonCount = 0;
        toniesV2_json_path = custom_asprintf("%s%c%s", settings_get_string("internal.configdirfull"), PATH_SEPARATOR, TONIESV2_JSON_FILE);
        toniesV2_custom_json_path = custom_asprintf("%s%c%s", settings_get_string("internal.configdirfull"), PATH_SEPARATOR, TONIESV2_CUSTOM_JSON_FILE);
        toniesV2_json_tmp_path = custom_asprintf("%s%c%s", settings_get_string("internal.configdirfull"), PATH_SEPARATOR, TONIES_JSON_TMP_FILE);

        toniesV2_readJson(toniesV2_custom_json_path, &toniesV2CustomJsonCache, &toniesV2CustomJsonCount);
        toniesV2_readJson(toniesV2_json_path, &toniesV2JsonCache, &toniesV2JsonCount);
        toniesV2JsonInitialized = true;
    }
    mutex_unlock(MUTEX_TONIES_JSON_CACHE);
}

void tonies_downloadHeader(void *src_ctx, HttpClientContext *cloud_ctx, const char *header, const char *value)
{
    cbr_ctx_t *ctx = (cbr_ctx_t *)src_ctx;
    tonies_download_t *download = (tonies_download_t *)ctx->customData;

    if (cloud_ctx->statusCode == 200 && header != NULL && value != NULL && osStrcasecmp(header, "ETag") == 0)
    {
        if (osStrlen(value) < sizeof(download->etag))
        {
            osStrcpy(download->etag, value);
        }
    }
}

void tonies_downloadBody(void *src_ctx, HttpClientContext *cloud_ctx, const char *payload, size_t length, error_t error)
{
    cbr_ctx_t *ctx = (cbr_ctx_t *)src_ctx;
    HttpClientContext *httpClientContext = (HttpClientContext *)cloud_ctx;
    tonies_download_t *download = (tonies_download_t *)ctx->customData;

    if (httpClientContext->statusCode == 200)
    {
        if (ctx->file == NULL)
        {
            ctx->file = fsOpenFile(download->tmp_path, FS_FILE_MODE_WRITE | FS_FILE_MODE_TRUNC);
            if (ctx->file == NULL)
            {
                TRACE_ERROR("Failed to open %s\r\n", download->tmp_path);
                return;
            }
        }
        error_t errorWrite = NO_ERROR;
        if (length > 0)
        {
            errorWrite = fsWriteFile(ctx->file, (void *)payload, length);
        }

        bool_t finished = false;
        if (error == ERROR_END_OF_STREAM)
        {
            finished = true;
        }
        else if (error != NO_ERROR)
        {
            finished = true;
            TRACE_ERROR("tonies.json download body error=%s\r\n", error2text(error));
        }
        if (errorWrite != NO_ERROR)
        {
            finished = true;
            TRACE_ERROR("tonies.json (%s) write error=%s\r\n", download->tmp_path, error2text(error));
        }

        if (finished)
        {
            fsCloseFile(ctx->file);
            ctx->file = NULL;
        }
    }
}

static error_t tonies_download()
{
    TRACE_INFO("Updating tonies.json from api.revvox.de...\r\n");
    cbr_ctx_t ctx;
    client_ctx_t client_ctx = {
        .settings = get_settings(),
    };

    /* Own copies of the paths: tonies_deinit frees the shared ones, which
       saving tonies.custom.json or /api/toniesJsonReload may do while the
       download runs. */
    const char *config_dir = settings_get_string("internal.configdirfull");
    char *json_path = custom_asprintf("%s%c%s", config_dir, PATH_SEPARATOR, TONIES_JSON_FILE);
    char *tmp_path = custom_asprintf("%s%c%s", config_dir, PATH_SEPARATOR, TONIES_JSON_TMP_FILE);

    tonies_download_t download = {.tmp_path = tmp_path};

    const char *uri_base = "api.revvox.de";
    const char *uri_path = "/tonies.json?source=teddyCloud&version=" BUILD_GIT_SHORT_SHA;
    const char *queryString = NULL;
    fillBaseCtx(NULL, uri_path, queryString, V1_LOG, &ctx, &client_ctx);
    ctx.customData = &download;
    if (osStrlen(toniesJsonEtag) > 0 && fsFileExists(json_path))
    {
        ctx.if_none_match = toniesJsonEtag;
    }
    req_cbr_t cbr = {
        .ctx = &ctx,
        .header = &tonies_downloadHeader,
        .body = &tonies_downloadBody,
    };

    ctx.file = NULL;
    fsDeleteFile(tmp_path);
    uint32_t status = 0;
    // TODO: Be sure HTTPS CA is checked!
    error_t error = web_request(uri_base, 443, true, uri_path, queryString, "GET", NULL, 0, NULL, &cbr, false, false, &status);

    if (error == NO_ERROR && status == HTTP_STATUS_NOT_MODIFIED)
    {
        TRACE_INFO("... tonies.json is unchanged, keeping it\r\n");
    }
    else if (error == NO_ERROR && status == 200 && fsFileExists(tmp_path))
    {
        fsDeleteFile(json_path);
        fsRenameFile(tmp_path, json_path);
        osStrcpy(toniesJsonEtag, download.etag);
        TRACE_INFO("... success updating tonies.json from api.revvox.de, reloading\r\n");
        tonies_deinit();
        tonies_init();
    }
    else
    {
        TRACE_ERROR("... failed updating tonies.json error=%s status=%" PRIu32 "\r\n", error2text(error), status);
        fsDeleteFile(tmp_path);
    }

    osFreeMem(json_path);
    osFreeMem(tmp_path);
    return error;
}

error_t tonies_update()
{
    mutex_lock(MUTEX_TONIES_JSON_CACHE);
    bool running = toniesJsonUpdateRunning;
    bool exiting = settings_get_bool("internal.exit");
    if (!running && !exiting)
    {
        toniesJsonUpdateRunning = true;
    }
    mutex_unlock(MUTEX_TONIES_JSON_CACHE);
    if (exiting)
    {
        TRACE_INFO("Not updating tonies.json while teddyCloud shuts down\r\n");
        return ERROR_ABORTED;
    }
    if (running)
    {
        TRACE_INFO("tonies.json is being updated already\r\n");
        return ERROR_ALREADY_RUNNING;
    }

    error_t error = tonies_download();

    mutex_lock(MUTEX_TONIES_JSON_CACHE);
    toniesJsonUpdateRunning = false;
    mutex_unlock(MUTEX_TONIES_JSON_CACHE);
    return error;
}

static void tonies_updateTask(void *arg)
{
    (void)arg;
    systime_t last = osGetSystemTime();
    uint32_t seed = (uint32_t)time(NULL) ^ (uint32_t)last;
    systime_t jitter = (seed * 2654435761u) % TONIES_JSON_UPDATE_JITTER_MS;
    while (true)
    {
        osDelayTask(TONIES_JSON_UPDATE_POLL_MS);
        if (settings_get_bool("internal.exit"))
        {
            break;
        }

        uint32_t hours = settings_get_unsigned("core.tonies_json_update_interval");
        if (hours == 0 || !settings_get_bool("core.tonies_json_auto_update"))
        {
            continue;
        }
        /* systime_t is milliseconds in 32 bits; the unsigned difference is
           right across its wrap-around every 49 days, and 168 hours plus the jitter fit. */
        if (osGetSystemTime() - last < (systime_t)hours * 60 * 60 * 1000 + jitter)
        {
            continue;
        }
        last = osGetSystemTime();
        jitter = (++seed * 2654435761u) % TONIES_JSON_UPDATE_JITTER_MS;
        tonies_update();
    }
}

void tonies_waitForUpdate()
{
    for (systime_t waited = 0; waited < TONIES_JSON_UPDATE_SHUTDOWN_WAIT_MS; waited += 100)
    {
        mutex_lock(MUTEX_TONIES_JSON_CACHE);
        bool running = toniesJsonUpdateRunning;
        mutex_unlock(MUTEX_TONIES_JSON_CACHE);
        if (!running)
        {
            return;
        }
        osDelayTask(100);
    }
    TRACE_WARNING("tonies.json update still running at shutdown\r\n");
}

void tonies_startUpdateTask()
{
    OsTaskParameters taskParams = OS_TASK_DEFAULT_PARAMS;
    if (osCreateTask("tonies.json update", &tonies_updateTask, NULL, &taskParams) == (OsTaskId)OS_INVALID_TASK_ID)
    {
        TRACE_ERROR("Failed to start the periodic tonies.json update\r\n");
    }
}

error_t toniesV2_update()
{
    TRACE_INFO("Updating tonies.json from api.revvox.de...\r\n");
    cbr_ctx_t ctx;
    client_ctx_t client_ctx = {
        .settings = get_settings(),
    };

    const char *uri_base = "api.revvox.de";
    const char *uri_path = "/toniesV2.json?source=teddyCloud&version=" BUILD_GIT_SHORT_SHA;
    const char *queryString = NULL;
    fillBaseCtx(NULL, uri_path, queryString, V1_LOG, &ctx, &client_ctx);
    tonies_download_t download = {.tmp_path = tonies_json_tmp_path};
    ctx.customData = &download;
    req_cbr_t cbr = {
        .ctx = &ctx,
        .body = &tonies_downloadBody,
    };

    ctx.file = NULL;
    fsDeleteFile(tonies_json_tmp_path);
    // TODO: Be sure HTTPS CA is checked!
    error_t error = web_request(uri_base, 443, true, uri_path, queryString, "GET", NULL, 0, NULL, &cbr, false, false, NULL);

    if (error == NO_ERROR && fsFileExists(tonies_json_tmp_path))
    {
        fsDeleteFile(tonies_json_path);
        fsRenameFile(tonies_json_tmp_path, tonies_json_path);
        TRACE_INFO("... success updating tonies.json from api.revvox.de, reloading\r\n");
        tonies_deinit();
        tonies_init();
    }
    else
    {
        TRACE_ERROR("... failed updating tonies.json error=%s\r\n", error2text(error));
    }
    return error;
}

void tonieboxes_downloadBody(void *src_ctx, HttpClientContext *cloud_ctx, const char *payload, size_t length, error_t error)
{
    cbr_ctx_t *ctx = (cbr_ctx_t *)src_ctx;
    HttpClientContext *httpClientContext = (HttpClientContext *)cloud_ctx;

    if (httpClientContext->statusCode == 200)
    {
        if (ctx->file == NULL)
        {
            char *target = custom_asprintf("%s%c%s", settings_get_string("internal.configdirfull"), PATH_SEPARATOR, TONIEBOX_JSON_FILE);
            char *target_tmp = custom_asprintf("%s.tmp", target);
            ctx->file = fsOpenFile(target_tmp, FS_FILE_MODE_WRITE | FS_FILE_MODE_TRUNC);
            osFreeMem(target);
            osFreeMem(target_tmp);
            if (ctx->file == NULL)
            {
                TRACE_ERROR("Failed to open tonieboxes.json temp file\r\n");
                return;
            }
        }
        error_t errorWrite = NO_ERROR;
        if (length > 0)
        {
            errorWrite = fsWriteFile(ctx->file, (void *)payload, length);
        }

        bool_t finished = false;
        if (error == ERROR_END_OF_STREAM)
        {
            finished = true;
        }
        else if (error != NO_ERROR)
        {
            finished = true;
            TRACE_ERROR("tonieboxes.json download body error=%s\r\n", error2text(error));
        }
        if (errorWrite != NO_ERROR)
        {
            finished = true;
            TRACE_ERROR("tonieboxes.json (%s) write error=%s\r\n", tonies_json_tmp_path, error2text(error));
        }

        if (finished)
        {
            fsCloseFile(ctx->file);
            ctx->file = NULL;
        }
    }
}
error_t tonieboxes_update()
{
    TRACE_INFO("Updating tonies.json from api.revvox.de...\r\n");
    cbr_ctx_t ctx;
    client_ctx_t client_ctx = {
        .settings = get_settings(),
    };

    char *target = custom_asprintf("%s%c%s", settings_get_string("internal.configdirfull"), PATH_SEPARATOR, TONIEBOX_JSON_FILE);
    char *target_tmp = custom_asprintf("%s.tmp", target);

    const char *uri_base = "api.revvox.de";
    const char *uri_path = "/tonieboxes.json?source=teddyCloud&version=" BUILD_GIT_SHORT_SHA;
    const char *queryString = NULL;
    fillBaseCtx(NULL, uri_path, queryString, V1_LOG, &ctx, &client_ctx);
    req_cbr_t cbr = {
        .ctx = &ctx,
        .body = &tonieboxes_downloadBody,
    };

    ctx.file = NULL;
    fsDeleteFile(target_tmp);
    // TODO: Be sure HTTPS CA is checked!
    error_t error = web_request(uri_base, 443, true, uri_path, queryString, "GET", NULL, 0, NULL, &cbr, false, false, NULL);

    if (error == NO_ERROR && fsFileExists(target_tmp))
    {
        fsDeleteFile(target);
        fsRenameFile(target_tmp, target);
        TRACE_INFO("... success updating tonieboxes.json from api.revvox.de, reloading\r\n");
        tonies_deinit();
        tonies_init();
    }
    else
    {
        TRACE_ERROR("... failed updating tonieboxes.json error=%s\r\n", error2text(error));
    }
    osFreeMem(target);
    osFreeMem(target_tmp);
    return error;
}

char *tonies_jsonGetString(cJSON *jsonElement, char *name)
{

    cJSON *attr = cJSON_GetObjectItemCaseSensitive(jsonElement, name);
    if (cJSON_IsString(attr))
    {
        return strdup(attr->valuestring);
    }
    return strdup("");
}

uint32_t tonies_jsonGetUInt32(cJSON *jsonElement, char *name)
{
    cJSON *attr = cJSON_GetObjectItemCaseSensitive(jsonElement, name);
    if (cJSON_IsNumber(attr))
    {
        return attr->valuedouble;
    }
    return 0;
}

void tonies_readJson(char *source, toniesJson_item_t **retCache, size_t *retCount)
{
#if TONIES_JSON_CACHED == 1
    size_t toniesCount = 0;
    toniesJson_item_t *toniesCache = NULL;

    size_t fileSize = 0;
    fsGetFileSize(source, (uint32_t *)(&fileSize));
    TRACE_INFO("Trying to read %s with size %" PRIuSIZE "\r\n", source, fileSize);

    FsFile *fsFile = fsOpenFile(source, FS_FILE_MODE_READ);
    if (fsFile != NULL)
    {
        size_t sizeRead;
        char *data = osAllocMem(fileSize);
        size_t pos = 0;

        while (pos < fileSize)
        {
            if (fsReadFile(fsFile, &data[pos], fileSize - pos, &sizeRead) != NO_ERROR || sizeRead == 0)
            {
                break;
            }
            pos += sizeRead;
        }
        fsCloseFile(fsFile);

        cJSON *toniesJson = cJSON_ParseWithLengthOpts(data, fileSize, 0, 0);
        cJSON *tonieJson;
        if (toniesJson == NULL)
        {
            osFreeMem(data);
            if (fileSize > 0)
            {
                TRACE_ERROR("Json parse error\r\n");
            }
            cJSON_Delete(toniesJson);
        }
        else
        {
            osFreeMem(data);
            size_t line = 0;
            toniesCount = cJSON_GetArraySize(toniesJson);
            toniesCache = osAllocMem(toniesCount * sizeof(toniesJson_item_t));
            cJSON_ArrayForEach(tonieJson, toniesJson)
            {
                cJSON *arrayJson;
                toniesJson_item_t *item = &toniesCache[line++];
                char *no_str = tonies_jsonGetString(tonieJson, "no");
                item->no = atoi(no_str);
                free(no_str);
                item->model = tonies_jsonGetString(tonieJson, "model");

                arrayJson = cJSON_GetObjectItem(tonieJson, "audio_id");
                item->audio_ids_count = (uint8_t)cJSON_GetArraySize(arrayJson);
                item->audio_ids = osAllocMem(item->audio_ids_count * sizeof(uint32_t));
                for (size_t i = 0; i < item->audio_ids_count; i++)
                {
                    cJSON *arrayItemJson = cJSON_GetArrayItem(arrayJson, i);
                    if (arrayItemJson != NULL && cJSON_IsString(arrayItemJson) && arrayItemJson->valuestring != NULL)
                    {
                        item->audio_ids[i] = atoi(arrayItemJson->valuestring);
                    }
                    else if (arrayItemJson != NULL && cJSON_IsNumber(arrayItemJson))
                    {
                        item->audio_ids[i] = (uint32_t)arrayItemJson->valuedouble;
                    }
                    else
                    {
                        item->audio_ids[i] = 0;
                    }
                }
                arrayJson = cJSON_GetObjectItem(tonieJson, "hash");
                item->hashes_count = (uint8_t)cJSON_GetArraySize(arrayJson);
                item->hashes = osAllocMem(item->hashes_count * sizeof(uint8_t) * 20);
                for (size_t i = 0; i < item->hashes_count; i++)
                {
                    cJSON *arrayItemJson = cJSON_GetArrayItem(arrayJson, i);
                    if (arrayItemJson == NULL || arrayItemJson->valuestring == NULL || osStrlen(arrayItemJson->valuestring) != 40)
                    {
                        break;
                    }
                    for (size_t j = 0; j < 20; j++)
                    {
                        sscanf(&arrayItemJson->valuestring[j * 2], "%2hhx", &item->hashes[(i * 20) + j]);
                    }
                }
                item->title = tonies_jsonGetString(tonieJson, "title");
                item->episodes = tonies_jsonGetString(tonieJson, "episodes");
                item->series = tonies_jsonGetString(tonieJson, "series");

                const cJSON *tracks = cJSON_GetObjectItemCaseSensitive(tonieJson, "tracks");
                item->tracks_count = cJSON_GetArraySize(tracks);
                if (item->tracks_count > 0)
                {
                    item->tracks = osAllocMem(item->tracks_count * sizeof(char *));
                    size_t i = 0;
                    const cJSON *track;
                    cJSON_ArrayForEach(track, tracks)
                    {
                        /* tracks_count is a uint8_t and was assigned from a
                           (possibly larger, truncated) array size; never write
                           past the allocation, and use a size_t index so it
                           cannot wrap. */
                        if (i >= item->tracks_count)
                        {
                            break;
                        }
                        if (track != NULL && cJSON_IsString(track) && track->valuestring != NULL)
                        {
                            item->tracks[i++] = strdup(track->valuestring);
                        }
                        else
                        {
                            item->tracks[i++] = strdup("");
                        }
                    }
                }

                char *releaseString = tonies_jsonGetString(tonieJson, "release");
                item->release = atoi(releaseString);
                osFreeMem(releaseString);
                item->language = tonies_jsonGetString(tonieJson, "language");
                item->category = tonies_jsonGetString(tonieJson, "category");

                char *pic_link = tonies_jsonGetString(tonieJson, "pic");

                if (osStrlen(pic_link) > 0 && settings_get_bool("tonie_json.cache_images"))
                {
                    cache_entry_t *cache = cache_add(pic_link);

                    if (cache)
                    {
                        osFreeMem(pic_link);
                        pic_link = strdup(cache->cached_url);

                        TRACE_DEBUG("Cache URL would be: '%s'\r\n", cache->cached_url);

                        if (settings_get_bool("tonie_json.cache_preload"))
                        {
                            /* try to download and cache the file */
                            cache_fetch_entry(cache);
                        }
                    }
                }
                item->picture = pic_link;
            }
            cJSON_Delete(toniesJson);
        }
    }
    else
    {
        TRACE_INFO("Create empty json file\r\n");
        fsFile = fsOpenFile(source, FS_FILE_MODE_WRITE);
        if (fsFile != NULL)
        {
            fsWriteFile(fsFile, "[]", 2);
            fsCloseFile(fsFile);
        }
        else
        {
            TRACE_ERROR("...could not create file\r\n");
        }
    }

    /* first save old pointer, then update return values */
    void *oldPtr = *retCache;

    *retCache = toniesCache;
    *retCount = toniesCount;

    if (oldPtr)
    {
        osFreeMem(oldPtr);
    }
#endif
}

void toniesV2_readJson(char *source, toniesV2Json_item_t **toniesCache, size_t *toniesCount)
{
#if TONIES_JSON_CACHED == 1

#endif
}

toniesJson_item_t *tonies_byAudioIdHash_base(uint32_t audio_id, uint8_t *hash, toniesJson_item_t *toniesCache, size_t toniesCount)
{
#if TONIES_JSON_CACHED == 1
    for (size_t i = 0; i < toniesCount; i++)
    {
        for (size_t j = 0; j < toniesCache[i].audio_ids_count; j++)
        {
            if (toniesCache[i].audio_ids[j] == audio_id || (audio_id < TEDDY_BENCH_AUDIO_ID_DEDUCT && toniesCache[i].audio_ids[j] == audio_id + TEDDY_BENCH_AUDIO_ID_DEDUCT))
            {
                for (size_t k = 0; k < toniesCache[i].hashes_count; k++)
                {
                    if (hash == NULL || osMemcmp(toniesCache[i].hashes + (k * 20), hash, 20) == 0)
                        return &toniesCache[i];
                }
            }
        }
    }
#else
    // cJSON_ParseWithLengthOpts
#endif
    return NULL;
}

toniesJson_item_t *tonies_byAudioId(uint32_t audio_id)
{
    mutex_lock(MUTEX_TONIES_JSON_CACHE);
    toniesJson_item_t *item = tonies_byAudioIdHash_base(audio_id, NULL, toniesCustomJsonCache, toniesCustomJsonCount);

    if (!item)
    {
        item = tonies_byAudioIdHash_base(audio_id, NULL, toniesJsonCache, toniesJsonCount);
    }

    mutex_unlock(MUTEX_TONIES_JSON_CACHE);
    return item;
}

toniesJson_item_t *tonies_byAudioIdHash(uint32_t audio_id, uint8_t *hash)
{
    mutex_lock(MUTEX_TONIES_JSON_CACHE);
    toniesJson_item_t *item = tonies_byAudioIdHash_base(audio_id, hash, toniesCustomJsonCache, toniesCustomJsonCount);
    if (!item)
    {
        item = tonies_byAudioIdHash_base(audio_id, hash, toniesJsonCache, toniesJsonCount);
    }

    mutex_unlock(MUTEX_TONIES_JSON_CACHE);
    return item;
}

/* Tonies encoded in the same second share the audio id and differ only in the hash, so a known hash
 * picks the right one. Without a hash, or when no entry lists it, the first tonie with the audio id is
 * returned, which may be another tonie of the same batch. */
toniesJson_item_t *tonies_byAudioIdPreferHash(uint32_t audio_id, uint8_t *hash)
{
    toniesJson_item_t *item = NULL;
    if (hash != NULL)
    {
        item = tonies_byAudioIdHash(audio_id, hash);
    }
    if (item == NULL)
    {
        item = tonies_byAudioId(audio_id);
    }
    return item;
}

toniesJson_item_t *tonies_byModel_base(char *model, toniesJson_item_t *toniesCache, size_t toniesCount)
{
    if (model == NULL || osStrcmp(model, "") == 0)
        return NULL;
#if TONIES_JSON_CACHED == 1
    for (size_t i = 0; i < toniesCount; i++)
    {
        if (osStrcasecmp(toniesCache[i].model, model) == 0)
            return &toniesCache[i];
    }
#else
        // cJSON_ParseWithLengthOpts
#endif
    return NULL;
}

toniesJson_item_t *tonies_byModel(char *model)
{
    mutex_lock(MUTEX_TONIES_JSON_CACHE);

    toniesJson_item_t *item = tonies_byModel_base(model, toniesCustomJsonCache, toniesCustomJsonCount);
    if (!item)
    {
        item = tonies_byModel_base(model, toniesJsonCache, toniesJsonCount);
    }

    mutex_unlock(MUTEX_TONIES_JSON_CACHE);
    return item;
}

static bool tonies_hasPicture_base(const char *url, toniesJson_item_t *toniesCache, size_t toniesCount)
{
    for (size_t i = 0; i < toniesCount; i++)
    {
        if (toniesCache[i].picture != NULL && osStrcmp(toniesCache[i].picture, url) == 0)
        {
            return true;
        }
    }
    return false;
}

bool tonies_hasPicture(const char *url)
{
    mutex_lock(MUTEX_TONIES_JSON_CACHE);
    bool found = tonies_hasPicture_base(url, toniesCustomJsonCache, toniesCustomJsonCount) ||
                 tonies_hasPicture_base(url, toniesJsonCache, toniesJsonCount);
    mutex_unlock(MUTEX_TONIES_JSON_CACHE);
    return found;
}

toniesJson_item_t *tonies_byAudioIdHashModel(uint32_t audio_id, uint8_t *hash, char *model)
{
    toniesJson_item_t *item = tonies_byAudioIdHash(audio_id, hash);
    if (!item)
    {
        item = tonies_byModel(model);
    }

    return item;
}

const char *tonies_strcasestr(const char *haystack, const char *needle)
{
    while (*haystack)
    {
        const char *h = haystack;
        const char *n = needle;

        // Compare strings case-insensitively
        while (*h && *n && (tolower(*h) == tolower(*n)))
        {
            h++;
            n++;
        }

        // If the end of needle is reached, match found
        if (!*n)
        {
            return haystack;
        }

        haystack++;
    }

    return NULL;
}

bool tonies_byModelSeriesEpisode_base(char *model, char *series, char *episode, toniesJson_item_t *result[TONIES_SEARCH_MAX], size_t *result_size, size_t max_slots, toniesJson_item_t *toniesCache, size_t toniesCount)
{
#if TONIES_JSON_CACHED == 1
    size_t count = *result_size;
    bool hasModel = model != NULL && osStrlen(model) > 0;
    bool hasSeries = series != NULL && osStrlen(series) > 0;
    bool hasEpisode = episode != NULL && osStrlen(episode) > 0;
    size_t fields = hasModel + hasSeries + hasEpisode;

    if (hasModel)
    {
        size_t count_model = 0;
        for (size_t i = 0; i < toniesCount; i++)
        {
            if (count >= max_slots || count_model >= (max_slots - count) / fields)
            {
                break;
            }
            if (tonies_strcasestr(toniesCache[i].model, model) != NULL)
            {
                bool duplicate = false;
                for (size_t j = 0; j < count; j++)
                {
                    if (osStrcasecmp(result[j]->model, toniesCache[i].model) == 0)
                    {
                        duplicate = true;
                        break;
                    }
                }
                if (!duplicate)
                {
                    result[count++] = &toniesCache[i];
                    count_model++;
                }
            }
        }
        fields--;
    }
    if (hasSeries)
    {
        size_t count_series = 0;
        for (size_t i = 0; i < toniesCount; i++)
        {
            if (count >= max_slots || count_series >= (max_slots - count) / fields)
            {
                break;
            }
            if (tonies_strcasestr(toniesCache[i].series, series) != NULL)
            {
                bool duplicate = false;
                for (size_t j = 0; j < count; j++)
                {
                    if (osStrcasecmp(result[j]->model, toniesCache[i].model) == 0)
                    {
                        duplicate = true;
                        break;
                    }
                }
                if (!duplicate)
                {
                    result[count++] = &toniesCache[i];
                    count_series++;
                }
            }
        }
        fields--;
    }
    if (hasEpisode)
    {
        size_t count_episode = 0;
        for (size_t i = 0; i < toniesCount; i++)
        {
            if (count >= max_slots || count_episode >= (max_slots - count))
            {
                break;
            }
            if (tonies_strcasestr(toniesCache[i].episodes, episode) != NULL)
            {
                bool duplicate = false;
                for (size_t j = 0; j < count; j++)
                {
                    if (osStrcasecmp(result[j]->model, toniesCache[i].model) == 0)
                    {
                        duplicate = true;
                        break;
                    }
                }
                if (!duplicate)
                {
                    result[count++] = &toniesCache[i];
                    count_episode++;
                }
            }
        }
    }
    *result_size = count;
    return *result_size > 0;
#else
    return false;
#endif
}

bool tonies_byModelSeriesEpisode(char *model, char *series, char *episode, toniesJson_item_t *result[TONIES_SEARCH_MAX], size_t *result_size)
{
    size_t count = 0;
    mutex_lock(MUTEX_TONIES_JSON_CACHE);
    tonies_byModelSeriesEpisode_base(model, series, episode, result, &count, TONIES_SEARCH_MAX / 2, toniesCustomJsonCache, toniesCustomJsonCount);
    tonies_byModelSeriesEpisode_base(model, series, episode, result, &count, TONIES_SEARCH_MAX, toniesJsonCache, toniesJsonCount);
    mutex_unlock(MUTEX_TONIES_JSON_CACHE);
    *result_size = count;
    return *result_size > 0;
}

void tonies_deinit_base(toniesJson_item_t *toniesCache, size_t *toniesCount)
{
#if TONIES_JSON_CACHED == 1
    size_t count = *toniesCount;
    *toniesCount = 0;
    for (size_t i = 0; i < count; i++)
    {
        toniesJson_item_t *item = &toniesCache[i];
        osFreeMem(item->model);
        osFreeMem(item->audio_ids);
        osFreeMem(item->hashes);
        osFreeMem(item->title);
        osFreeMem(item->episodes);
        osFreeMem(item->series);
        osFreeMem(item->language);
        osFreeMem(item->category);
        osFreeMem(item->picture);
        if (item->tracks_count > 0)
        {
            for (size_t track = 0; track < item->tracks_count; track++)
            {
                osFreeMem(item->tracks[track]);
            }
            osFreeMem(item->tracks);
        }
    }
    osFreeMem(toniesCache);
#endif
}

void tonies_deinit()
{
    mutex_lock(MUTEX_TONIES_JSON_CACHE);
    tonies_deinit_base(toniesJsonCache, &toniesJsonCount);
    tonies_deinit_base(toniesCustomJsonCache, &toniesCustomJsonCount);

    toniesJsonCache = NULL;
    toniesCustomJsonCache = NULL;

    osFreeMem(tonies_json_path);
    osFreeMem(tonies_custom_json_path);
    osFreeMem(tonies_json_tmp_path);

    tonies_json_path = NULL;
    tonies_custom_json_path = NULL;
    tonies_json_tmp_path = NULL;

    toniesJsonInitialized = false;
    mutex_unlock(MUTEX_TONIES_JSON_CACHE);
}
