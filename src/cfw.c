#include <ctype.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "cfw_internal.h"
#include "cfw_mqtt.h"
#include "cfw_resume.h"
#include "date_time.h"
#include "debug.h"
#include "error_text.h"
#include "fs_ext.h"
#include "handler.h"
#include "handler_sse.h"
#include "mutex_manager.h"
#include "os_port.h"
#include "server_helpers.h"
#include "toniebox_state.h"

#define CFW_SYNC_INTERVAL 30
#define CFW_SYNC_UNANSWERED_MAX 3
/* a box with the battery report logs a measurement a little more than every two minutes: it is online
   until it misses one, and one silent for longer than CFW_SILENT_MAX is gone */
#define CFW_ONLINE_TIMEOUT 180
#define CFW_SILENT_MAX 600
/* a remote command the box did not get within this many seconds is dropped */
#define CFW_REMOTE_MAX_AGE 60
/* global resume for all tonies reads the content folder at most this often, in seconds */
#define CFW_CONTENT_READ_INTERVAL 60

#define CFW_LOG_GROUP 22
#define CFW_FUNC_HELLO 32257
#define CFW_FUNC_SETTINGS_CHANGED 32258
#define CFW_FUNC_LOCKED_GESTURE 32259
#define CFW_FUNC_REMOTE_RESULT 32260
#define CFW_FUNC_STATUS 32261
#define CFW_FUNC_BATTERY 32262
#define CFW_FUNC_POSITION 32263
#define CFW_FUNC_POSITION_QUERY 32264
/* a position query waits this long for the report of the box the figure still plays on */
#define CFW_RESUME_WAIT 2

static cfw_box_t cfw_boxes[MAX_OVERLAYS];

void cfw_lock(void)
{
    mutex_lock(MUTEX_CFW);
}

void cfw_unlock(void)
{
    mutex_unlock(MUTEX_CFW);
}

/* temporary files of an earlier run (an upload, a download or a write cut off by a stop) in <firmwaredir>/cfw/ */
static void remove_temp_files(void)
{
    char *dir = custom_asprintf("%s%ccfw", get_settings()->internal.firmwaredirfull, PATH_SEPARATOR);
    FsDir *fsDir = dir ? fsOpenDir(dir) : NULL;
    FsDirEntry entry;
    while (fsDir != NULL && fsReadDir(fsDir, &entry) == NO_ERROR)
    {
        size_t length = osStrlen(entry.name);
        if (!(entry.attributes & FS_FILE_ATTR_DIRECTORY) && length > 4 && osStrcmp(&entry.name[length - 4], ".tmp") == 0)
        {
            char *path = custom_asprintf("%s%c%s", dir, PATH_SEPARATOR, entry.name);
            if (path != NULL && fsDeleteFile(path) == NO_ERROR)
            {
                TRACE_INFO("CFW: removed the leftover %s\r\n", path);
            }
            osFreeMem(path);
        }
    }
    if (fsDir != NULL)
    {
        fsCloseDir(fsDir);
    }
    osFreeMem(dir);
}

void cfw_init(void)
{
    remove_temp_files();
}

/* a number of its own for each temporary file; not under the CFW lock, as cfw_write_file runs under it */
uint32_t cfw_temp_number(void)
{
    static uint32_t counter = 0;
    mutex_lock(MUTEX_CFW_TMP);
    uint32_t number = ++counter;
    mutex_unlock(MUTEX_CFW_TMP);
    return number;
}

void cfw_deinit(void)
{
    cfw_lock();
    for (size_t i = 0; i < MAX_OVERLAYS; i++)
    {
        osFreeMem(cfw_boxes[i].known);
        osFreeMem(cfw_boxes[i].contentRuids);
        cfw_battery_free(&cfw_boxes[i]);
    }
    osMemset(cfw_boxes, 0, sizeof(cfw_boxes));
    cfw_resume_free();
    cfw_unlock();
    cfw_firmware_deinit();
}

char *cfw_dir(const char *base, const char *sub)
{
    char *dir = custom_asprintf("%s%ccfw%c%s", base, PATH_SEPARATOR, PATH_SEPARATOR, sub);
    if (dir != NULL && !fsDirExists(dir))
    {
        fsCreateDirEx(dir, true);
    }
    return dir;
}

/* the whole file; NULL when it is missing, unreadable or longer than maxLength */
uint8_t *cfw_read_file(const char *path, size_t maxLength, size_t *length)
{
    uint32_t size = 0;
    if (fsGetFileSize(path, &size) != NO_ERROR || size > maxLength)
    {
        return NULL;
    }
    uint8_t *data = osAllocMem(size + 1);
    FsFile *file = data ? fsOpenFile(path, FS_FILE_MODE_READ) : NULL;
    if (file == NULL)
    {
        osFreeMem(data);
        return NULL;
    }
    size_t total = 0;
    size_t read = 0;
    while (total < size && fsReadFile(file, &data[total], size - total, &read) == NO_ERROR && read > 0)
    {
        total += read;
    }
    fsCloseFile(file);
    if (total != size)
    {
        osFreeMem(data);
        return NULL;
    }
    data[size] = '\0';
    *length = size;
    return data;
}

/* written to a temporary file of its own first, so that a power loss never leaves a half file and two writers of
   the same file never share one */
bool cfw_write_file(const char *path, const void *data, size_t length)
{
    char *tmp = custom_asprintf("%s.%" PRIu32 ".tmp", path, cfw_temp_number());
    FsFile *file = tmp ? fsOpenFile(tmp, FS_FILE_MODE_WRITE | FS_FILE_MODE_CREATE | FS_FILE_MODE_TRUNC) : NULL;
    if (file == NULL)
    {
        osFreeMem(tmp);
        return false;
    }
    error_t err = fsWriteFile(file, (void *)data, length);
    fsCloseFile(file);
    if (err == NO_ERROR)
    {
        err = fsMoveFile(tmp, path, true);
    }
    if (err != NO_ERROR)
    {
        fsDeleteFile(tmp);
    }
    osFreeMem(tmp);
    return err == NO_ERROR;
}

/* the time stamp of a changed file: the newer file wins, also against a box clock ahead */
uint32_t cfw_next_timestamp(uint32_t previous)
{
    uint32_t now = (uint32_t)time(NULL);
    return now > previous ? now : previous + 1;
}

bool cfw_parse_ruid(const char *text, uint64_t *ruid)
{
    if (text == NULL || osStrlen(text) != 16)
    {
        return false;
    }
    for (size_t i = 0; i < 16; i++)
    {
        if (!isxdigit((unsigned char)text[i]))
        {
            return false;
        }
    }
    *ruid = strtoull(text, NULL, 16);
    return true;
}

void cfw_format_ruid(uint64_t ruid, char text[17])
{
    osSprintf(text, "%016" PRIX64, ruid);
}

/* tag settings files: <configdir>/cfw/tags/<RUID>.TBS */
static char *tag_path(uint64_t ruid)
{
    char text[17];
    cfw_format_ruid(ruid, text);
    char *dir = cfw_dir(get_settings()->internal.configdirfull, "tags");
    char *path = dir ? custom_asprintf("%s%c%s.TBS", dir, PATH_SEPARATOR, text) : NULL;
    osFreeMem(dir);
    return path;
}

bool cfw_store_read_tag(uint64_t ruid, uint8_t *file, size_t *length)
{
    char *path = tag_path(ruid);
    size_t size = 0;
    uint8_t *data = path ? cfw_read_file(path, CFW_TBS_MAX, &size) : NULL;
    bool valid = data != NULL && cfw_tbs_valid(data, size);
    if (valid)
    {
        osMemcpy(file, data, size);
        *length = size;
    }
    osFreeMem(data);
    osFreeMem(path);
    return valid;
}

bool cfw_store_write_tag(uint64_t ruid, const uint8_t *file, size_t length)
{
    char *path = tag_path(ruid);
    bool written = path != NULL && cfw_write_file(path, file, length);
    osFreeMem(path);
    return written;
}

bool cfw_enabled(const settings_t *settings)
{
    return get_settings()->cfw.enabled && settings->cfw.enabled;
}

uint32_t cfw_led_max(const settings_t *settings)
{
    return cfw_enabled(settings) ? CFW_LED_DIMMED_PERMANENT : 2;
}

uint32_t cfw_led_for_original_firmware(uint32_t led)
{
    if (led == CFW_LED_OFF_PERMANENT)
    {
        return 1;
    }
    if (led == CFW_LED_DIMMED_PERMANENT)
    {
        return 2;
    }
    return led > 2 ? 0 : led;
}

bool cfw_tag_is_event(settings_t *settings, uint64_t ruid)
{
    if (settings == NULL || !cfw_enabled(settings))
    {
        return false;
    }
    uint8_t file[CFW_TBS_MAX];
    size_t length = 0;
    return cfw_store_read_tag(ruid, file, &length) && cfw_tbs_kind(file) == CFW_TBS_KIND_EVENT;
}

/* library content the remote control plays without a tag: no tag ends so (their UIDs start with E0) */
bool cfw_is_virtual_ruid(const char *ruid)
{
    size_t len = osStrlen(ruid);
    return len == 16 && !osStrcasecmp(&ruid[8], CFW_VIRTUAL_RUID_SUFFIX);
}

bool cfw_tag_is_event_ruid(settings_t *settings, const char *ruid)
{
    uint64_t value;
    return cfw_parse_ruid(ruid, &value) && cfw_tag_is_event(settings, value);
}

/* the content request of an event tag: a box with the CFW runs the event and gets no content (404), any
   other box the notice file <wwwdir>/cfw/event-notice-<language>.taf */
bool cfw_event_content(HttpConnection *connection, const char_t *uri, client_ctx_t *client_ctx, const char *ruid, error_t *result)
{
    settings_t *settings = client_ctx->settings;
    if (!cfw_tag_is_event_ruid(settings, ruid))
    {
        return false;
    }
    static const char *languages[] = {"de", "en", "fr"};
    uint32_t language = settings->cfw.event_notice_language;
    cfw_lock();
    cfw_box_t *box = cfw_box_get(get_settings_ovl(client_ctx->overlay_id));
    bool isCfw = box != NULL && box->isCfw;
    cfw_unlock();
    char *dir = isCfw ? NULL : cfw_dir(settings->internal.wwwdirfull, "");
    char *path = dir ? custom_asprintf("%sevent-notice-%s.taf", dir, languages[language < 3 ? language : 0]) : NULL;
    osFreeMem(dir);
    if (path != NULL && fsFileExists(path))
    {
        TRACE_INFO("CFW: tag %s is an event tag, serving the notice %s\r\n", ruid, path);
        *result = httpExtSendResponseStreamUnsafe(connection, uri, path, false);
    }
    else
    {
        TRACE_INFO("CFW: tag %s is an event tag, no content%s\r\n", ruid, isCfw ? "" : " (notice missing)");
        httpPrepareHeader(connection, NULL, 0);
        connection->response.statusCode = 404;
        *result = httpWriteResponse(connection, NULL, 0, false);
    }
    osFreeMem(path);
    return true;
}

static bool add_ruid(uint64_t **ruids, size_t *count, size_t *size, uint64_t ruid)
{
    if (*count == *size)
    {
        *size = *size ? *size * 2 : 16;
        uint64_t *grown = osAllocMem(*size * sizeof(uint64_t));
        if (grown == NULL)
        {
            return false;
        }
        if (*count > 0)
        {
            osMemcpy(grown, *ruids, *count * sizeof(uint64_t));
        }
        osFreeMem(*ruids);
        *ruids = grown;
    }
    (*ruids)[(*count)++] = ruid;
    return true;
}

size_t cfw_store_list_tags(uint64_t **ruids)
{
    size_t count = 0;
    size_t size = 0;
    *ruids = NULL;

    char *dir = cfw_dir(get_settings()->internal.configdirfull, "tags");
    FsDir *fsDir = dir ? fsOpenDir(dir) : NULL;
    osFreeMem(dir);
    if (fsDir == NULL)
    {
        return 0;
    }
    FsDirEntry entry;
    while (fsReadDir(fsDir, &entry) == NO_ERROR)
    {
        char text[17];
        uint64_t ruid;
        if ((entry.attributes & FS_FILE_ATTR_DIRECTORY) || osStrlen(entry.name) != 20 || osStrcasecmp(&entry.name[16], ".TBS"))
        {
            continue;
        }
        osStrncpy(text, entry.name, 16);
        text[16] = '\0';
        if (cfw_parse_ruid(text, &ruid) && !add_ruid(ruids, &count, &size, ruid))
        {
            break;
        }
    }
    fsCloseDir(fsDir);
    return count;
}

/* "global resume for all tonies" acts as if it were set on every tonie without a value of its own. Its files
   carry the time stamp of the last switch, kept in cfw/global_resume, so that boxes get a switch once; 0: never on */
static uint32_t global_resume_stamp(void)
{
    static uint32_t stamp = 0;
    static int state = -1; /* -1: the file not read yet */
    uint8_t on = get_settings()->cfw.global_resume;
    if (state != on)
    {
        char *dir = cfw_dir(get_settings()->internal.configdirfull, "");
        char *path = dir ? custom_asprintf("%sglobal_resume", dir) : NULL;
        uint8_t file[5]; /* the time stamp and the state */
        if (state < 0)
        {
            size_t length = 0;
            uint8_t *data = path ? cfw_read_file(path, sizeof(file), &length) : NULL;
            stamp = length == sizeof(file) ? cfw_le32(data) : 0;
            state = length == sizeof(file) ? data[4] : 0;
            osFreeMem(data);
        }
        if (state != on)
        {
            stamp = cfw_next_timestamp(stamp);
            state = on;
            cfw_put_le32(file, stamp);
            file[4] = on;
            cfw_write_file(path, file, sizeof(file));
        }
        osFreeMem(path);
        osFreeMem(dir);
    }
    return stamp;
}

/* the tonies with content: <8 hex>/<8 hex>.json; system sounds have content too, but no tag */
static size_t content_tags(const char *contentDir, uint64_t **ruids)
{
    size_t count = 0;
    size_t size = 0;
    *ruids = NULL;
    FsDir *top = fsOpenDir(contentDir);
    FsDirEntry upper;
    while (top != NULL && fsReadDir(top, &upper) == NO_ERROR)
    {
        char *path = osStrlen(upper.name) == 8 ? custom_asprintf("%s%c%s", contentDir, PATH_SEPARATOR, upper.name) : NULL;
        FsDir *dir = path ? fsOpenDir(path) : NULL;
        osFreeMem(path);
        FsDirEntry lower;
        while (dir != NULL && fsReadDir(dir, &lower) == NO_ERROR)
        {
            char text[17];
            uint64_t ruid;
            osSprintf(text, "%.8s%.8s", upper.name, lower.name);
            if (osStrlen(lower.name) == 13 && !osStrcasecmp(&lower.name[8], ".json") && cfw_parse_ruid(text, &ruid) && (ruid >> 32) != 0)
            {
                add_ruid(ruids, &count, &size, ruid);
            }
        }
        if (dir != NULL)
        {
            fsCloseDir(dir);
        }
    }
    if (top != NULL)
    {
        fsCloseDir(top);
    }
    return count;
}

/* the content folder is read outside the lock, once global resume for all tonies was on */
static void content_refresh(const char *boxId)
{
    cfw_lock();
    settings_t *settings = get_settings_ovl(boxId);
    cfw_box_t *box = cfw_enabled(settings) ? cfw_box_get(settings) : NULL;
    bool due = box != NULL && (box->isCfw || box->helloValid) && global_resume_stamp() != 0 && time(NULL) - box->contentRead >= CFW_CONTENT_READ_INTERVAL && settings->internal.contentdirfull != NULL;
    char *contentDir = due ? custom_asprintf("%s", settings->internal.contentdirfull) : NULL;
    if (contentDir != NULL)
    {
        box->contentRead = time(NULL);
    }
    cfw_unlock();
    if (contentDir == NULL)
    {
        return;
    }
    uint64_t *ruids = NULL;
    size_t count = content_tags(contentDir, &ruids);
    osFreeMem(contentDir);
    cfw_lock();
    box = cfw_box_get(get_settings_ovl(boxId));
    if (box != NULL)
    {
        osFreeMem(box->contentRuids);
        box->contentRuids = ruids;
        box->contentCount = count;
        ruids = NULL;
    }
    cfw_unlock();
    osFreeMem(ruids);
}

/* the tags of the stored files and, once global resume for all tonies was on, the tonies with content */
static size_t list_tags(cfw_box_t *box, uint64_t **ruids)
{
    size_t count = cfw_store_list_tags(ruids);
    size_t size = count;
    size_t stored = count;
    for (size_t c = 0; global_resume_stamp() != 0 && c < box->contentCount; c++)
    {
        bool listed = false;
        for (size_t i = 0; i < stored && !listed; i++)
        {
            listed = (*ruids)[i] == box->contentRuids[c];
        }
        if (!listed && !add_ruid(ruids, &count, &size, box->contentRuids[c]))
        {
            break;
        }
    }
    return count;
}

/* box state: <configdir>/cfw/boxes/<box>.json (box ids are sanitized by the settings) */
static char *box_state_path(const char *boxId)
{
    char *dir = cfw_dir(get_settings()->internal.configdirfull, "boxes");
    char *path = dir ? custom_asprintf("%s%c%s.json", dir, PATH_SEPARATOR, boxId) : NULL;
    osFreeMem(dir);
    return path;
}

double cfw_json_number(const cJSON *json, const char *name)
{
    const cJSON *item = cJSON_GetObjectItemCaseSensitive(json, name);
    return cJSON_IsNumber(item) ? item->valuedouble : 0;
}

/* the last line of the battery log: for boxes whose state has no battery report yet */
static void battery_from_log(cfw_box_t *box)
{
    char *path = cfw_battery_path(box->id, ".csv");
    uint32_t size = 0;
    FsFile *file = path && fsGetFileSize(path, &size) == NO_ERROR ? fsOpenFile(path, FS_FILE_MODE_READ) : NULL;
    osFreeMem(path);
    if (file == NULL)
    {
        return;
    }
    char tail[256] = {0};
    size_t length = 0;
    fsSeekFile(file, size > sizeof(tail) - 1 ? (int_t)(size - (sizeof(tail) - 1)) : 0, FS_SEEK_SET);
    fsReadFile(file, tail, sizeof(tail) - 1, &length);
    fsCloseFile(file);
    tail[length] = '\0';
    while (length > 0 && (tail[length - 1] == '\n' || tail[length - 1] == '\r'))
    {
        tail[--length] = '\0';
    }
    char *line = strrchr(tail, '\n');
    line = line ? line + 1 : tail;

    DateTime date = {0};
    unsigned year, month, day, hours, minutes, seconds, station, low, critical, implausible, headphones;
    uint32_t mv, reason, state, step, adc;
    if (sscanf(line, "%4u-%2u-%2uT%2u:%2u:%2uZ,%" SCNu32 ",%u,%u,%u,%u,%" SCNu32 ",%" SCNu32 ",%" SCNu32 ",%u,%" SCNu32, &year, &month, &day,
               &hours, &minutes, &seconds, &mv, &station, &low, &critical, &implausible, &reason, &state, &step, &headphones, &adc) != 16)
    {
        return;
    }
    date.year = year;
    date.month = month;
    date.day = day;
    date.hours = hours;
    date.minutes = minutes;
    date.seconds = seconds;
    box->battery[CFW_BATTERY_MV] = mv;
    box->battery[CFW_BATTERY_FLAGS] = station | low << 1 | critical << 2 | implausible << 3;
    box->battery[CFW_BATTERY_REASON] = reason;
    box->battery[CFW_BATTERY_LOAD] = (state & 0xFF) | (step & 0xFF) << 8 | (headphones & 1) << 16;
    box->battery[CFW_BATTERY_ADC] = adc;
    box->batteryTime = convertDateToUnixTime(&date);
    box->batteryValid = true;
}

static void box_load(cfw_box_t *box)
{
    char *path = box_state_path(box->id);
    size_t length = 0;
    char *text = path ? (char *)cfw_read_file(path, 4096, &length) : NULL;
    cJSON *json = text ? cJSON_Parse(text) : NULL;
    osFreeMem(text);
    osFreeMem(path);
    if (json == NULL)
    {
        return;
    }
    box->isCfw = cJSON_IsTrue(cJSON_GetObjectItemCaseSensitive(json, "isCfw"));
    box->version = cfw_json_number(json, "version");
    box->capabilities = cfw_json_number(json, "capabilities");
    box->updateResult = cfw_json_number(json, "updateResult");
    box->rolledBackBuild = cfw_json_number(json, "rolledBackBuild");
    double reason = cfw_json_number(json, "rolledBackReason");
    box->rolledBackReason = reason >= CFW_ROLLBACK_BOX && reason <= CFW_ROLLBACK_ATTEMPTS ? (cfw_rollback_t)reason : CFW_ROLLBACK_NONE;
    box->rolledBackTime = cfw_json_number(json, "rolledBackTime");
    box->helloTime = cfw_json_number(json, "helloTime");
    box->helloUptime = cfw_json_number(json, "helloUptime");
    box->helloSequence = cfw_json_number(json, "helloSequence");
    box->offeredBuild = cfw_json_number(json, "offeredBuild");
    box->esp32Delivered = cfw_json_number(json, "esp32Delivered");
    box->pageVersion = cfw_json_number(json, "pageVersion");
    box->esp32 = cJSON_IsTrue(cJSON_GetObjectItemCaseSensitive(json, "esp32"));
    box->offerTime = cfw_json_number(json, "offerTime");
    box->offerAttempts = cfw_json_number(json, "offerAttempts");
    box->offerStarted = cJSON_IsTrue(cJSON_GetObjectItemCaseSensitive(json, "offerStarted"));
    box->offerDowngrade = cJSON_IsTrue(cJSON_GetObjectItemCaseSensitive(json, "offerDowngrade"));
    cJSON *build;
    cJSON_ArrayForEach(build, cJSON_GetObjectItemCaseSensitive(json, "rolledBack"))
    {
        if (box->rolledBackCount < CFW_ROLLED_BACK_MAX && cJSON_IsNumber(build))
        {
            box->rolledBack[box->rolledBackCount++] = build->valuedouble;
        }
    }
    /* the last battery report stays shown until the next one, also after a restart */
    cJSON *battery = cJSON_GetObjectItemCaseSensitive(json, "battery");
    if (cJSON_GetArraySize(battery) == CFW_BATTERY_WORDS)
    {
        for (size_t i = 0; i < CFW_BATTERY_WORDS; i++)
        {
            box->battery[i] = cJSON_GetArrayItem(battery, i)->valuedouble;
        }
        box->batteryValid = true;
        box->batteryTime = cfw_json_number(json, "batteryTime");
    }
    else
    {
        battery_from_log(box);
    }
    cJSON *result = cJSON_GetObjectItemCaseSensitive(json, "batteryResult");
    if (cJSON_IsObject(result))
    {
        box->batteryResult.percent = cfw_json_number(result, "percent");
        box->batteryResult.charging = cJSON_IsTrue(cJSON_GetObjectItemCaseSensitive(result, "charging"));
        box->batteryResult.remainingSec = cfw_json_number(result, "remainingSec");
        box->batteryResult.learned = cJSON_IsTrue(cJSON_GetObjectItemCaseSensitive(result, "learned"));
        box->batteryResultValid = true;
    }
    box->globalTimestamp = cfw_json_number(json, "globalTimestamp");
    box->globalOrigin = cfw_json_number(json, "globalOrigin");
    cJSON *byte;
    cJSON_ArrayForEach(byte, cJSON_GetObjectItemCaseSensitive(json, "globalBody"))
    {
        if (box->globalLength < sizeof(box->globalBody) && cJSON_IsNumber(byte))
        {
            box->globalBody[box->globalLength++] = (uint8_t)byte->valueint;
        }
    }
    cJSON_Delete(json);
}

void cfw_box_seen(const client_ctx_t *client_ctx, uint32_t build, uint32_t cfwBuild)
{
    /* only the CFW sends X-CFW-Build, with its own build; without it the request is the original
       firmware's, with the build of its User-Agent (none for the ESP32) */
    bool isCfw = cfwBuild != 0;
    uint32_t version = isCfw ? cfwBuild : build;
    cfw_lock();
    settings_t *settings = get_settings_ovl(client_ctx->overlay_id);
    /* the box IC of the User-Agent, which a reload of the settings resets (cfw_box_platform) */
    settings_box_type ic = settings->internal.toniebox_firmware.boxIC;
    bool knownIc = ic == BOX_ESP32 || ic == BOX_CC3200 || ic == BOX_CC3235;
    bool esp32 = ic == BOX_ESP32;
    cfw_box_t *box = cfw_enabled(settings) ? cfw_box_get(settings) : NULL;
    if (box != NULL && (box->isCfw != isCfw || box->version != version || (knownIc && box->esp32 != esp32)))
    {
        if (box->isCfw != isCfw)
        {
            TRACE_INFO("CFW: box %s runs the %s firmware (build %" PRIu32 ")\r\n", box->id, isCfw ? "custom" : "original", version);
        }
        if (box->isCfw != isCfw || box->version != version)
        {
            /* another firmware: the hello and the capabilities of the last one no longer hold, settings
               files wait for the hello of this one */
            box->helloValid = false;
            box->capabilities = 0;
        }
        box->isCfw = isCfw;
        box->version = version;
        if (knownIc)
        {
            box->esp32 = esp32;
        }
        cfw_box_save(box);
    }
    cfw_unlock();
}

static char box_host[CFW_HOST_PORT_MAX];

void cfw_box_host_seen(const char *host)
{
    if (host == NULL || host[0] == '\0' || osStrlen(host) >= sizeof(box_host))
    {
        return;
    }
    cfw_lock();
    osStrncpy(box_host, host, sizeof(box_host) - 1);
    box_host[sizeof(box_host) - 1] = '\0';
    cfw_unlock();
}

void cfw_box_host_get(char *host, size_t size)
{
    cfw_lock();
    osStrncpy(host, box_host, size - 1);
    host[size - 1] = '\0';
    cfw_unlock();
}

void cfw_box_save(cfw_box_t *box)
{
    cJSON *json = cJSON_CreateObject();
    cJSON_AddBoolToObject(json, "isCfw", box->isCfw);
    cJSON_AddNumberToObject(json, "version", box->version);
    cJSON_AddNumberToObject(json, "capabilities", box->capabilities);
    cJSON_AddNumberToObject(json, "updateResult", box->updateResult);
    cJSON_AddNumberToObject(json, "rolledBackBuild", box->rolledBackBuild);
    cJSON_AddNumberToObject(json, "rolledBackReason", box->rolledBackReason);
    cJSON_AddNumberToObject(json, "rolledBackTime", (double)box->rolledBackTime);
    cJSON_AddNumberToObject(json, "helloTime", (double)box->helloTime);
    cJSON_AddNumberToObject(json, "helloUptime", (double)box->helloUptime);
    cJSON_AddNumberToObject(json, "helloSequence", box->helloSequence);
    cJSON_AddNumberToObject(json, "offeredBuild", box->offeredBuild);
    cJSON_AddNumberToObject(json, "esp32Delivered", box->esp32Delivered);
    cJSON_AddNumberToObject(json, "pageVersion", box->pageVersion);
    cJSON_AddBoolToObject(json, "esp32", box->esp32);
    cJSON_AddNumberToObject(json, "offerTime", (double)box->offerTime);
    cJSON_AddNumberToObject(json, "offerAttempts", box->offerAttempts);
    cJSON_AddBoolToObject(json, "offerStarted", box->offerStarted);
    cJSON_AddBoolToObject(json, "offerDowngrade", box->offerDowngrade);
    cJSON *rolledBack = cJSON_AddArrayToObject(json, "rolledBack");
    for (size_t i = 0; i < box->rolledBackCount; i++)
    {
        cJSON_AddItemToArray(rolledBack, cJSON_CreateNumber(box->rolledBack[i]));
    }
    if (box->batteryValid)
    {
        cJSON *battery = cJSON_AddArrayToObject(json, "battery");
        for (size_t i = 0; i < CFW_BATTERY_WORDS; i++)
        {
            cJSON_AddItemToArray(battery, cJSON_CreateNumber(box->battery[i]));
        }
        cJSON_AddNumberToObject(json, "batteryTime", (double)box->batteryTime);
    }
    if (box->batteryResultValid)
    {
        cJSON *result = cJSON_AddObjectToObject(json, "batteryResult");
        cJSON_AddNumberToObject(result, "percent", box->batteryResult.percent);
        cJSON_AddBoolToObject(result, "charging", box->batteryResult.charging);
        cJSON_AddNumberToObject(result, "remainingSec", box->batteryResult.remainingSec);
        cJSON_AddBoolToObject(result, "learned", box->batteryResult.learned);
    }
    cJSON_AddNumberToObject(json, "globalTimestamp", box->globalTimestamp);
    cJSON_AddNumberToObject(json, "globalOrigin", box->globalOrigin);
    cJSON *body = cJSON_AddArrayToObject(json, "globalBody");
    for (size_t i = 0; i < box->globalLength; i++)
    {
        cJSON_AddItemToArray(body, cJSON_CreateNumber(box->globalBody[i]));
    }
    char *text = cJSON_Print(json);
    cJSON_Delete(json);

    char *path = box_state_path(box->id);
    if (text == NULL || path == NULL || !cfw_write_file(path, text, osStrlen(text)))
    {
        TRACE_ERROR("CFW: could not save the state of box %s\r\n", box->id);
    }
    osFreeMem(path);
    osFreeMem(text);
}

static cfw_box_t *box_by_id(const char *id)
{
    for (size_t i = 0; i < MAX_OVERLAYS; i++)
    {
        if (cfw_boxes[i].loaded && osStrcmp(cfw_boxes[i].id, id) == 0)
        {
            return &cfw_boxes[i];
        }
    }
    return NULL;
}

cfw_box_t *cfw_box_get(settings_t *settings)
{
    char id[CFW_BOX_ID_MAX];
    /* a reload puts the default values in place first */
    mutex_lock(MUTEX_SETTINGS);
    uint8_t number = settings->internal.overlayNumber;
    osSnprintf(id, sizeof(id), "%s", settings->internal.overlayUniqueId);
    mutex_unlock(MUTEX_SETTINGS);
    if (number == 0 || number >= MAX_OVERLAYS || id[0] == '\0')
    {
        return NULL;
    }
    cfw_box_t *box = &cfw_boxes[number];
    if (box->loaded && osStrcmp(box->id, id) != 0)
    {
        /* the overlay now belongs to another box */
        osFreeMem(box->known);
        osFreeMem(box->contentRuids);
        cfw_battery_free(box);
        osMemset(box, 0, sizeof(*box));
    }
    if (!box->loaded)
    {
        osStrcpy(box->id, id);
        box_load(box);
        box->loaded = true;
    }
    return box;
}

bool cfw_box_is_rolled_back(const cfw_box_t *box, uint32_t build)
{
    for (size_t i = 0; i < box->rolledBackCount; i++)
    {
        if (box->rolledBack[i] == build)
        {
            return true;
        }
    }
    return false;
}

/* the builds the box rolled back are not offered again (the oldest is forgotten when the list is full);
   one that runs later is taken off the list; the rollback shown for the box ends once it runs that build
   or a newer one */
void cfw_box_rolled_back(cfw_box_t *box, uint32_t build, cfw_rollback_t reason)
{
    if (reason == CFW_ROLLBACK_NONE && build >= box->rolledBackBuild)
    {
        box->rolledBackBuild = 0;
        box->rolledBackReason = CFW_ROLLBACK_NONE;
        box->rolledBackTime = 0;
    }
    for (size_t i = 0; i < box->rolledBackCount; i++)
    {
        if (box->rolledBack[i] == build)
        {
            box->rolledBack[i] = box->rolledBack[--box->rolledBackCount];
        }
    }
    if (reason != CFW_ROLLBACK_NONE)
    {
        if (box->rolledBackCount == CFW_ROLLED_BACK_MAX)
        {
            osMemmove(&box->rolledBack[0], &box->rolledBack[1], (CFW_ROLLED_BACK_MAX - 1) * sizeof(uint32_t));
            box->rolledBackCount--;
        }
        box->rolledBack[box->rolledBackCount++] = build;
        if (box->rolledBackBuild != build || box->rolledBackTime == 0)
        {
            box->rolledBackTime = time(NULL);
        }
        box->rolledBackBuild = build;
        box->rolledBackReason = reason;
    }
}

bool cfw_box_online(const cfw_box_t *box)
{
    return box->lastLogTime != 0 && time(NULL) - box->lastLogTime < CFW_ONLINE_TIMEOUT;
}

const char *cfw_state_name(uint32_t state)
{
    static const char *names[] = {"idle", "idleWithFigure", "playing", "paused", "preparing"};
    return state < sizeof(names) / sizeof(names[0]) ? names[state] : "unknown";
}

/* the version of each settings file the box holds, as far as the server knows; in memory only, so after
   a server restart every box gets every file once more, and forgotten at every start (see known_forget_before) */
static bool known_get(const cfw_box_t *box, uint64_t ruid, uint32_t *timestamp)
{
    for (size_t i = 0; i < box->knownCount; i++)
    {
        if (box->known[i].ruid == ruid)
        {
            *timestamp = box->known[i].timestamp;
            return true;
        }
    }
    return false;
}

/* a lost answer, a refused file or a new SD card would never be repaired: every start gets every file
   again, what does not fit into one answer by the sync command every 30 s. The hello answers the latest
   freshness-check answer of the start, so the files sent since then stay held. */
static void known_forget_before(cfw_box_t *box, time_t start)
{
    size_t kept = 0;
    for (size_t i = 0; i < box->knownCount; i++)
    {
        if (box->known[i].sent >= start)
        {
            box->known[kept++] = box->known[i];
        }
    }
    box->knownCount = kept;
}

static void known_set(cfw_box_t *box, uint64_t ruid, uint32_t timestamp)
{
    for (size_t i = 0; i < box->knownCount; i++)
    {
        if (box->known[i].ruid == ruid)
        {
            box->known[i].timestamp = timestamp;
            box->known[i].sent = time(NULL);
            return;
        }
    }
    if (box->knownCount == box->knownSize)
    {
        size_t size = box->knownSize ? box->knownSize * 2 : 32;
        cfw_known_t *grown = osAllocMem(size * sizeof(cfw_known_t));
        if (grown == NULL)
        {
            return;
        }
        if (box->knownCount > 0)
        {
            osMemcpy(grown, box->known, box->knownCount * sizeof(cfw_known_t));
        }
        osFreeMem(box->known);
        box->known = grown;
        box->knownSize = size;
    }
    box->known[box->knownCount].ruid = ruid;
    box->known[box->knownCount].timestamp = timestamp;
    box->known[box->knownCount].sent = time(NULL);
    box->knownCount++;
}

static void known_forget(cfw_box_t *box, uint64_t ruid)
{
    for (size_t i = 0; i < box->knownCount; i++)
    {
        if (box->known[i].ruid == ruid)
        {
            box->known[i] = box->known[--box->knownCount];
            return;
        }
    }
}

/* the box-wide settings as global file body */
static size_t global_body(settings_t *settings, uint8_t *body)
{
    const uint8_t values[][2] = {
        {CFW_RECORD_SPEAKER_LIMIT, (uint8_t)settings->cfw.box.speaker_limit},
        {CFW_RECORD_HEADPHONE_LIMIT, (uint8_t)settings->cfw.box.headphone_limit},
        {CFW_RECORD_LED, (uint8_t)settings->toniebox.led},
        {CFW_RECORD_BOTH_EARS_OFF, settings->cfw.box.both_ears_off},
        {CFW_RECORD_SLAP_LOCK, settings->cfw.box.slap_lock},
        {CFW_RECORD_TILT_LOCK, settings->cfw.box.tilt_lock},
        {CFW_RECORD_VOLUME_LOCK, settings->cfw.box.volume_lock},
    };
    size_t n = 0;
    for (size_t i = 0; i < sizeof(values) / sizeof(values[0]); i++)
    {
        body[n++] = values[i][0];
        body[n++] = 1;
        body[n++] = values[i][1];
    }
    /* idle power-off minutes on battery and on the station; without a record the box keeps 10 */
    const uint32_t minutes[] = {settings->cfw.box.idle_off_battery, settings->cfw.box.idle_off_station};
    for (size_t i = 0; i < 2; i++)
    {
        if (minutes[i] == 10)
        {
            continue;
        }
        body[n++] = CFW_RECORD_IDLE_BATTERY + i;
        body[n++] = 2;
        body[n++] = minutes[i] & 0xFF;
        body[n++] = (minutes[i] >> 8) & 0xFF;
    }
    return n;
}

/* the global file of the box; a change of its settings gives it a new time stamp */
static size_t global_file(cfw_box_t *box, settings_t *settings, uint8_t *file)
{
    uint8_t body[sizeof(box->globalBody)];
    mutex_lock(MUTEX_SETTINGS); /* a reload puts the default values in place first */
    size_t length = global_body(settings, body);
    mutex_unlock(MUTEX_SETTINGS);
    if (length != box->globalLength || osMemcmp(body, box->globalBody, length) != 0)
    {
        osMemcpy(box->globalBody, body, length);
        box->globalLength = length;
        box->globalTimestamp = cfw_next_timestamp(box->globalTimestamp);
        box->globalOrigin = CFW_TBS_ORIGIN_SERVER;
        cfw_box_save(box);
    }
    return cfw_tbs_build(CFW_TBS_KIND_GLOBAL, box->globalOrigin, box->globalTimestamp, body, length, file);
}

/* live content and streams play from the start every time: global resume for all tonies leaves them out */
static bool tonie_is_live(settings_t *settings, uint64_t ruid)
{
    char text[17];
    char *contentPath = NULL;
    cfw_format_ruid(ruid, text);
    getContentPathFromCharRUID(text, &contentPath, settings);
    char *jsonPath = contentPath ? custom_asprintf("%s.json", contentPath) : NULL;
    tonie_info_t *info = jsonPath && fsFileExists(jsonPath) ? getTonieInfo(contentPath, false, settings) : NULL;
    bool live = info != NULL && (info->json.live || info->json._source_type == CT_SOURCE_STREAM || info->json._source_type == CT_SOURCE_TAP_STREAM);
    freeTonieInfo(info);
    osFreeMem(jsonPath);
    osFreeMem(contentPath);
    return live;
}

/* the stored file of a tag; a profile, also a missing one, gets global resume for all tonies where it has no
   value of its own, and the time stamp of the last switch when that is newer */
static bool tag_file(cfw_box_t *box, settings_t *settings, uint64_t ruid, uint8_t *file, size_t *length)
{
    bool stored = cfw_store_read_tag(ruid, file, length);
    uint32_t stamp = global_resume_stamp();
    if (stamp == 0 || (stored && cfw_tbs_kind(file) == CFW_TBS_KIND_EVENT))
    {
        return stored;
    }
    if (stored && cfw_tbs_timestamp(file) > stamp)
    {
        stamp = cfw_tbs_timestamp(file);
    }
    uint32_t known;
    if (known_get(box, ruid, &known) && stamp <= known)
    {
        return false;
    }
    bool own = false;
    size_t pos = 0;
    cfw_record_t record;
    while (stored && cfw_tbs_next_record(file, &pos, &record))
    {
        own |= record.key == CFW_RECORD_GLOBAL_RESUME;
    }
    uint8_t body[CFW_TBS_MAX];
    size_t bodyLength = stored ? *length - CFW_TBS_MIN : 0;
    osMemcpy(body, cfw_tbs_body(file), bodyLength);
    if (get_settings()->cfw.global_resume && !own && CFW_TBS_MIN + bodyLength + 3 <= CFW_TBS_MAX && !tonie_is_live(settings, ruid))
    {
        body[bodyLength++] = CFW_RECORD_GLOBAL_RESUME;
        body[bodyLength++] = 1;
        body[bodyLength++] = 1;
    }
    *length = cfw_tbs_build(CFW_TBS_KIND_PROFILE, stored ? cfw_tbs_origin(file) : CFW_TBS_ORIGIN_SERVER, stamp, body, bodyLength, file);
    return *length > 0;
}

/* the file the box should get for this ruid (0: the global file), adapted to its capabilities */
static bool due_file(cfw_box_t *box, settings_t *settings, uint64_t ruid, uint8_t *file, size_t *length)
{
    uint8_t stored[CFW_TBS_MAX];
    size_t storedLength = 0;
    if (ruid == 0)
    {
        storedLength = global_file(box, settings, stored);
    }
    else if (!tag_file(box, settings, ruid, stored, &storedLength))
    {
        return false;
    }
    uint32_t known;
    if (known_get(box, ruid, &known) && cfw_tbs_timestamp(stored) <= known)
    {
        return false;
    }
    if (cfw_tbs_kind(stored) == CFW_TBS_KIND_EVENT && !(box->capabilities & CFW_CAP_TEMPORARY) && cfw_event_temporary(stored))
    {
        return false;
    }
    if (cfw_tbs_kind(stored) == CFW_TBS_KIND_EVENT && !(box->capabilities & CFW_CAP_EVENT_TAG_EXT))
    {
        *length = (box->capabilities & CFW_CAP_EVENT_TAGS) ? cfw_event_for_basic_box(stored, file) : 0;
        return *length > 0;
    }
    osMemcpy(file, stored, storedLength);
    *length = storedLength;
    return true;
}

static bool box_has_pending(cfw_box_t *box, settings_t *settings)
{
    uint8_t file[CFW_TBS_MAX];
    size_t length;
    bool pending = due_file(box, settings, 0, file, &length);
    uint64_t *ruids = NULL;
    size_t count = pending ? 0 : list_tags(box, &ruids);
    for (size_t i = 0; i < count && !pending; i++)
    {
        pending = due_file(box, settings, ruids[i], file, &length);
    }
    osFreeMem(ruids);
    return pending;
}

static size_t put_varint(uint8_t *out, uint64_t value)
{
    size_t n = 0;
    do
    {
        out[n] = value & 0x7F;
        value >>= 7;
        out[n++] |= value ? 0x80 : 0;
    } while (value);
    return n;
}

/* field 100: the UID bytes B0 ... B7 and the file */
static bool append_file(uint8_t *buffer, size_t *length, size_t limit, uint64_t ruid, const uint8_t *file, size_t fileLength)
{
    uint8_t header[16];
    size_t headerLength = put_varint(header, (100 << 3) | 2);
    headerLength += put_varint(&header[headerLength], 8 + fileLength);
    if (*length + headerLength + 8 + fileLength > limit)
    {
        return false;
    }
    osMemcpy(&buffer[*length], header, headerLength);
    cfw_ruid_to_bytes(ruid, &buffer[*length + headerLength]);
    osMemcpy(&buffer[*length + headerLength + 8], file, fileLength);
    *length += headerLength + 8 + fileLength;
    return true;
}

size_t cfw_freshness_finalize(client_ctx_t *client_ctx, uint8_t *buffer, size_t length, size_t cap)
{
    content_refresh(client_ctx->overlay_id);
    size_t limit = cap < CFW_ANSWER_LIMIT ? cap : CFW_ANSWER_LIMIT;

    cfw_lock();
    settings_t *settings = get_settings_ovl(client_ctx->overlay_id);
    if (!cfw_enabled(settings))
    {
        cfw_unlock();
        return length;
    }
    cfw_box_t *box = cfw_box_get(settings);
    /* a box that answered the hello takes its limits in steps from the global file */
    if (box != NULL && box->helloValid)
    {
        length = cfw_strip_volume_fields(buffer, length);
    }

    /* the hello: field 101 = 1 */
    uint8_t hello[4];
    size_t helloLength = put_varint(hello, 101 << 3);
    helloLength += put_varint(&hello[helloLength], 1);
    if (length + helloLength <= limit)
    {
        osMemcpy(&buffer[length], hello, helloLength);
        length += helloLength;
    }

    if (box != NULL)
    {
        box->syncUnanswered = 0;
        box->answerTime = time(NULL);
    }
    if (box != NULL && box->isCfw && settings->cfw.settings_sync)
    {
        uint8_t file[CFW_TBS_MAX];
        size_t fileLength;
        size_t due = 0;
        size_t sent = 0;
        if (due_file(box, settings, 0, file, &fileLength))
        {
            due++;
            if (append_file(buffer, &length, limit, 0, file, fileLength))
            {
                known_set(box, 0, cfw_tbs_timestamp(file));
                sent++;
            }
        }
        uint64_t *ruids = NULL;
        size_t count = list_tags(box, &ruids);
        for (size_t i = 0; i < count; i++)
        {
            if (!due_file(box, settings, ruids[i], file, &fileLength))
            {
                continue;
            }
            due++;
            /* what does not fit follows in a later answer (the sync command) */
            if (!append_file(buffer, &length, limit, ruids[i], file, fileLength))
            {
                break;
            }
            known_set(box, ruids[i], cfw_tbs_timestamp(file));
            sent++;
        }
        osFreeMem(ruids);
        /* a file that does not even fit beside the hello would ask for the sync command every 30 s for ever */
        box->syncStalled = due > 0 && sent == 0;
        if (box->syncStalled)
        {
            TRACE_WARNING("CFW: box %s: %" PRIuSIZE " settings file(s) due, none fits into the freshness-check answer\r\n", box->id, due);
        }
    }
    cfw_unlock();
    return length;
}

/* a profile written by the box: the newer file wins */
static void store_tag_report(cfw_box_t *box, uint64_t ruid, const uint8_t *body, size_t bodyLength, uint32_t timestamp)
{
    uint8_t current[CFW_TBS_MAX];
    size_t currentLength;
    bool haveCurrent = cfw_store_read_tag(ruid, current, &currentLength);
    char text[17];
    cfw_format_ruid(ruid, text);
    if (haveCurrent && cfw_tbs_kind(current) == CFW_TBS_KIND_EVENT)
    {
        TRACE_WARNING("CFW: box %s reported a profile for event tag %s, ignored\r\n", box->id, text);
        return;
    }
    if (!haveCurrent || cfw_tbs_timestamp(current) <= timestamp)
    {
        uint8_t file[CFW_TBS_MAX];
        size_t fileLength = cfw_tbs_build(CFW_TBS_KIND_PROFILE, CFW_TBS_ORIGIN_BOX, timestamp, body, bodyLength, file);
        if (!cfw_store_write_tag(ruid, file, fileLength))
        {
            TRACE_ERROR("CFW: could not store the settings of %s\r\n", text);
        }
    }
    known_set(box, ruid, timestamp);
}

static void reset_box_setting(const char *name, uint8_t overlay)
{
    setting_item_t *option = settings_get_by_name_id(name, overlay);
    setting_item_t *global = settings_get_by_name(name);
    if (option != NULL && global != NULL)
    {
        overlay_settings_init_opt(option, global);
    }
}

/* the box changed its box-wide settings with an event tag: they become settings of this box; a record the
   box removed (mode clear) gives the box teddyCloud's value again */
static void apply_global_report(client_ctx_t *client_ctx, const uint8_t *body, size_t length, uint32_t timestamp)
{
    if (length > CFW_GLOBAL_BODY_MAX)
    {
        TRACE_WARNING("CFW: box %s reported box settings of %" PRIuSIZE " bytes, ignored\r\n", client_ctx->box_id, length);
        return;
    }
    cfw_lock();
    settings_t *settings = get_settings_ovl(client_ctx->overlay_id);
    cfw_box_t *box = cfw_box_get(settings);
    uint8_t file[CFW_TBS_MAX];
    bool older = box == NULL || (global_file(box, settings, file) > 0 && box->globalTimestamp > timestamp);
    bool idleTimes = box != NULL && (box->capabilities & CFW_CAP_IDLE_TIMES);
    if (box != NULL && older)
    {
        known_set(box, 0, timestamp);
    }
    cfw_unlock();
    if (older)
    {
        return;
    }

    static const struct
    {
        uint8_t key;
        const char *name;
        bool isBool;
    } box_settings[] = {
        {CFW_RECORD_SPEAKER_LIMIT, "cfw.box.speaker_limit", false},
        {CFW_RECORD_HEADPHONE_LIMIT, "cfw.box.headphone_limit", false},
        {CFW_RECORD_LED, "toniebox.led", false},
        {CFW_RECORD_BOTH_EARS_OFF, "cfw.box.both_ears_off", true},
        {CFW_RECORD_SLAP_LOCK, "cfw.box.slap_lock", true},
        {CFW_RECORD_TILT_LOCK, "cfw.box.tilt_lock", true},
        {CFW_RECORD_VOLUME_LOCK, "cfw.box.volume_lock", true},
        {CFW_RECORD_IDLE_BATTERY, "cfw.box.idle_off_battery", false},
        {CFW_RECORD_IDLE_STATION, "cfw.box.idle_off_station", false},
    };
    cfw_lock(); /* no reload between the change and the save */
    uint8_t overlay = settings_lock_box(client_ctx->overlay_id);
    if (overlay == 0)
    {
        cfw_unlock();
        return;
    }
    for (size_t i = 0; i < sizeof(box_settings) / sizeof(box_settings[0]); i++)
    {
        if (box_settings[i].key >= CFW_RECORD_IDLE_BATTERY && !idleTimes)
        {
            continue; /* a box without them neither reports nor uses them */
        }
        const uint8_t *value = NULL;
        uint8_t valueLength = 0;
        for (size_t pos = 0; pos + 2 <= length && pos + 2 + body[pos + 1] <= length; pos += 2 + body[pos + 1])
        {
            if (body[pos] == box_settings[i].key && (body[pos + 1] == 1 || body[pos + 1] == 2))
            {
                valueLength = body[pos + 1];
                value = &body[pos + 2];
            }
        }
        if (value == NULL && box_settings[i].key >= CFW_RECORD_IDLE_BATTERY)
        {
            /* without the record the box keeps 10 minutes */
            settings_set_unsigned_id(box_settings[i].name, 10, overlay);
        }
        else if (value == NULL)
        {
            reset_box_setting(box_settings[i].name, overlay);
        }
        else if (box_settings[i].isBool)
        {
            settings_set_bool_id(box_settings[i].name, value[0] != 0, overlay);
        }
        else
        {
            settings_set_unsigned_id(box_settings[i].name, valueLength == 2 ? value[0] | (value[1] << 8) : value[0], overlay);
        }
    }
    settings_unlock_box();
    settings_save();

    /* the box holds the reported file; if the settings now differ, the next file gets a new time stamp */
    box = cfw_box_get(get_settings_ovl(client_ctx->overlay_id));
    if (box != NULL)
    {
        osMemcpy(box->globalBody, body, length);
        box->globalLength = length;
        box->globalTimestamp = timestamp;
        box->globalOrigin = CFW_TBS_ORIGIN_BOX;
        cfw_box_save(box);
        known_set(box, 0, timestamp);
    }
    cfw_unlock();
    TRACE_INFO("CFW: box %s changed its box settings\r\n", client_ctx->box_id);
}

/* an old volume limit of 25/50/75/100 % as a step of the CFW: 6/9/12/15 */
static uint32_t volume_step(uint32_t level)
{
    return level * 3 + 6;
}

/* the CFW settings are hidden until the first box with the CFW connects; then they are shown once, and
   the old global values are taken over: volume limits as steps, slap to skip off -> slap lock */
static void show_settings_once(void)
{
    char *dir = cfw_dir(get_settings()->internal.configdirfull, "");
    char *marker = dir ? custom_asprintf("%sshown", dir) : NULL;
    osFreeMem(dir);
    if (marker == NULL || fsFileExists(marker))
    {
        osFreeMem(marker);
        return;
    }
    settings_t *settings = get_settings();
    if (!settings->cfw.show_box_settings)
    {
        if (settings->cfw.box.speaker_limit == 15 && settings->toniebox.max_vol_spk < 3)
        {
            settings_set_unsigned("cfw.box.speaker_limit", volume_step(settings->toniebox.max_vol_spk));
        }
        if (settings->cfw.box.headphone_limit == 15 && settings->toniebox.max_vol_hdp < 3)
        {
            settings_set_unsigned("cfw.box.headphone_limit", volume_step(settings->toniebox.max_vol_hdp));
        }
        if (!settings->cfw.box.slap_lock && !settings->toniebox.slap_enabled)
        {
            settings_set_bool("cfw.box.slap_lock", true);
        }
    }
    settings_set_bool("cfw.show_tag_settings", true);
    settings_set_bool("cfw.show_box_settings", true);
    settings_save();
    cfw_write_file(marker, "1\n", 2);
    osFreeMem(marker);
    TRACE_INFO("CFW: first box with the custom firmware, its settings are shown now\r\n");
}

/* the box's own old value becomes its own CFW box setting, and the old one is derived from that again */
static bool take_over_box_setting(uint8_t overlay, const char *name, const char *cfwName)
{
    setting_item_t *option = settings_get_by_name_id(name, overlay);
    setting_item_t *cfwOption = settings_get_by_name_id(cfwName, overlay);
    if (option == NULL || cfwOption == NULL || !option->overlayed || cfwOption->overlayed)
    {
        return false;
    }
    if (option->type == TYPE_BOOL)
    {
        settings_set_bool_id(cfwName, !settings_get_bool_id(name, overlay), overlay);
    }
    else
    {
        settings_set_unsigned_id(cfwName, volume_step(settings_get_unsigned_id(name, overlay)), overlay);
    }
    overlay_settings_init_opt(option, settings_get_by_name(name));
    return true;
}

/* like show_settings_once for the global values: a box's own volume limits and "slap to skip" are
   taken over when it runs the CFW */
static void take_over_box_settings(client_ctx_t *client_ctx)
{
    bool changed = false;
    cfw_lock(); /* no reload between the change and the save */
    uint8_t overlay = settings_lock_box(client_ctx->overlay_id);
    if (overlay != 0)
    {
        if (get_settings()->cfw.show_box_settings || get_settings_id(overlay)->cfw.force_box_settings)
        {
            changed = take_over_box_setting(overlay, "toniebox.max_vol_spk", "cfw.box.speaker_limit");
            changed |= take_over_box_setting(overlay, "toniebox.max_vol_hdp", "cfw.box.headphone_limit");
            changed |= take_over_box_setting(overlay, "toniebox.slap_enabled", "cfw.box.slap_lock");
        }
        settings_unlock_box();
    }
    if (changed)
    {
        settings_save();
        TRACE_INFO("CFW: box %s keeps its own volume limits and slap setting as CFW box settings\r\n", client_ctx->box_id);
    }
    cfw_unlock();
}

/* a new start of the box ends the hello of the last one; the sequence numbers start at 1 at
   every start (the uptime does not tell: it wraps after 49.7 days). After a server restart,
   records continuing the start of the hello revive it, unless the box was last seen without the CFW. */
static void track_start(cfw_box_t *box, const TonieRtnlLog2 *log2)
{
    if (log2->sequence <= box->lastSequence)
    {
        box->helloValid = false;
        box->queueCount = 0;
        box->checkRequested = false;
        box->statusValid = false;
    }
    else if (box->isCfw && box->lastSequence == 0 && box->helloSequence != 0 && log2->sequence > box->helloSequence && log2->uptime >= box->helloUptime)
    {
        box->helloValid = true;
    }
    box->lastSequence = log2->sequence;
    box->lastLogTime = time(NULL);
}

/* one line per battery report in <configdir>/cfw/battery/<box>.csv; a file over 4 MB is moved to <box>.old.csv */
#define CFW_BATTERY_LOG_MAX (4 * 1024 * 1024)

static void battery_log(const char *boxId, const uint32_t battery[CFW_BATTERY_WORDS], time_t now, uint64_t uptime, uint32_t build)
{
    char *path = cfw_battery_path(boxId, ".csv");
    if (path == NULL)
    {
        return;
    }
    uint32_t size = 0;
    bool exists = fsGetFileSize(path, &size) == NO_ERROR;
    if (exists && size > CFW_BATTERY_LOG_MAX)
    {
        char *old = cfw_battery_path(boxId, ".old.csv");
        if (old != NULL)
        {
            fsDeleteFile(old);
            fsRenameFile(path, old);
            exists = false;
        }
        osFreeMem(old);
    }

    FsFile *file = fsOpenFileEx(path, "ab");
    if (file == NULL)
    {
        TRACE_ERROR("CFW: could not write the battery log %s\r\n", path);
        osFreeMem(path);
        return;
    }
    char line[192];
    if (!exists)
    {
        const char *header = "time,mv,station,low,critical,implausible,reason,state,step,headphones,adc,uptime_ms,build\n";
        fsWriteFile(file, (void *)header, osStrlen(header));
    }
    DateTime date;
    convertUnixTimeToDate(now, &date);
    char stamp[32];
    osSnprintf(stamp, sizeof(stamp), "%04u-%02u-%02uT%02u:%02u:%02uZ", date.year, date.month, date.day, date.hours,
               date.minutes, date.seconds);
    uint32_t flags = battery[CFW_BATTERY_FLAGS], load = battery[CFW_BATTERY_LOAD];
    osSnprintf(line, sizeof(line), "%s,%" PRIu32 ",%u,%u,%u,%u,%" PRIu32 ",%" PRIu32 ",%" PRIu32 ",%u,%" PRIu32 ",%" PRIu64 ",%" PRIu32 "\n",
               stamp, battery[CFW_BATTERY_MV], (unsigned)(flags & 1), (unsigned)((flags >> 1) & 1), (unsigned)((flags >> 2) & 1), (unsigned)((flags >> 3) & 1),
               battery[CFW_BATTERY_REASON], load & 0xFF, (load >> 8) & 0xFF, (unsigned)((load >> 16) & 1), battery[CFW_BATTERY_ADC], uptime, build);
    fsWriteFile(file, line, osStrlen(line));
    fsCloseFile(file);
    osFreeMem(path);
}

/* what a record leaves to do once the CFW lock is released */
typedef struct
{
    const char *eventName; /* the server-sent event, NULL: none */
    char event[256];
    bool eventIsText;
    bool hello;
    uint8_t globalBody[CFW_REPORT_BODY_MAX];
    size_t globalLength;
    uint32_t globalTimestamp;
    bool statusReport;
    uint32_t status[CFW_STATUS_WORDS];
    bool batteryLog;
    cfw_battery_model_t *batteryModel;
    cfw_battery_result_t batteryResult;
    uint32_t battery[CFW_BATTERY_WORDS];
    char boxId[CFW_BOX_ID_MAX];
    uint32_t build;
    uint64_t resumeConflict;
    char conflictBoxes[CFW_RESUME_BRANCHES][CFW_RESUME_BOX_ID];
    size_t conflictBoxCount;
} cfw_record_outcome_t;

static void record_hello(cfw_box_t *box, const TonieRtnlLog2 *log2, cfw_record_outcome_t *out)
{
    const uint8_t *payload = log2->field6.data;
    if (log2->field6.len < 8)
    {
        return;
    }
    box->version = cfw_le32(&payload[0]);
    box->capabilities = cfw_le32(&payload[4]);
    box->updateResult = log2->field6.len >= 12 ? cfw_le32(&payload[8]) : 0;
    /* the box keeps the rolled back build after later updates: it counts only
     * while the last result is a rollback (2) */
    if (box->updateResult == 2 && log2->field6.len >= 16 && cfw_le32(&payload[12]) != 0)
    {
        cfw_box_rolled_back(box, cfw_le32(&payload[12]), CFW_ROLLBACK_BOX);
    }
    else
    {
        cfw_box_rolled_back(box, box->version, CFW_ROLLBACK_NONE);
    }
    box->helloValid = true;
    box->helloUptime = log2->uptime;
    box->helloSequence = log2->sequence;
    box->helloTime = time(NULL);
    box->isCfw = true;
    time_t start = box->helloTime - (time_t)(log2->uptime / 1000);
    known_forget_before(box, start > box->answerTime ? start : box->answerTime);
    cfw_box_save(box);
    out->hello = true;
    out->eventName = "cfw-hello";
    osSnprintf(out->event, sizeof(out->event), "{\"box\":\"%s\",\"version\":%" PRIu32 ",\"capabilities\":%" PRIu32 "}", box->id, box->version, box->capabilities);
    TRACE_INFO("CFW: box %s answered the hello: build %" PRIu32 ", capabilities 0x%04" PRIX32 ", update result %" PRIu32 "\r\n", box->id, box->version, box->capabilities, box->updateResult);
}

/* a settings file the box changed */
static void record_settings_changed(cfw_box_t *box, const uint8_t *payload, size_t length, cfw_record_outcome_t *out)
{
    if (length < 20)
    {
        return;
    }
    uint64_t ruid = cfw_ruid_from_bytes(payload);
    uint32_t packed = cfw_le32(&payload[8]);
    uint32_t timestamp = cfw_le32(&payload[16]);
    uint8_t kind = packed & 3;
    uint8_t body[CFW_REPORT_BODY_MAX];
    size_t bodyLength = cfw_report_body(packed, cfw_le32(&payload[12]), length >= 24 ? cfw_le32(&payload[20]) : 0, body);
    if (kind == CFW_TBS_KIND_PROFILE && ruid != 0)
    {
        store_tag_report(box, ruid, body, bodyLength, timestamp);
        out->eventName = "cfw-settings";
        out->eventIsText = true;
        cfw_format_ruid(ruid, out->event);
    }
    else if (kind == CFW_TBS_KIND_GLOBAL && ruid == 0)
    {
        osMemcpy(out->globalBody, body, bodyLength);
        out->globalLength = bodyLength;
        out->globalTimestamp = timestamp;
        out->eventName = "cfw-settings";
        out->eventIsText = true;
        osStrncpy(out->event, box->id, sizeof(out->event) - 1);
    }
}

static void record_locked_gesture(cfw_box_t *box, const uint8_t *payload, size_t length, cfw_record_outcome_t *out)
{
    if (length < 8)
    {
        return;
    }
    box->lockedGesture = cfw_le32(&payload[0]);
    box->lockedSource = cfw_le32(&payload[4]);
    box->lockedTime = time(NULL);
    out->eventName = "cfw-locked";
    osSnprintf(out->event, sizeof(out->event), "{\"box\":\"%s\",\"gesture\":%" PRIu32 ",\"source\":%" PRIu32 "}", box->id, box->lockedGesture, box->lockedSource);
}

static void record_remote_result(cfw_box_t *box, const uint8_t *payload, size_t length, cfw_record_outcome_t *out)
{
    if (length < 12)
    {
        return;
    }
    box->lastCommand = cfw_le32(&payload[0]);
    box->lastResult = cfw_le32(&payload[8]);
    box->lastResultTime = time(NULL);
    if (box->lastCommand == CFW_CMD_UPDATE_CHECK && box->lastResult != 0)
    {
        box->checkRequested = false;
    }
    if (box->lastCommand == CFW_CMD_APPLY_SETTINGS && box->lastResult > 1)
    {
        known_forget(box, box->applyRuid);
    }
    if (box->lastCommand == CFW_CMD_PLAY && box->lastResult == 0)
    {
        box->remoteRuid = box->playRuid;
    }
    TRACE_INFO("CFW: box %s: remote command %" PRIu32 " result %" PRIu32 "\r\n", box->id, box->lastCommand, box->lastResult);
    out->eventName = "cfw-result";
    osSnprintf(out->event, sizeof(out->event), "{\"box\":\"%s\",\"command\":%" PRIu32 ",\"result\":%" PRIu32 "}", box->id, box->lastCommand, box->lastResult);
}

static void record_status(cfw_box_t *box, const uint8_t *payload, size_t length, cfw_record_outcome_t *out)
{
    if (length < sizeof(box->status))
    {
        return;
    }
    for (size_t i = 0; i < CFW_STATUS_WORDS; i++)
    {
        box->status[i] = cfw_le32(&payload[4 * i]);
    }
    box->statusValid = true;
    box->statusTime = time(NULL);
    /* idle, or another figure: what the play command started has ended */
    uint64_t playing = cfw_ruid_from_words(box->status[CFW_STATUS_RUID_LOW], box->status[CFW_STATUS_RUID_HIGH]);
    if (box->status[CFW_STATUS_STATE] < 2 || (playing != 0 && playing != box->remoteRuid))
    {
        box->remoteRuid = 0;
    }
    osMemcpy(out->status, box->status, sizeof(out->status));
    out->statusReport = true;
    out->eventName = "cfw-status";
    osSnprintf(out->event, sizeof(out->event), "{\"box\":\"%s\",\"state\":%" PRIu32 "}", box->id, box->status[CFW_STATUS_STATE]);
}

static void record_position(cfw_box_t *box, const TonieRtnlLog2 *log2, cfw_record_outcome_t *out)
{
    const uint8_t *payload = log2->field6.data;
    size_t length = log2->field6.len;
    uint64_t ruid = length >= 8 ? cfw_ruid_from_bytes(payload) : 0;
    uint16_t base = 0;
    bool query = log2->function == CFW_FUNC_POSITION_QUERY;
    /* the box the figure still plays on, before this query moves it here */
    const char *other = query ? cfw_resume_elsewhere(ruid, box->id) : NULL;
    cfw_box_t *otherBox = other != NULL ? box_by_id(other) : NULL;
    bool wait = otherBox != NULL && cfw_box_online(otherBox);
    osStrcpy(box->resumeOther, wait ? otherBox->id : "");
    if (cfw_resume_record(box->id, payload, length, query, &ruid, &base))
    {
        out->resumeConflict = ruid;
        out->conflictBoxCount = cfw_resume_conflict_boxes(ruid, out->conflictBoxes);
    }
    if (query && ruid != 0)
    {
        box->resumePending = true;
        box->resumeRuid = ruid;
        box->resumeBase = base;
        box->resumeReports = cfw_resume_reports(ruid);
        box->resumeDue = time(NULL) + (wait ? CFW_RESUME_WAIT : 0);
    }
    out->eventName = "cfw-resume";
    out->eventIsText = true;
    cfw_format_ruid(ruid, out->event);
}

/* outside the lock: the battery model of the box when it has none loaded yet */
static cfw_battery_model_t *battery_model_preload(const char *boxId)
{
    cfw_lock();
    cfw_box_t *box = cfw_box_get(get_settings_ovl(boxId));
    bool load = box != NULL && box->batteryModel == NULL;
    cfw_unlock();
    return load ? cfw_battery_load(boxId) : NULL;
}

static void record_battery(cfw_box_t *box, settings_t *settings, const TonieRtnlLog2 *log2, cfw_battery_model_t **loaded, cfw_record_outcome_t *out)
{
    if (log2->field6.len < sizeof(box->battery))
    {
        return;
    }
    for (size_t i = 0; i < CFW_BATTERY_WORDS; i++)
    {
        box->battery[i] = cfw_le32(&log2->field6.data[4 * i]);
    }
    box->batteryValid = true;
    box->batteryTime = time(NULL);
    out->batteryLog = settings->cfw.battery_log;
    out->batteryModel = cfw_battery_update(box, log2->uptime, loaded);
    out->batteryResult = box->batteryResult;
    osMemcpy(out->battery, box->battery, sizeof(out->battery));
    cfw_box_save(box);
    osStrcpy(out->boxId, box->id);
    out->build = box->version;
    out->eventName = "cfw-battery";
    osSnprintf(out->event, sizeof(out->event), "{\"box\":\"%s\",\"mv\":%" PRIu32 ",\"station\":%s}", box->id, box->battery[CFW_BATTERY_MV], (box->battery[CFW_BATTERY_FLAGS] & 1) ? "true" : "false");
    TRACE_DEBUG("CFW: box %s battery %" PRIu32 " mV, flags 0x%" PRIX32 ", reason %" PRIu32 "\r\n", box->id, box->battery[CFW_BATTERY_MV], box->battery[CFW_BATTERY_FLAGS], box->battery[CFW_BATTERY_REASON]);
}

void cfw_rtnl_record(client_ctx_t *client_ctx, const TonieRtnlLog2 *log2)
{
    if (!cfw_enabled(get_settings_ovl(client_ctx->overlay_id)))
    {
        return;
    }
    const uint8_t *payload = log2->field6.data;
    size_t length = log2->field6.len;
    bool batteryReport = log2->function_group == CFW_LOG_GROUP && log2->function == CFW_FUNC_BATTERY;
    cfw_battery_model_t *loadedModel = batteryReport ? battery_model_preload(client_ctx->overlay_id) : NULL;
    cfw_record_outcome_t out = {0};

    cfw_lock();
    settings_t *settings = get_settings_ovl(client_ctx->overlay_id);
    cfw_box_t *box = cfw_box_get(settings);
    if (box == NULL)
    {
        cfw_unlock();
        osFreeMem(loadedModel);
        return;
    }
    track_start(box, log2);
    if (log2->function_group != CFW_LOG_GROUP)
    {
        cfw_unlock();
        return;
    }
    switch (log2->function)
    {
    case CFW_FUNC_HELLO:
        record_hello(box, log2, &out);
        break;
    case CFW_FUNC_SETTINGS_CHANGED:
        if (settings->cfw.settings_sync)
        {
            record_settings_changed(box, payload, length, &out);
        }
        break;
    case CFW_FUNC_LOCKED_GESTURE:
        record_locked_gesture(box, payload, length, &out);
        break;
    case CFW_FUNC_REMOTE_RESULT:
        record_remote_result(box, payload, length, &out);
        break;
    case CFW_FUNC_STATUS:
        record_status(box, payload, length, &out);
        break;
    case CFW_FUNC_POSITION:
    case CFW_FUNC_POSITION_QUERY:
        record_position(box, log2, &out);
        break;
    case CFW_FUNC_BATTERY:
        record_battery(box, settings, log2, &loadedModel, &out);
        break;
    default:
        break;
    }
    cfw_unlock();
    osFreeMem(loadedModel);

    if (out.statusReport)
    {
        cfw_mqtt_status(client_ctx, out.status);
    }
    if (out.resumeConflict != 0)
    {
        char text[17];
        cfw_format_ruid(out.resumeConflict, text);
        TRACE_WARNING("CFW: positions of %s in conflict, a user decides\r\n", text);
        for (size_t i = 0; i < out.conflictBoxCount; i++)
        {
            cfw_mqtt_resume_conflict(out.conflictBoxes[i], text);
        }
        sse_sendEvent("cfw-resume-conflict", text, true);
    }
    if (out.batteryLog)
    {
        battery_log(out.boxId, out.battery, time(NULL), log2->uptime, out.build);
    }
    if (out.batteryModel != NULL)
    {
        cfw_battery_save(out.boxId, out.batteryModel);
        cfw_mqtt_battery(client_ctx, out.battery[CFW_BATTERY_MV], &out.batteryResult);
    }
    if (out.globalLength > 0)
    {
        apply_global_report(client_ctx, out.globalBody, out.globalLength, out.globalTimestamp);
    }
    if (out.eventName != NULL)
    {
        sse_sendEvent(out.eventName, out.event, out.eventIsText);
    }
    if (out.hello)
    {
        show_settings_once();
        take_over_box_settings(client_ctx);
    }
}

uint_t cfw_remote_send(const char *boxId, uint8_t command, const uint8_t *args, size_t argsLength, char *message, size_t messageSize)
{
    uint_t status = 409;
    cfw_lock();
    settings_t *settings = get_settings_ovl(boxId);
    cfw_box_t *box = cfw_box_get(settings);
    if (!cfw_enabled(settings) || !settings->cfw.remote_control)
    {
        osSnprintf(message, messageSize, "remote control is switched off for this box");
    }
    else if (box == NULL || !box->helloValid)
    {
        osSnprintf(message, messageSize, "the box is not connected with the custom firmware");
    }
    else if (!(box->capabilities & CFW_CAP_REMOTE))
    {
        osSnprintf(message, messageSize, "the firmware of the box has no remote control");
    }
    else if (!cfw_box_online(box))
    {
        osSnprintf(message, messageSize, "the box is not online");
    }
    else if (!cfw_remote_queue(box, command, args, argsLength))
    {
        status = 429;
        osSnprintf(message, messageSize, "too many commands waiting");
    }
    else
    {
        status = 200;
        osSnprintf(message, messageSize, "OK");
    }
    cfw_unlock();
    return status;
}

bool cfw_remote_queue(cfw_box_t *box, uint8_t command, const uint8_t *args, size_t argsLength)
{
    if (box->queueCount >= CFW_REMOTE_QUEUE || argsLength > CFW_REMOTE_ARGS_MAX)
    {
        return false;
    }
    box->checkRequested |= command == CFW_CMD_UPDATE_CHECK;
    cfw_remote_t *entry = &box->queue[box->queueCount++];
    entry->command = command;
    entry->argsLength = argsLength;
    entry->queued = time(NULL);
    if (argsLength > 0)
    {
        osMemcpy(entry->args, args, argsLength);
    }
    return true;
}

/* command frame: a 4-byte big-endian length that counts itself, field 1 the command, field 3 the
   arguments; no sequence number */
static size_t build_frame(uint8_t *frame, uint8_t command, const uint8_t *args, size_t argsLength)
{
    size_t n = 4;
    n += put_varint(&frame[n], 1 << 3);
    n += put_varint(&frame[n], command);
    if (argsLength > 0)
    {
        n += put_varint(&frame[n], (3 << 3) | 2);
        n += put_varint(&frame[n], argsLength);
        osMemcpy(&frame[n], args, argsLength);
        n += argsLength;
    }
    frame[0] = (n >> 24) & 0xFF;
    frame[1] = (n >> 16) & 0xFF;
    frame[2] = (n >> 8) & 0xFF;
    frame[3] = n & 0xFF;
    return n;
}

/* the next frame for the box, at most one per call: a box without the remote control (CFW_CAP_REMOTE) reads
   one frame of up to 15 bytes per check. A settings file sent with apply-settings counts as held by the box. */
static size_t next_frame(cfw_box_t *box, settings_t *settings, bool received, uint8_t *frame, cfw_remote_t *sent)
{
    time_t now = time(NULL);
    bool remote = (box->capabilities & CFW_CAP_REMOTE) && settings->cfw.remote_control;

    /* the hello also on each log connection, so that it does not hang on one freshness check of the start */
    if (received && box->isCfw && !box->helloSent)
    {
        box->helloSent = true;
        sent->command = CFW_CMD_HELLO;
        return build_frame(frame, CFW_CMD_HELLO, NULL, 0);
    }
    if (!box->helloValid)
    {
        return 0;
    }
    /* the position answer, once the box the figure played on had its time to report */
    if (box->resumePending && (box->capabilities & CFW_CAP_REMOTE) &&
        (now >= box->resumeDue || cfw_resume_reported_since(box->resumeRuid, box->resumeOther, box->resumeReports)))
    {
        box->resumePending = false;
        sent->command = CFW_CMD_POSITION;
        sent->argsLength = cfw_resume_answer_args(box->resumeRuid, box->id, box->resumeBase, sent->args);
        sent->queued = now;
        return build_frame(frame, sent->command, sent->args, sent->argsLength);
    }

    /* the sync command only in reply to log data, only with files due, and the files checked at most every 30 s;
       not when the last answer could take none of the due files, and not again after three that the box left
       without a freshness check: until the next freshness check */
    if (received && settings->cfw.settings_sync && now - box->lastSyncCheck >= CFW_SYNC_INTERVAL && !box->syncStalled &&
        box->syncUnanswered < CFW_SYNC_UNANSWERED_MAX)
    {
        box->lastSyncCheck = now;
        if (box_has_pending(box, settings))
        {
            box->syncUnanswered++;
            TRACE_INFO("CFW: box %s: settings files due, sync command sent (%" PRIu32 ")\r\n", box->id, box->syncUnanswered);
            sent->command = CFW_CMD_SYNC;
            return build_frame(frame, CFW_CMD_SYNC, NULL, 0);
        }
    }
    if (remote && settings->cfw.settings_sync && box->queueCount == 0 && now != box->lastGlobalCheck)
    {
        box->lastGlobalCheck = now;
        uint8_t file[CFW_TBS_MAX];
        size_t fileLength;
        if (due_file(box, settings, 0, file, &fileLength))
        {
            sent->command = CFW_CMD_APPLY_SETTINGS;
            osMemset(sent->args, 0, 8);
            osMemcpy(&sent->args[8], file, fileLength);
            sent->argsLength = 8 + fileLength;
            known_set(box, 0, cfw_tbs_timestamp(file));
            box->applyRuid = 0;
            return build_frame(frame, sent->command, sent->args, sent->argsLength);
        }
    }
    if (box->queueCount == 0)
    {
        return 0;
    }
    if (!remote)
    {
        for (size_t i = 0; i < box->queueCount; i++)
        {
            box->checkRequested &= box->queue[i].command != CFW_CMD_UPDATE_CHECK;
        }
        box->queueCount = 0;
        return 0;
    }
    *sent = box->queue[0];
    box->queueCount--;
    osMemmove(&box->queue[0], &box->queue[1], box->queueCount * sizeof(cfw_remote_t));
    if (sent->command != CFW_CMD_APPLY_SETTINGS && now - sent->queued > CFW_REMOTE_MAX_AGE)
    {
        TRACE_INFO("CFW: box %s: remote command %u dropped, it waited too long\r\n", box->id, sent->command);
        box->checkRequested &= sent->command != CFW_CMD_UPDATE_CHECK;
        return 0;
    }
    if (sent->command == CFW_CMD_APPLY_SETTINGS)
    {
        box->applyRuid = cfw_ruid_from_bytes(sent->args);
        known_set(box, box->applyRuid, cfw_tbs_timestamp(&sent->args[8]));
    }
    if (sent->command == CFW_CMD_PLAY)
    {
        box->playRuid = cfw_ruid_from_bytes(sent->args);
    }
    if (sent->command != CFW_CMD_APPLY_SETTINGS)
    {
        TRACE_INFO("CFW: box %s: remote command %u sent\r\n", box->id, sent->command);
    }
    return build_frame(frame, sent->command, sent->args, sent->argsLength);
}

/* a frame that could not be sent waits for the next connection of the box */
static void resend_later(const HttpConnection *connection, const cfw_remote_t *sent)
{
    cfw_lock();
    cfw_box_t *box = cfw_box_get(get_settings_ovl(connection->private.client_ctx.overlay_id));
    if (box != NULL && box->connection == connection)
    {
        box->connection = NULL;
        if (sent->command == CFW_CMD_APPLY_SETTINGS)
        {
            known_forget(box, cfw_ruid_from_bytes(sent->args));
        }
        else if (sent->command != CFW_CMD_SYNC && sent->command != CFW_CMD_HELLO && box->queueCount < CFW_REMOTE_QUEUE)
        {
            osMemmove(&box->queue[1], &box->queue[0], box->queueCount * sizeof(cfw_remote_t));
            box->queue[0] = *sent;
            box->queueCount++;
        }
    }
    cfw_unlock();
}

void cfw_rtnl_poll(HttpConnection *connection, bool received)
{
    client_ctx_t *client_ctx = &connection->private.client_ctx;
    if (client_ctx->settings == NULL || !cfw_enabled(get_settings_ovl(client_ctx->overlay_id)))
    {
        return;
    }
    uint8_t frame[CFW_REMOTE_ARGS_MAX + 16];
    size_t frameLength = 0;
    cfw_remote_t sent = {0};

    content_refresh(client_ctx->overlay_id);
    cfw_lock();
    settings_t *settings = get_settings_ovl(client_ctx->overlay_id);
    cfw_box_t *box = cfw_box_get(settings);
    if (box != NULL && (box->helloValid || box->isCfw) && !tbs_box_moved(client_ctx))
    {
        /* a new connection may get the slot of the last one */
        if (received && (box->connection != connection || connection->private.newConnection))
        {
            connection->private.newConnection = false;
            box->connection = connection;
            box->helloSent = false;
        }
        /* an older connection of the box that has not noticed its end yet sends nothing */
        if (box->connection == connection)
        {
            frameLength = next_frame(box, settings, received, frame, &sent);
        }
    }
    cfw_unlock();

    if (frameLength > 0)
    {
        /* the short receive timeout of the log connection must not cut a frame */
        systime_t timeout = connection->socket->timeout;
        socketSetTimeout(connection->socket, HTTP_SERVER_TIMEOUT);
        error_t err = httpSend(connection, frame, frameLength, 0);
        socketSetTimeout(connection->socket, timeout);
        if (err != NO_ERROR)
        {
            TRACE_WARNING("CFW: sending command %u failed: %s\r\n", sent.command, error2text(err));
            resend_later(connection, &sent);
        }
    }
}

/* a box with the custom firmware keeps its log connection while it is silent: it reads commands from it
   every second but sends records only on events, and closing it after a minute without data
   would strand every remote command until the box logs again. A box with the battery report that
   stopped reporting has lost its connection without closing it (battery empty, out of reach) */
bool cfw_rtnl_idle(HttpConnection *connection)
{
    cfw_rtnl_poll(connection, false);
    settings_t *settings = connection->private.client_ctx.settings;
    if (settings == NULL || !cfw_enabled(settings))
    {
        return false;
    }
    cfw_lock();
    cfw_box_t *box = cfw_box_get(settings);
    bool keep = box != NULL && box->helloValid && box->connection == connection &&
                (!(box->capabilities & CFW_CAP_BATTERY) || time(NULL) - box->lastLogTime < CFW_SILENT_MAX);
    cfw_unlock();
    return keep;
}
