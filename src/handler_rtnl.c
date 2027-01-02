
#include <sys/types.h>
#include <time.h>
#include <stdbool.h>
#include <stdint.h>

#include "mutex_manager.h"
#include "handler_sse.h"
#include "handler_rtnl.h"
#include "settings.h"
#include "stats.h"
#include "mqtt.h"
#include "fs_ext.h"
#include "cloud_request.h"
#include "server_helpers.h"
#include "toniesJson.h"
#include "server_helpers.h"
#include "toniebox_state.h"
#include "str_ext.h"
#include "cfw.h"

#include "proto/toniebox.pb.rtnl.pb-c.h"

/* receive timeout while a log connection is served here, so that commands go out in time */
#define RTNL_POLL_TIMEOUT 200

static error_t rtnlParse(HttpConnection *connection, client_ctx_t *client_ctx)
{
    char_t *buffer = connection->buffer;
    size_t size = connection->response.contentLength;

    char current_time[64];
    time_format_current(current_time);
    mqtt_sendBoxEvent("LastSeen", current_time, client_ctx);

    size_t pos = 0;
    bool received = false;
    do
    {
        if (tbs_box_moved(client_ctx))
        {
            return NO_ERROR;
        }
        /* check for enough data for the length header */
        if (pos + 4 > size)
        {
            break;
        }
        /* buffer is signed char_t, read the bytes unsigned so a byte >= 0x80 is not sign-extended */
        uint32_t protoLength = (uint32_t)read_big_endian32((const uint8_t *)&buffer[pos]);

        if (pos + 4 + protoLength > size)
        {
            break;
        }

        /* check if we have enough data but not too much for the packet we seem to have there.
           do some safety checks */
        if (protoLength == 0 || buffer[pos] != 0 || buffer[pos + 1] != 0)
        {
            TRACE_WARNING("Invalid protoLen=%" PRIu32 ", pos=%" PRIuSIZE "\r\n", protoLength, pos);
            return ERROR_FAILURE;
        }

        /* there is enough bytes for that packet */
        if (client_ctx->settings->rtnl.logRaw)
        {
            mutex_lock(MUTEX_RTNL_FILE);
            FsFile *file = fsOpenFileEx(client_ctx->settings->rtnl.logRawFile, "ab");
            if (file)
            {
                fsWriteFile(file, &buffer[pos], 4 + protoLength);
                fsCloseFile(file);
            }
            mutex_unlock(MUTEX_RTNL_FILE);
        }

        pos += 4;
        TonieRtnlRPC *rpc = tonie_rtnl_rpc__unpack(NULL, protoLength, (const uint8_t *)&buffer[pos]);

        pos += protoLength;
        if (rpc && (rpc->log2 || rpc->log3))
        {
            received = true;
            rtnlEvent(connection, rpc, client_ctx);
            rtnlEventLog(connection, rpc);
            rtnlEventDump(connection, rpc, client_ctx->settings);
        }
        tonie_rtnl_rpc__free_unpacked(rpc, NULL);
    } while (true);

    /* move left-over data to the start of the buffer */
    connection->response.byteCount = size - pos;
    osMemmove(buffer, &buffer[pos], connection->response.byteCount);

    cfw_rtnl_poll(connection, received);

    return NO_ERROR;
}

/* A box with the custom firmware can stay silent for long and still gets commands on its log
   connection. Such a connection is served here with a short receive timeout instead of the
   HTTP server's binary loop, which ends a connection after HTTP_SERVER_TIMEOUT without data. */
static error_t rtnlServe(HttpConnection *connection, client_ctx_t *client_ctx)
{
    systime_t lastData = osGetSystemTime();
    error_t error = NO_ERROR;

    socketSetTimeout(connection->socket, RTNL_POLL_TIMEOUT);
    while (error == NO_ERROR)
    {
        size_t pos = connection->response.byteCount;
        size_t length = 0;
        if (pos >= HTTP_SERVER_BUFFER_SIZE)
        {
            error = ERROR_BUFFER_OVERFLOW;
            break;
        }
        error = httpReceive(connection, &connection->buffer[pos], HTTP_SERVER_BUFFER_SIZE - pos, &length, 0);
        if (tbs_box_moved(client_ctx))
        {
            /* the box finds its settings with a new connection, the server would go on with this one */
            socketShutdown(connection->socket, SOCKET_SD_BOTH);
            error = ERROR_ABORTED;
        }
        else if (error == NO_ERROR && length > 0)
        {
            lastData = osGetSystemTime();
            connection->response.contentLength = pos + length;
            error = rtnlParse(connection, client_ctx);
        }
        else if (error == NO_ERROR || error == ERROR_TIMEOUT)
        {
            if (error == NO_ERROR)
            {
                osDelayTask(RTNL_POLL_TIMEOUT);
            }
            bool expired = timeCompare(osGetSystemTime(), lastData + HTTP_SERVER_TIMEOUT) >= 0;
            error = !cfw_rtnl_idle(connection) && expired ? ERROR_TIMEOUT : NO_ERROR;
        }
    }
    socketSetTimeout(connection->socket, HTTP_SERVER_TIMEOUT);
    return error;
}

error_t handleRtnl(HttpConnection *connection, const char_t *uri, const char_t *queryString, client_ctx_t *client_ctx)
{
    error_t error = rtnlParse(connection, client_ctx);
    /* rtnlServe also ends the connection of a box whose settings moved during this request */
    if (error != NO_ERROR || (!cfw_rtnl_idle(connection) && !tbs_box_moved(client_ctx)))
    {
        return error;
    }
    return rtnlServe(connection, client_ctx);
}

int32_t read_little_endian32(const uint8_t *buf)
{
    return (int32_t)((uint32_t)buf[0] | (buf[1] << 8) | ((uint32_t)buf[2] << 16) | ((uint32_t)buf[3] << 24));
}

int64_t read_little_endian64(const uint8_t *buf)
{
    return ((int64_t)read_little_endian32(&buf[4])) | (((uint64_t)read_little_endian32(buf)) << 32);
}

int32_t read_big_endian32(const uint8_t *buf)
{
    return (int32_t)((uint32_t)buf[3] | ((uint32_t)buf[2] << 8) | ((uint32_t)buf[1] << 16) | ((uint32_t)buf[0] << 24));
}

int64_t read_big_endian64(const uint8_t *buf)
{
    /* the low half unsigned: a half from 0x80000000 on must not fill the high half with ones */
    return (int64_t)((uint64_t)(uint32_t)read_big_endian32(buf) | ((uint64_t)(uint32_t)read_big_endian32(&buf[4]) << 32));
}

/* field6 is a protobuf bytes field: protobuf-c neither pads it to any size nor
   NUL-terminates it. Return a NUL-terminated heap copy of field6 starting at
   `offset` (empty string if shorter), so string consumers cannot over-read past
   the allocation. Caller frees. */
static char *rtnl_field6_strdup(const TonieRtnlLog2 *log2, size_t offset)
{
    size_t len = (log2->field6.len > offset) ? (log2->field6.len - offset) : 0;
    char *out = osAllocMem(len + 1);
    if (out == NULL)
    {
        return NULL;
    }
    if (len > 0)
    {
        osMemcpy(out, log2->field6.data + offset, len);
    }
    out[len] = '\0';
    return out;
}

static char *absolute_url(const char *url_or_path)
{
    char *url = strdup(url_or_path);

    /* modify relative URLs to be absolute using host_url */
    if (osStrncmp(url, "http", 4))
    {
        char *host_url = strdup(settings_get_string("core.host_url"));

        /* Remove trailing slashes */
        char *end = host_url + strlen(host_url) - 1;
        while (end > host_url && *end == '/')
        {
            *end-- = '\0';
        }

        /* Remove leading slashes */
        char *path = url;
        while (*path == '/')
        {
            path++;
        }
        char *absolute_url = custom_asprintf("%s/%s", host_url, path);

        osFreeMem(url);
        osFreeMem(host_url);

        url = absolute_url;
    }

    return url;
}

void rtnlEvent(HttpConnection *connection, TonieRtnlRPC *rpc, client_ctx_t *client_ctx)
{
    char_t buffer[4096];

    if (rpc->log2)
    {
        sse_startEventRaw("rtnl-raw-log2");
        osSprintf(buffer, "{\"uptime\": %" PRIu64 ", "
                          "\"sequence\": %" PRIu32 ", "
                          "\"field3\": %" PRIu32 ", "
                          "\"function_group\": %" PRIu32 ", "
                          "\"function\": %" PRIu32 ", "
                          "\"field6\": \"",
                  rpc->log2->uptime,
                  rpc->log2->sequence,
                  rpc->log2->field3,
                  rpc->log2->function_group,
                  rpc->log2->function);
        sse_rawData(buffer);

        for (size_t pos = 0; pos < rpc->log2->field6.len;)
        {
            pos += hexEncode(&rpc->log2->field6.data[pos], rpc->log2->field6.len - pos, buffer, sizeof(buffer));
            sse_rawData(buffer);
        }

        osSprintf(buffer, "\","
                          "\"field8\": %" PRIu32 ", "
                          "\"field9\": \"",
                  rpc->log2->field8);
        sse_rawData(buffer);

        for (size_t pos = 0; pos < rpc->log2->field9.len;)
        {
            pos += hexEncode(&rpc->log2->field9.data[pos], rpc->log2->field9.len - pos, buffer, sizeof(buffer));
            sse_rawData(buffer);
        }
        sse_rawData("\"}");

        sse_endEventRaw();
    }

    if (rpc->log3)
    {
        sse_startEventRaw("rtnl-raw-log3");
        osSprintf(buffer, "{\"datetime\": %" PRIu32 ", "
                          "\"field2\": %" PRIu32 "}",
                  rpc->log3->datetime,
                  rpc->log3->field2);
        sse_rawData(buffer);
        sse_endEventRaw();
    }

    if (rpc->log3)
    {
        settings_internal_rtnl_t *rtnl_setting = &client_ctx->settings->internal.rtnl;
        switch (rpc->log3->field2)
        {
        case RTNL3_TYPE_EAR_BIG:
            if (rtnl_setting->lastEarId == EAR_BIG && rtnl_setting->wasDoubleEarpress)
            {
                rtnl_setting->lastEarId = EAR_NONE;
                rtnl_setting->wasDoubleEarpress = false;
                sse_sendEvent("pressed", "ear-big-double", true);
                mqtt_sendBoxEvent("VolUp", "{\"event_type\": \"double-pressed\"}", client_ctx);
            }
            else
            {
                rtnl_setting->lastEarId = EAR_BIG;
                sse_sendEvent("pressed", "ear-big", true);
                mqtt_sendBoxEvent("VolUp", "{\"event_type\": \"pressed\"}", client_ctx);
            }
            break;
        case RTNL3_TYPE_EAR_SMALL:
            if (rtnl_setting->lastEarId == EAR_SMALL && rtnl_setting->wasDoubleEarpress)
            {
                rtnl_setting->lastEarId = EAR_NONE;
                rtnl_setting->wasDoubleEarpress = false;
                sse_sendEvent("pressed", "ear-small-double", true);
                mqtt_sendBoxEvent("VolDown", "{\"event_type\": \"double-pressed\"}", client_ctx);
            }
            else
            {
                rtnl_setting->lastEarId = EAR_SMALL;
                sse_sendEvent("pressed", "ear-small", true);
                mqtt_sendBoxEvent("VolDown", "{\"event_type\": \"pressed\"}", client_ctx);
            }
            break;
        case RTNL3_TYPE_KNOCK_FORWARD:
            tbs_knock(client_ctx, true);
            break;
        case RTNL3_TYPE_KNOCK_BACKWARD:
            tbs_knock(client_ctx, false);
            break;
        case RTNL3_TYPE_TILT_FORWARD:
            tbs_tilt(client_ctx, true);
            break;
        case RTNL3_TYPE_TILT_BACKWARD:
            tbs_tilt(client_ctx, false);
            break;
        case RTNL3_TYPE_CHARGER_ON:
            sse_sendEvent("charger", "on", true);
            mqtt_sendBoxEvent("Charger", "ON", client_ctx);
            break;
        case RTNL3_TYPE_CHARGER_OFF:
            sse_sendEvent("charger", "off", true);
            mqtt_sendBoxEvent("Charger", "OFF", client_ctx);
            break;
        case RTNL3_TYPE_PLAYBACK_STARTING:
            tbs_playback(client_ctx, TBS_PLAYBACK_STARTING);
            break;
        case RTNL3_TYPE_PLAYBACK_STARTED:
            tbs_playback(client_ctx, TBS_PLAYBACK_STARTED);
            break;
        case RTNL3_TYPE_PLAYBACK_STOPPED:
            tbs_playback(client_ctx, TBS_PLAYBACK_STOPPED);
            break;
        default:
            TRACE_WARNING("Not-yet-known log3 type: %u\r\n", rpc->log3->field2);
            break;
        }
    }

    if (rpc->log2)
    {
        char str_buf[33];

        cfw_rtnl_record(client_ctx, rpc->log2);

        if (rpc->log2->function_group == RTNL2_FUGR_TAG && rpc->log2->field6.len >= 8)
        {
            if (rpc->log2->function == RTNL2_FUNC_TAG_INVALID_CC3200 || rpc->log2->function == RTNL2_FUNC_TAG_INVALID_ESP32)
            {
                tbs_tag_placed(client_ctx, read_big_endian64(rpc->log2->field6.data), false);
            }
            else if (rpc->log2->function == RTNL2_FUNC_TAG_VALID_CC3200 || rpc->log2->function == RTNL2_FUNC_TAG_VALID_ESP32)
            {
                tbs_tag_placed(client_ctx, read_big_endian64(rpc->log2->field6.data), true);
            }
            else if (rpc->log2->function == RTNL2_FUNC_TAG_VALID_REMOVED_CC3200 || rpc->log2->function == RTNL2_FUNC_TAG_VALID_REMOVED_ESP32)
            {
                tbs_tag_removed(client_ctx, read_big_endian64(rpc->log2->field6.data), true);
            }
        }
        else if (((rpc->log2->function_group == RTNL2_FUGR_AUDIO_A && (rpc->log2->function == RTNL2_FUNC_AUDIO_ID_CC3200 || rpc->log2->function == RTNL2_FUNC_AUDIO_ID_ESP32)) || (rpc->log2->function_group == RTNL2_FUGR_AUDIO_B && rpc->log2->function == RTNL2_FUNC_AUDIO_ID)) && rpc->log2->field6.len >= 4)
        {
            uint32_t audioId = read_little_endian32(rpc->log2->field6.data);
            client_ctx->state->tag.audio_id = audioId;
            osSprintf(str_buf, "%u", audioId);
            /* no valid tag (none since the server started, playback stopped, or an invalid tag; log entries
               can arrive late): reading it would create content for a tag that is not playing */
            tonie_info_t *tonieInfo = NULL;
            if (client_ctx->state->tag.uid != 0 && client_ctx->state->tag.valid)
            {
                tonieInfo = getTonieInfoFromUid(client_ctx->state->tag.uid, false, client_ctx->settings);
            }
            toniesJson_item_t *item = NULL;
            /* audio id 1 is the empty content of creative tonies, mostly with one shared hash: only the tag's model tells them apart */
            if (audioId != SPECIAL_AUDIO_ID_ONE)
            {
                /* the box reports no hash: take the one of the tag's TAF when that is what it plays */
                uint8_t *hash = (tonieInfo != NULL && tonieInfo->valid && tonieInfo->tafHeader->audio_id == audioId) ? tonieInfo->tafHeader->sha1_hash.data : NULL;
                item = tonies_byAudioIdPreferHash(audioId, hash);
            }
            if (item == NULL && tonieInfo != NULL && (tonieInfo->valid || (tonieInfo->json._valid && tonieInfo->json.tonie_model != NULL)))
            {
                item = tonies_byModel(tonieInfo->json.tonie_model);
            }
            /* only the TAF knows it, 0 when the box plays something else (or a stream that is still written) */
            uint32_t duration = 0;
            if (tonieInfo != NULL)
            {
                if (tonieInfo->valid && tonieInfo->tafHeader->audio_id == audioId)
                {
                    duration = tonieInfo->additional.track_positions.length;
                }
                freeTonieInfo(tonieInfo);
            }
            sse_sendEvent("ContentAudioId", str_buf, true);
            mqtt_sendBoxEvent("ContentAudioId", str_buf, client_ctx);
            osSprintf(str_buf, "%" PRIu32, duration);
            sse_sendEvent("ContentDuration", str_buf, true);
            mqtt_sendBoxEvent("ContentDuration", str_buf, client_ctx);

            if (item == NULL)
            {
                sse_sendEvent("ContentTitle", "Unknown", true);
                mqtt_sendBoxEvent("ContentTitle", "Unknown", client_ctx);
                if (audioId < TEDDY_BENCH_AUDIO_ID_DEDUCT)
                {
                    /* custom tonie */
                    char *url = custom_asprintf("%s/img_custom.png", settings_get_string("core.host_url"));
                    mqtt_sendBoxEvent("ContentPicture", url, client_ctx);
                    osFreeMem(url);
                }
                else
                {
                    /* no image in the json file */
                    char *url = custom_asprintf("%s/img_unknown.png", settings_get_string("core.host_url"));
                    mqtt_sendBoxEvent("ContentPicture", url, client_ctx);
                    osFreeMem(url);
                }
            }
            else
            {
                char *url = absolute_url(item->picture);

                sse_sendEvent("ContentTitle", item->title, true);
                mqtt_sendBoxEvent("ContentTitle", item->title, client_ctx);
                sse_sendEvent("ContentPicture", item->picture, true);
                mqtt_sendBoxEvent("ContentPicture", url, client_ctx);

                osFreeMem(url);
            }
        }
        else if (rpc->log2->function_group == RTNL2_FUGR_TILT && rpc->log2->field6.len >= 4)
        {
            if (rpc->log2->function == RTNL2_FUNC_TILT_A_ESP32)
            {
                int32_t angle = read_little_endian32(rpc->log2->field6.data);
                osSprintf(str_buf, "%d", angle);
                sse_sendEvent("BoxTilt-A", str_buf, true);
                mqtt_sendBoxEvent("BoxTilt", str_buf, client_ctx);
            }
            else if (rpc->log2->function == RTNL2_FUNC_TILT_B_ESP32)
            {
                int32_t angle = read_little_endian32(rpc->log2->field6.data);
                osSprintf(str_buf, "%d", angle);
                sse_sendEvent("BoxTilt-B", str_buf, true);
                mqtt_sendBoxEvent("BoxTilt", str_buf, client_ctx);
            }
        }
        else if (rpc->log2->function_group == RTNL2_FUGR_VOLUME)
        {
            if ((rpc->log2->function == RTNL2_FUNC_VOLUME_CHANGE_CC3200 || rpc->log2->function == RTNL2_FUNC_VOLUME_CHANGE_ESP32) && rpc->log2->field6.len >= 12)
            {
                /* DE210000 DBFFFFFF 01000000 */ /* 963C0000 D8FFFFFF 00000000 */
                int32_t volumedB = read_little_endian32(&rpc->log2->field6.data[4]);
                int32_t volumeLevel = read_little_endian32(&rpc->log2->field6.data[8]);
                osSprintf(str_buf, "%d", volumeLevel);
                sse_sendEvent("VolumeLevel", str_buf, true);
                mqtt_sendBoxEvent("VolumeLevel", str_buf, client_ctx);
                osSprintf(str_buf, "%d", volumedB);
                sse_sendEvent("VolumedB", str_buf, true);
                mqtt_sendBoxEvent("VolumedB", str_buf, client_ctx);

                settings_internal_rtnl_t *rtnl_setting = &client_ctx->settings->internal.rtnl;
                if (rpc->log2->uptime - rtnl_setting->lastEarpress < rtnl_setting->multipressTime)
                {
                    rtnl_setting->wasDoubleEarpress = true;
                }
                rtnl_setting->lastEarpress = rpc->log2->uptime;
            }
        }
        else if (rpc->log2->function_group == RTNL2_FUGR_FIRMWARE)
        {
            if (rpc->log2->function == RTNL2_FUNC_FIRMWARE_VERSION)
            {
                char *rtnlVersion = rtnl_field6_strdup(rpc->log2, 0);
                if (rtnlVersion != NULL)
                {
                    settings_set_string_id("internal.toniebox_firmware.rtnlVersion", rtnlVersion, client_ctx->settings->internal.overlayNumber);
                    osFreeMem(rtnlVersion);
                }
            }
            else if (rpc->log2->function == RTNL2_FUNC_FIRMWARE_FULL_VERSION)
            {
                char *rtnlFullVersion = rtnl_field6_strdup(rpc->log2, 0);
                if (rtnlFullVersion != NULL)
                {
                    settings_set_string_id("internal.toniebox_firmware.rtnlFullVersion", rtnlFullVersion, client_ctx->settings->internal.overlayNumber);
                    osFreeMem(rtnlFullVersion);
                }
            }
            else if (rpc->log2->function == RTNL2_FUNC_FIRMWARE_INFOS && rpc->log2->field6.len > 8)
            {
                // Raw2 | #158 Uptime: 13505 Func:  8-7146 Payload: 'A93394604657000032363430633166003036204D61792032303A32310009000000030000000100000000000000' ASCII: '.3.`FW..2640c1f.06 May 20:21.................'
                // TODO
                char *rtnlDetail = rtnl_field6_strdup(rpc->log2, 8);
                if (rtnlDetail != NULL)
                {
                    settings_set_string_id("internal.toniebox_firmware.rtnlDetail", rtnlDetail, client_ctx->settings->internal.overlayNumber);
                    osFreeMem(rtnlDetail);
                }
            }
        }
        else if (rpc->log2->function_group == RTNL2_FUGR_NETWORK_HTTP)
        {
            if (rpc->log2->function == RTNL2_FUNC_NETWORK_REGION)
            {
                // Raw2 | #102 Uptime: 7606 Func:  6-791 Payload: '45550030010000' ASCII: 'EU.0...'
                // TODO
                char *rtnlRegion = rtnl_field6_strdup(rpc->log2, 0);
                if (rtnlRegion != NULL)
                {
                    settings_set_string_id("internal.toniebox_firmware.rtnlRegion", rtnlRegion, client_ctx->settings->internal.overlayNumber);
                    osFreeMem(rtnlRegion);
                }
            }
            else if (rpc->log2->function == RTNL2_FUNC_NETWORK_DOMAIN)
            {
                // Raw2 | #142 Uptime: 13973 Func:  6-1009 Payload: '70726F642E726576766F7800C0000000A80000007B0000008D000000' ASCII: 'prod.revvox.........{.......'
                char *prodDomain = rtnl_field6_strdup(rpc->log2, 0);
                if (prodDomain != NULL)
                {
                    settings_set_string_id("internal.rtnl.prodDomain", prodDomain, client_ctx->settings->internal.overlayNumber);
                    settings_set_string("internal.rtnl.prodDomain", prodDomain);
                    osFreeMem(prodDomain);
                }
            }
        }
        else if (rpc->log2->function_group == RTNL2_FUGR_NETWORK_TCP)
        {
            if (rpc->log2->function == RTNL2_FUNC_NETWORK_DOMAIN)
            {
                // Raw2 | #171 Uptime: 19080 Func: 37-1009 Payload: '72746E6C2E726576766F7800C0000000A80000007B0000008D000000' ASCII: 'rtnl.revvox.........{.......'
                char *rtnlDomain = rtnl_field6_strdup(rpc->log2, 0);
                if (rtnlDomain != NULL)
                {
                    settings_set_string_id("internal.rtnl.rtnlDomain", rtnlDomain, client_ctx->settings->internal.overlayNumber);
                    settings_set_string("internal.rtnl.rtnlDomain", rtnlDomain);
                    osFreeMem(rtnlDomain);
                }
            }
        }
        else if (rpc->log2->function_group == RTNL2_FUGR_AUDIO_B)
        {
            if (rpc->log2->function == RTNL2_FUNC_AUDIO_PLAY)
            {
                char *filepath = rtnl_field6_strdup(rpc->log2, 0);
                if (filepath != NULL)
                {
                    tbs_playback_file(client_ctx, filepath);
                    osFreeMem(filepath);
                }
            }
        }
    }
}

void rtnlEventLog(HttpConnection *connection, TonieRtnlRPC *rpc)
{
    TRACE_DEBUG("RTNL: \r\n");
    if (rpc->log2)
    {
        TRACE_DEBUG(" LOG2:\r\n");
        TRACE_DEBUG("  uptime=%" PRIu64 "\r\n", rpc->log2->uptime);
        TRACE_DEBUG("  sequence=%" PRIu32 "\r\n", rpc->log2->sequence);
        TRACE_DEBUG("  3=%" PRIu32 "\r\n", rpc->log2->field3);
        TRACE_DEBUG("  group=%" PRIu32 "\r\n", rpc->log2->function_group);
        TRACE_DEBUG("  function=%" PRIu32 "\r\n", rpc->log2->function);
        TRACE_DEBUG("  6=len(data)=%" PRIuSIZE ", data=", rpc->log2->field6.len);
        for (size_t i = 0; i < rpc->log2->field6.len; i++)
        {
            TRACE_DEBUG_RESUME("%02X", rpc->log2->field6.data[i]);
        }
        TRACE_DEBUG_RESUME(", txt=%.*s\r\n", (int)rpc->log2->field6.len, rpc->log2->field6.data);
        if (rpc->log2->has_field8)
            TRACE_DEBUG("  8=%" PRIu32 "\r\n", rpc->log2->field8);
        if (rpc->log2->has_field9)
        {
            TRACE_DEBUG("  9=len(data)=%" PRIuSIZE ", data=", rpc->log2->field9.len);
            for (size_t i = 0; i < rpc->log2->field9.len; i++)
            {
                TRACE_DEBUG_RESUME("%02X", rpc->log2->field9.data[i]);
            }
            TRACE_DEBUG_RESUME(", txt=%.*s\r\n", (int)rpc->log2->field9.len, rpc->log2->field9.data);
        }
    }
    if (rpc->log3)
    {
        TRACE_DEBUG(" LOG3:\r\n");
        TRACE_DEBUG("  datetime=%" PRIu32 "\r\n", rpc->log3->datetime);
        TRACE_DEBUG("  2=%" PRIu32 "\r\n", rpc->log3->field2);
    }
}

void rtnlEventDump(HttpConnection *connection, TonieRtnlRPC *rpc, settings_t *settings)
{
    if (settings->rtnl.logHuman)
    {
        bool_t addHeader = !fsFileExists(settings->rtnl.logHumanFile);
        FsFile *file = fsOpenFileEx(settings->rtnl.logHumanFile, "ab");
        if (addHeader)
        {
            char_t *header = "timestamp;log2;uptime;sequence;3;group;function;6(len);6(bytes);6(string);8;9(len);9(bytes);9(string);log3;datetime;2\r\n";
            fsWriteFile(file, header, osStrlen(header));
        }
        char_t buffer[4096];
        osSprintf(buffer, "%" PRIuTIME ";", time(NULL));
        fsWriteFile(file, buffer, osStrlen(buffer));

        if (rpc->log2)
        {
            osSprintf(buffer, "x;%" PRIu64 ";%" PRIu32 ";%" PRIu32 ";%" PRIu32 ";%" PRIu32 ";%" PRIuSIZE ";",
                      rpc->log2->uptime,
                      rpc->log2->sequence,
                      rpc->log2->field3,
                      rpc->log2->function_group,
                      rpc->log2->function,
                      rpc->log2->field6.len);
            fsWriteFile(file, buffer, osStrlen(buffer));

            for (size_t pos = 0; pos < rpc->log2->field6.len;)
            {
                pos += hexEncode(&rpc->log2->field6.data[pos], rpc->log2->field6.len - pos, buffer, sizeof(buffer));
                fsWriteFile(file, buffer, osStrlen(buffer));
            }

            fsWriteFile(file, ";\"", 2);
            for (size_t pos = 0; pos < rpc->log2->field6.len;)
            {
                pos += escapeString((char_t *)&rpc->log2->field6.data[pos], rpc->log2->field6.len - pos, buffer, sizeof(buffer));
                fsWriteFile(file, buffer, osStrlen(buffer));
            }

            osSprintf(buffer, "\";%" PRIu32 ";%" PRIuSIZE ";",
                      rpc->log2->field8, // TODO hasfield
                      rpc->log2->field9.len);
            fsWriteFile(file, buffer, osStrlen(buffer));

            if (rpc->log2->has_field9)
            {
                for (size_t pos = 0; pos < rpc->log2->field9.len;)
                {
                    pos += hexEncode(&rpc->log2->field9.data[pos], rpc->log2->field9.len - pos, buffer, sizeof(buffer));
                    fsWriteFile(file, buffer, osStrlen(buffer));
                }
                fsWriteFile(file, ";\"", 2);
                for (size_t pos = 0; pos < rpc->log2->field9.len;)
                {
                    pos += escapeString((char_t *)&rpc->log2->field9.data[pos], rpc->log2->field9.len - pos, buffer, sizeof(buffer));
                    fsWriteFile(file, buffer, osStrlen(buffer));
                }
                char_t *output = "\";";
                fsWriteFile(file, output, osStrlen(output));
            }
            else
            {
                char_t *output = ";;";
                fsWriteFile(file, output, osStrlen(output));
            }
        }
        else
        {
            char_t *output = ";;;;;;;;;;;;;";
            fsWriteFile(file, output, osStrlen(output));
        }

        if (rpc->log3)
        {
            osSprintf(buffer, "x;%" PRIu32 ";%" PRIu32 "\r\n",
                      rpc->log3->datetime,
                      rpc->log3->field2);
            fsWriteFile(file, buffer, osStrlen(buffer));
        }
        else
        {
            char_t *output = ";;\r\n";
            fsWriteFile(file, output, osStrlen(output));
        }
        fsCloseFile(file);
    }
}
