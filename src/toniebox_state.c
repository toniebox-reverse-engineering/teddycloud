#include <ctype.h>
#include <stdlib.h>
#include <time.h>

#include "cJSON.h"
#include "toniebox_state.h"
#include "settings.h"
#include "server_helpers.h"

static toniebox_state_t Box_State_Overlay[MAX_OVERLAYS];

void toniebox_state_init()
{
    for (size_t i = 0; i < MAX_OVERLAYS; i++)
    {
        osMemset(&Box_State_Overlay[i], 0, sizeof(toniebox_state_t));
    }
}

toniebox_state_t *get_toniebox_state()
{
    return get_toniebox_state_id(0);
}
toniebox_state_t *get_toniebox_state_id(uint8_t id)
{
    return &Box_State_Overlay[id];
}

void tbs_box_removed(uint8_t overlay_id)
{
    if (overlay_id == 0 || overlay_id >= MAX_OVERLAYS)
    {
        return;
    }
    /* only the tags: a running stream keeps a pointer to its box state */
    for (size_t i = overlay_id; i + 1 < MAX_OVERLAYS; i++)
    {
        Box_State_Overlay[i].tag = Box_State_Overlay[i + 1].tag;
    }
    osMemset(&Box_State_Overlay[MAX_OVERLAYS - 1].tag, 0, sizeof(toniebox_state_tag_t));
}

void tbs_tag_placed(client_ctx_t *client_ctx, uint64_t uid, bool valid)
{
    client_ctx->state->tag.placed = true;
    client_ctx->state->tag.uid = uid;
    client_ctx->state->tag.valid = valid;
    if (valid)
    {
        setLastUid(client_ctx->state->tag.uid, client_ctx->settingsNoOverlay);
    }

    char cuid[16 + 1];
    osSprintf((char *)cuid, "%016" PRIX64 "", (int64_t)uid);

    sse_sendEvent(valid ? "TagValid" : "TagInvalid", cuid, true);

    mqtt_sendBoxEvent(valid ? "TagValid" : "TagInvalid", cuid, client_ctx);
    mqtt_sendBoxEvent(!valid ? "TagValid" : "TagInvalid", "", client_ctx);
}

void tbs_tag_removed(client_ctx_t *client_ctx, uint64_t uid, bool valid)
{
    client_ctx->state->tag.placed = false;
    client_ctx->state->tag.uid = uid;
    client_ctx->state->tag.valid = valid;
    if (valid)
    {
        setLastUid(client_ctx->state->tag.uid, client_ctx->settingsNoOverlay);
    }

    char cuid[16 + 2];
    osSprintf((char *)cuid, "-%016" PRIX64 "", (int64_t)uid);

    mqtt_sendBoxEvent(valid ? "TagValid" : "TagInvalid", cuid, client_ctx);
    mqtt_sendBoxEvent(!valid ? "TagValid" : "TagInvalid", "", client_ctx);
}

/* a placed tag causes a claim and maybe a content request, report them as one event */
#define TAG_REQUESTED_REPEAT_S 5

void tbs_tag_requested(client_ctx_t *client_ctx, const char *ruid)
{
    const char *box_id = client_ctx->state->box.id;
    if (client_ctx->settingsNoOverlay == get_settings() || box_id == NULL)
    {
        /* not a known box, e.g. a request without a client certificate */
        return;
    }

    char lower[17];
    size_t len = 0;
    for (; ruid[len] != '\0' && len < sizeof(lower) - 1; len++)
    {
        if (!isxdigit((unsigned char)ruid[len]))
        {
            return;
        }
        lower[len] = tolower((unsigned char)ruid[len]);
    }
    lower[len] = '\0';

    toniebox_state_tag_t *tag = &client_ctx->state->tag;
    time_t now = time(NULL);
    if (osStrcmp(tag->requested_ruid, lower) == 0 && now - tag->requested_time < TAG_REQUESTED_REPEAT_S)
    {
        return;
    }
    osStrcpy(tag->requested_ruid, lower);
    tag->requested_time = now;

    cJSON *data = cJSON_CreateObject();
    cJSON_AddStringToObject(data, "ruid", lower);
    cJSON_AddStringToObject(data, "box", box_id);
    char *json = cJSON_PrintUnformatted(data);
    if (json != NULL)
    {
        sse_sendEvent("TagRequested", json, false);
        free(json);
    }
    cJSON_Delete(data);

    mqtt_sendBoxEvent("TagRequested", lower, client_ctx);
}

void tbs_knock(client_ctx_t *client_ctx, bool forward)
{
    sse_sendEvent("knock", forward ? "forward" : "backward", true);
    mqtt_sendBoxEvent(forward ? "KnockForward" : "KnockBackward", "{\"event_type\": \"triggered\"}", client_ctx);
}
void tbs_tilt(client_ctx_t *client_ctx, bool forward)
{
    sse_sendEvent("tilt", forward ? "forward" : "backward", true);
    mqtt_sendBoxEvent(forward ? "TiltForward" : "TiltBackward", "{\"event_type\": \"triggered\"}", client_ctx);
}

void tbs_playback(client_ctx_t *client_ctx, toniebox_state_playback_t playback)
{
    switch (playback)
    {
    case TBS_PLAYBACK_STARTING:
        sse_sendEvent("playback", "starting", true);
        mqtt_sendBoxEvent("Playback", "OFF", client_ctx);
    case TBS_PLAYBACK_STARTED:
        sse_sendEvent("playback", "started", true);
        mqtt_sendBoxEvent("Playback", "ON", client_ctx);
        break;
    case TBS_PLAYBACK_STOPPED:
        if (client_ctx->state->box.stream_ctx.stop_on_playback_stop && !client_ctx->state->box.stream_ctx.quit && client_ctx->state->tag.valid)
        {
            client_ctx->state->box.stream_ctx.active = false;
        }
        client_ctx->state->tag.placed = false;
        client_ctx->state->tag.audio_id = 0;
        client_ctx->state->tag.valid = false;
        client_ctx->state->tag.uid = 0;

        sse_sendEvent("playback", "stopped", true);
        mqtt_sendBoxEvent("Playback", "OFF", client_ctx);
        mqtt_sendBoxEvent("TagValid", "", client_ctx);
        mqtt_sendBoxEvent("ContentAudioId", "", client_ctx);
        mqtt_sendBoxEvent("ContentTitle", "", client_ctx);
        mqtt_sendBoxEvent("ContentDuration", "0", client_ctx);
        char *url = custom_asprintf("%s/img_empty.png", settings_get_string("core.host_url"));
        mqtt_sendBoxEvent("ContentPicture", url, client_ctx);
        osFreeMem(url);
        break;
    default:
        break;
    }
    mqtt_sendBoxEvent("TagInvalid", "", client_ctx);
}

void tbs_playback_file(client_ctx_t *client_ctx, char *filepath)
{
    // filepath: content/00000000/00000012
    // Get the first part ("content")
    char *save = NULL;
    char *content = strtok_r(filepath, "/", &save);
    if (content == NULL)
    {
        return;
    }
    // Get the second part ("00000000")
    char *dir = strtok_r(NULL, "/", &save);
    if (dir == NULL || strlen(dir) != 8)
    {
        return;
    }
    // Get the third part ("00000012")
    char *file = strtok_r(NULL, "/", &save);
    if (file == NULL || strlen(file) != 8)
    {
        return;
    }

    if (strncmp(dir, "0000000", 7) == 0)
    {
        if (strncmp(file, "000000", 6) == 0)
        {
            toniebox_state_system_sound_t language = (toniebox_state_system_sound_lang_t)strtol(dir, NULL, 16);
            toniebox_state_system_sound_t sound = (toniebox_state_system_sound_t)strtol(file, NULL, 16);
            tbs_playback_system_sound(client_ctx, language, sound);
        }
    }
}
void tbs_playback_system_sound(client_ctx_t *client_ctx, toniebox_state_system_sound_lang_t language, toniebox_state_system_sound_t system_sound)
{
    tbs_playback(client_ctx, TBS_PLAYBACK_STOPPED);
}

bool tbs_cmd_stop(uint8_t overlay_id)
{
    if (overlay_id == 0 || overlay_id >= MAX_OVERLAYS)
    {
        return false;
    }
    toniebox_state_t *state = get_toniebox_state_id(overlay_id);
    if (state->box.stream_ctx.active && !state->box.stream_ctx.quit)
    {
        TRACE_INFO("Stopping active stream on overlay %" PRIu8 "\r\n", overlay_id);
        state->box.stream_ctx.active = false;
        sse_sendEvent("cmd", "stop", true);
        return true;
    }
    TRACE_INFO("No active stream to stop on overlay %" PRIu8 "\r\n", overlay_id);
    return false;
}

/* A box setting changed by a command is written to the config right away. Nothing else saves it:
   the web interface writes the config itself after a change, a command from Home Assistant has no
   such step, and the value was gone with the next restart. Only the settings of the boxes are
   written: a command for a box must not save what was changed on the server and is not saved yet. */
static void tbs_cmd_setting_changed(const char *event)
{
    if (settings_save_overlays() != NO_ERROR)
    {
        TRACE_WARNING("The changed box setting could not be saved, it is lost with the next restart\r\n");
    }
    sse_sendEvent("cmd", event, true);
}

bool tbs_cmd_set_vol_limit_spk(uint8_t overlay_id, uint32_t level)
{
    if (overlay_id == 0 || overlay_id >= MAX_OVERLAYS || level > 3)
    {
        return false;
    }
    settings_t *settings = get_settings_id(overlay_id);
    if (!settings->internal.config_used)
    {
        return false;
    }
    TRACE_INFO("Setting speaker volume limit to %" PRIu32 " on overlay %" PRIu8 "\r\n", level, overlay_id);
    settings_set_unsigned_id("toniebox.max_vol_spk", level, overlay_id);
    tbs_cmd_setting_changed("vol_limit_spk");
    return true;
}

bool tbs_cmd_set_vol_limit_hdp(uint8_t overlay_id, uint32_t level)
{
    if (overlay_id == 0 || overlay_id >= MAX_OVERLAYS || level > 3)
    {
        return false;
    }
    settings_t *settings = get_settings_id(overlay_id);
    if (!settings->internal.config_used)
    {
        return false;
    }
    TRACE_INFO("Setting headphone volume limit to %" PRIu32 " on overlay %" PRIu8 "\r\n", level, overlay_id);
    settings_set_unsigned_id("toniebox.max_vol_hdp", level, overlay_id);
    tbs_cmd_setting_changed("vol_limit_hdp");
    return true;
}

bool tbs_cmd_set_led(uint8_t overlay_id, uint32_t mode)
{
    if (overlay_id == 0 || overlay_id >= MAX_OVERLAYS || mode > 2)
    {
        return false;
    }
    settings_t *settings = get_settings_id(overlay_id);
    if (!settings->internal.config_used)
    {
        return false;
    }
    TRACE_INFO("Setting LED mode to %" PRIu32 " on overlay %" PRIu8 "\r\n", mode, overlay_id);
    settings_set_unsigned_id("toniebox.led", mode, overlay_id);
    tbs_cmd_setting_changed("led");
    return true;
}

bool tbs_cmd_set_slap_enabled(uint8_t overlay_id, bool enabled)
{
    if (overlay_id == 0 || overlay_id >= MAX_OVERLAYS)
    {
        return false;
    }
    settings_t *settings = get_settings_id(overlay_id);
    if (!settings->internal.config_used)
    {
        return false;
    }
    TRACE_INFO("Setting slap enabled to %s on overlay %" PRIu8 "\r\n", enabled ? "true" : "false", overlay_id);
    settings_set_bool_id("toniebox.slap_enabled", enabled, overlay_id);
    tbs_cmd_setting_changed("slap_enabled");
    return true;
}

bool tbs_cmd_set_slap_dir(uint8_t overlay_id, bool back_left)
{
    if (overlay_id == 0 || overlay_id >= MAX_OVERLAYS)
    {
        return false;
    }
    settings_t *settings = get_settings_id(overlay_id);
    if (!settings->internal.config_used)
    {
        return false;
    }
    TRACE_INFO("Setting slap direction to %s on overlay %" PRIu8 "\r\n", back_left ? "back-left" : "forw-left", overlay_id);
    settings_set_bool_id("toniebox.slap_back_left", back_left, overlay_id);
    tbs_cmd_setting_changed("slap_dir");
    return true;
}