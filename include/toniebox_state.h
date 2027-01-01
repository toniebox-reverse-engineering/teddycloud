#pragma once

#include <stdbool.h>
#include <stdint.h>
#include "toniefile.h"

#include "toniebox_state_type.h"
#include "handler_sse.h"
#include "mqtt.h"

void toniebox_state_init();
toniebox_state_t *get_toniebox_state();
toniebox_state_t *get_toniebox_state_id(uint8_t id);
/* box_id: the box the settings were looked up for, NULL for none */
void tbs_set_box(client_ctx_t *client_ctx, const char *box_id);
/* the settings of the connection belong to another box or to none, as a box was removed */
bool tbs_box_moved(const client_ctx_t *client_ctx);
/* the settings of the boxes behind a removed one move up by one, their tags have to follow */
void tbs_box_removed(uint8_t overlay_id);

void tbs_tag_placed(client_ctx_t *client_ctx, uint64_t uid, bool valid);
void tbs_tag_removed(client_ctx_t *client_ctx, uint64_t uid, bool valid);
void tbs_knock(client_ctx_t *client_ctx, bool forward);
void tbs_tilt(client_ctx_t *client_ctx, bool forward);
void tbs_playback(client_ctx_t *client_ctx, toniebox_state_playback_t playback);
void tbs_playback_stop(client_ctx_t *client_ctx);
void tbs_playback_file(client_ctx_t *client_ctx, char *filepath);
void tbs_playback_system_sound(client_ctx_t *client_ctx, toniebox_state_system_sound_lang_t language, toniebox_state_system_sound_t system_sound);

bool tbs_cmd_stop(uint8_t overlay_id);
bool tbs_cmd_set_vol_limit_spk(uint8_t overlay_id, uint32_t level);
bool tbs_cmd_set_vol_limit_hdp(uint8_t overlay_id, uint32_t level);
bool tbs_cmd_set_led(uint8_t overlay_id, uint32_t mode);
bool tbs_cmd_set_slap_enabled(uint8_t overlay_id, bool enabled);
bool tbs_cmd_set_slap_dir(uint8_t overlay_id, bool back_left);