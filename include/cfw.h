#pragma once

/* Support for boxes running the custom firmware (CFW, CC3200 and ESP32 box): its extension protocol and its firmware update.
   With cfw.enabled off, teddyCloud behaves as without it. */

#include <stdbool.h>
#include <stdint.h>

#include "handler.h"
#include "proto/toniebox.pb.rtnl.pb-c.h"

/* While it is held, no reload of the settings moves a box to another overlay, so an overlay looked up by its id
   stays that of the box. Taken before MUTEX_SETTINGS. */
void cfw_lock(void);
void cfw_unlock(void);
/* cfw.enabled of a box: its overlay can switch it off, but not on */
bool cfw_enabled(const settings_t *settings);
/* the LED levels of toniebox.led that only the CFW knows */
#define CFW_LED_OFF_PERMANENT 5
#define CFW_LED_DIMMED_PERMANENT 6
/* the highest level of toniebox.led a box can be given */
uint32_t cfw_led_max(const settings_t *settings);
/* toniebox.led for the freshness-check answer, whose field knows on (0), off (1) and dimmed (2) only */
uint32_t cfw_led_for_original_firmware(uint32_t led);
void cfw_init(void);
void cfw_deinit(void);
void cfw_loop(void);

/* the freshness-check answer with what the CFW support adds to it is at most this long */
#define CFW_ANSWER_LIMIT 1024
size_t cfw_freshness_finalize(client_ctx_t *client_ctx, uint8_t *buffer, size_t length, size_t cap);
void cfw_rtnl_record(client_ctx_t *client_ctx, const TonieRtnlLog2 *log2);
void cfw_rtnl_poll(HttpConnection *connection, bool received);
bool cfw_rtnl_idle(HttpConnection *connection);
/* event tags: no box gets the content of an event tag; the source stays stored
   for switching back. A box without the CFW gets a notice in cfw.event_notice_language instead */
bool cfw_tag_is_event(settings_t *settings, uint64_t ruid);
bool cfw_tag_is_event_ruid(settings_t *settings, const char *ruid);
bool cfw_is_virtual_ruid(const char *ruid);
bool cfw_event_content(HttpConnection *connection, const char_t *uri, client_ctx_t *client_ctx, const char *ruid, error_t *result);
/* an accepted request of the box: the header X-CFW-Build (cfwBuild, 0: none) tells that it comes from the CFW
   and its build; a request without it comes from the original firmware, whose build is
   that of its User-Agent (build, TB/, 0: none) */
void cfw_box_seen(const client_ctx_t *client_ctx, uint32_t build, uint32_t cfwBuild);
/* the Host header of the last accepted box request: the name or address under which the boxes reach
   this server, offered when a new box is set up (behind a reverse proxy the web address differs) */
void cfw_box_host_seen(const char *host);
void cfw_box_host_get(char *host, size_t size);
/* queues a remote command for the box (CFW_CMD_*), from the API or MQTT; the HTTP status of the
   outcome (200 queued, 409 switched off or not connected, 429 queue full) with its text in message */
uint_t cfw_remote_send(const char *boxId, uint8_t command, const uint8_t *args, size_t argsLength, char *message, size_t messageSize);
bool cfw_ota_request(HttpConnection *connection, const char_t *uri, client_ctx_t *client_ctx, uint32_t fileId, uint32_t currentVersion, error_t *result);
/* the newest HackieboxNG release (zip) for the setup of a CC3200 box, kept in the firmware directory and
   fetched from GitHub at most once a day; NULL with message when there is none */
uint8_t *cfw_cc3200_bootloader(size_t *length, char *message, size_t messageSize);

error_t handleApiCfwBoxes(HttpConnection *connection, const char_t *uri, const char_t *queryString, client_ctx_t *client_ctx);
error_t handleApiCfwBoxHost(HttpConnection *connection, const char_t *uri, const char_t *queryString, client_ctx_t *client_ctx);
error_t handleApiCfwTags(HttpConnection *connection, const char_t *uri, const char_t *queryString, client_ctx_t *client_ctx);
error_t handleApiCfwTagGet(HttpConnection *connection, const char_t *uri, const char_t *queryString, client_ctx_t *client_ctx);
error_t handleApiCfwTagSet(HttpConnection *connection, const char_t *uri, const char_t *queryString, client_ctx_t *client_ctx);
error_t handleApiCfwRemote(HttpConnection *connection, const char_t *uri, const char_t *queryString, client_ctx_t *client_ctx);
error_t handleApiCfwStatus(HttpConnection *connection, const char_t *uri, const char_t *queryString, client_ctx_t *client_ctx);
error_t handleApiCfwResume(HttpConnection *connection, const char_t *uri, const char_t *queryString, client_ctx_t *client_ctx);
error_t handleApiCfwResumeChoose(HttpConnection *connection, const char_t *uri, const char_t *queryString, client_ctx_t *client_ctx);
error_t handleApiCfwBattery(HttpConnection *connection, const char_t *uri, const char_t *queryString, client_ctx_t *client_ctx);
error_t handleApiCfwFirmwarePackage(HttpConnection *connection, const char_t *uri, const char_t *queryString, client_ctx_t *client_ctx);
error_t handleApiCfwFirmwareEsp32Image(HttpConnection *connection, const char_t *uri, const char_t *queryString, client_ctx_t *client_ctx);
error_t handleApiCfwFirmwareList(HttpConnection *connection, const char_t *uri, const char_t *queryString, client_ctx_t *client_ctx);
error_t handleApiCfwFirmwareUpload(HttpConnection *connection, const char_t *uri, const char_t *queryString, client_ctx_t *client_ctx);
error_t handleApiCfwFirmwareEdit(HttpConnection *connection, const char_t *uri, const char_t *queryString, client_ctx_t *client_ctx);
error_t handleApiCfwFirmwareDelete(HttpConnection *connection, const char_t *uri, const char_t *queryString, client_ctx_t *client_ctx);
error_t handleApiCfwFirmwareGithub(HttpConnection *connection, const char_t *uri, const char_t *queryString, client_ctx_t *client_ctx);
error_t handleApiCfwFirmwareGithubDownload(HttpConnection *connection, const char_t *uri, const char_t *queryString, client_ctx_t *client_ctx);
error_t handleApiCfwDeliver(HttpConnection *connection, const char_t *uri, const char_t *queryString, client_ctx_t *client_ctx);
