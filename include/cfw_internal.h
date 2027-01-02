#pragma once

/* shared by cfw.c (protocol), cfw_firmware.c (images, update) and cfw_api.c (web API) */

#include "cfw_battery_model.h"
#include <time.h>

#include "cJSON.h"
#include "cfw.h"
#include "cfw_format.h"
#include "settings.h"

/* the item of the update check (cloudapi_ota_t) that only the CFW asks for: its setup page */
#define CFW_OTA_SETUP_PAGE 7

#define CFW_CAP_EVENT_TAGS (1 << 3)
#define CFW_CAP_EVENT_TAG_EXT (1 << 9)
#define CFW_CAP_REMOTE (1 << 10)
#define CFW_CAP_BATTERY (1 << 11)
#define CFW_CAP_IDLE_TIMES (1 << 12)
#define CFW_CAP_TEMPORARY (1 << 13)
#define CFW_CAP_GLOBAL_RESUME (1 << 14)

#define CFW_CMD_SYNC 6
#define CFW_CMD_HELLO 63
#define CFW_CMD_APPLY_SETTINGS 64
#define CFW_CMD_PAUSE 65
#define CFW_CMD_CONTINUE 66
#define CFW_CMD_STOP 67
#define CFW_CMD_NEXT 68
#define CFW_CMD_PREV 69
#define CFW_CMD_VOLUME 70
#define CFW_CMD_PLAY 71
#define CFW_CMD_STATUS 72
#define CFW_CMD_UPDATE_CHECK 73
#define CFW_CMD_POSITION 74

#define CFW_REMOTE_QUEUE 8
#define CFW_REMOTE_ARGS_MAX 300
#define CFW_ROLLED_BACK_MAX 8

/* why a build counts as rolled back */
typedef enum
{
    CFW_ROLLBACK_NONE,     /* not rolled back: the build runs, or a newer one */
    CFW_ROLLBACK_BOX,      /* the box reported it: the bootloader went back after a failed trial start */
    CFW_ROLLBACK_LEFT,     /* it ran, then the box started an older build again */
    CFW_ROLLBACK_ATTEMPTS, /* it was offered several times and never ran */
} cfw_rollback_t;

/* build number of the original firmware; builds of the CFW are newer. Only a plausibility check
   of uploaded images: which firmware a box runs is told by X-CFW-Build */
#define CFW_REFERENCE_BUILD 1620325289u

typedef enum
{
    CFW_CHANNEL_NONE = 0,
    CFW_CHANNEL_RELEASE = 1,
    CFW_CHANNEL_BETA = 2,
    CFW_CHANNEL_ALPHA = 3,
} cfw_channel_t;

typedef struct
{
    uint64_t ruid;
    uint32_t timestamp;
    time_t sent;
} cfw_known_t;

/* the low half of a virtual RUID, the high half is the audio id of the content */
#define CFW_VIRTUAL_RUID_SUFFIX "76697274"

typedef struct
{
    uint8_t command;
    uint8_t args[CFW_REMOTE_ARGS_MAX];
    size_t argsLength;
    time_t queued;
} cfw_remote_t;

#define CFW_BOX_ID_MAX 64
#define CFW_GLOBAL_BODY_MAX 32

/* the words of a status record */
#define CFW_STATUS_WORDS 9
#define CFW_STATUS_STATE 0    /* 0 idle, 1 idle with a figure, 2 playing, 3 paused, 4 preparing */
#define CFW_STATUS_RUID_LOW 1 /* the figure: UID bytes B0 ... B3, then B4 ... B7 */
#define CFW_STATUS_RUID_HIGH 2
#define CFW_STATUS_AUDIO_ID 3
#define CFW_STATUS_CHAPTER 4
#define CFW_STATUS_POSITION 5
#define CFW_STATUS_VOLUME 6  /* bits 0-7 the volume step, 8-15 its limit, 16 headphones */
#define CFW_STATUS_BATTERY 7 /* bits 0-30 millivolts, 31 charging */
#define CFW_STATUS_LOCKS 8   /* bit 0 slap, 1 tilt, 2 volume lock */

/* the words of a battery report */
#define CFW_BATTERY_WORDS 5
#define CFW_BATTERY_MV 0
#define CFW_BATTERY_FLAGS 1 /* bit 0 on the charging station, 1 low, 2 critical, 3 implausible */
#define CFW_BATTERY_REASON 2
#define CFW_BATTERY_LOAD 3 /* bits 0-7 the player state, 8-15 the volume step, 16 headphones */
#define CFW_BATTERY_ADC 4

typedef struct
{
    bool loaded;
    char id[CFW_BOX_ID_MAX];

    /* persisted */
    bool isCfw;       /* the last request came from the CFW (cfw_box_seen) */
    uint32_t version; /* build the box runs: of its last request or its hello */
    uint32_t capabilities;
    uint32_t updateResult;
    uint32_t rolledBackBuild;
    cfw_rollback_t rolledBackReason;
    time_t rolledBackTime;
    uint32_t rolledBack[CFW_ROLLED_BACK_MAX];
    size_t rolledBackCount;
    time_t helloTime;
    uint64_t helloUptime;
    uint32_t helloSequence;
    uint32_t offeredBuild;
    uint32_t esp32Delivered; /* build delivered to the original firmware of an ESP32 box */
    uint32_t pageVersion;    /* the value of its setup page the box reported last, 0: none yet */
    bool esp32;              /* last seen with an ESP32 User-Agent (the box IC from it is lost when the settings are
                                reloaded) */
    time_t offerTime;
    uint32_t offerAttempts;
    bool offerStarted;
    bool offerDowngrade; /* the offered build is older than the one the box ran then */
    uint8_t globalBody[CFW_GLOBAL_BODY_MAX];
    size_t globalLength;
    uint32_t globalTimestamp;
    uint8_t globalOrigin;

    /* the current start of the box */
    bool helloValid;
    uint32_t lastSequence;
    time_t lastLogTime;
    cfw_known_t *known;
    size_t knownCount;
    size_t knownSize;
    uint64_t *contentRuids; /* the tonies with content, read outside the lock for global resume for all tonies */
    size_t contentCount;
    time_t contentRead;
    time_t answerTime;   /* the last freshness-check answer */
    uint64_t applyRuid;  /* the settings file sent last with apply-settings */
    uint64_t playRuid;   /* the content sent last with the play command */
    uint64_t remoteRuid; /* the content the play command started, while the box plays it */
    time_t lastSyncCheck;
    uint32_t syncUnanswered; /* sync commands sent without a freshness check since */
    bool syncStalled;        /* files are due but none fitted into the last answer */
    time_t lastGlobalCheck;
    const HttpConnection *connection;
    bool helloSent;      /* the hello command on that connection */
    bool checkRequested; /* update check queued: the next update check is no start of the box */
    cfw_remote_t queue[CFW_REMOTE_QUEUE];
    size_t queueCount;
    /* global resume: the answer to the box's position query, due at resumeDue */
    bool resumePending;
    uint64_t resumeRuid;
    uint16_t resumeBase;
    time_t resumeDue;
    uint32_t resumeReports;           /* the reports of the figure when the query came */
    char resumeOther[CFW_BOX_ID_MAX]; /* the box the figure played on when the query came */
    bool statusValid;
    uint32_t status[CFW_STATUS_WORDS];
    time_t statusTime;
    uint32_t lastCommand;
    uint32_t lastResult;
    time_t lastResultTime;
    uint32_t lockedGesture;
    uint32_t lockedSource;
    time_t lockedTime;
    /* the last battery report */
    bool batteryValid;
    uint32_t battery[CFW_BATTERY_WORDS];
    time_t batteryTime;
    /* the charge from the battery reports (cfw_battery.c) */
    cfw_battery_model_t *batteryModel;
    bool batteryResultValid;
    cfw_battery_result_t batteryResult;
} cfw_box_t;

#define CFW_GITHUB_TAG_MAX 64

typedef struct
{
    uint32_t build;
    char version[32];
    char revision[9];
    char buildDate[62];
    uint32_t channel;
    char source[16];
    char githubTag[CFW_GITHUB_TAG_MAX];
    char notes[256];
    time_t added;
    uint32_t size;
    char platform[8];      /* "cc3200" or "esp32" */
    bool original;         /* the original firmware of the ESP32 box, kept so that a box can go back to it */
    char patches[128];     /* what teddyCloud changed in an original image */
    uint32_t page;         /* the value of the setup page that came with the image, 0: none */
    char pageLabel[32];    /* its version: its cfw-page-version meta, else the image's version */
    char pageRequires[32]; /* the firmware it needs at least: its cfw-page-requires meta, "" when it names none */
} cfw_image_t;

/* a host name of at most 64 characters, the most the server block of an ESP32 image takes */
#define CFW_HOST_MAX 65
/* a Host header value: host and port */
#define CFW_HOST_PORT_MAX (CFW_HOST_MAX + 6)

/* teddyCloud's patches of an original ESP32 image: hosts replaced by host, the port; empty or 0: none */
typedef struct
{
    char host[CFW_HOST_MAX];
    char hostOld[CFW_HOST_MAX]; /* the host the image holds now; empty: the vendor's hosts */
    uint16_t port;
} cfw_esp32_patch_t;

#define CFW_PLATFORM_CC3200 "cc3200"
#define CFW_PLATFORM_ESP32 "esp32"

/* with the CFW lock held */
cfw_box_t *cfw_box_get(settings_t *settings);
void cfw_box_save(cfw_box_t *box);
bool cfw_box_online(const cfw_box_t *box);
/* the player state of a status record (CFW_STATUS_STATE) by name */
const char *cfw_state_name(uint32_t state);
bool cfw_remote_queue(cfw_box_t *box, uint8_t command, const uint8_t *args, size_t argsLength);
void cfw_box_rolled_back(cfw_box_t *box, uint32_t build, cfw_rollback_t reason);
bool cfw_box_is_rolled_back(const cfw_box_t *box, uint32_t build);

/* the library under <firmwaredir>/cfw/: changes of it (import, page, metadata, delete) under this lock; the
   functions below take it themselves, a caller holds it only around its own cfw_firmware_get and
   cfw_firmware_save_meta. Not to be taken with the CFW lock held. */
void cfw_library_lock(void);
void cfw_library_unlock(void);

uint32_t cfw_temp_number(void);
uint8_t *cfw_read_file(const char *path, size_t maxLength, size_t *length);
/* the number name of json holds, 0 when it holds none */
double cfw_json_number(const cJSON *json, const char *name);
/* outside the lock: the box's model from its file, else learned from its battery log (which can be long) */
cfw_battery_model_t *cfw_battery_load(const char *boxId);
/* under the lock: feeds the last battery report to the box's model, taking the loaded one when the box has
   none yet; a copy of the model to save */
cfw_battery_model_t *cfw_battery_update(cfw_box_t *box, uint64_t uptimeMs, cfw_battery_model_t **loaded);
/* outside the lock: writes the copy and frees it */
void cfw_battery_save(const char *boxId, cfw_battery_model_t *model);
void cfw_battery_free(cfw_box_t *box);
/* <configdir>/cfw/battery/<box><suffix>: the battery log (.csv) and the model of a box */
char *cfw_battery_path(const char *boxId, const char *suffix);
bool cfw_write_file(const char *path, const void *data, size_t length);
char *cfw_dir(const char *base, const char *sub);

uint32_t cfw_next_timestamp(uint32_t previous);
bool cfw_parse_ruid(const char *text, uint64_t *ruid);
void cfw_format_ruid(uint64_t ruid, char text[17]);
bool cfw_store_read_tag(uint64_t ruid, uint8_t *file, size_t *length);
bool cfw_store_write_tag(uint64_t ruid, const uint8_t *file, size_t length);
size_t cfw_store_list_tags(uint64_t **ruids);

uint32_t cfw_firmware_choose(const cfw_box_t *box, uint32_t currentVersion);
/* the platform of the images a box takes: "esp32" for a box with the ESP32-S3, else "cc3200" */
const char *cfw_box_platform(const char *boxId);
size_t cfw_firmware_list(cfw_image_t **images);
bool cfw_firmware_get(const char *platform, uint32_t build, cfw_image_t *image);
/* the release package kept beside a CC3200 image, with the card tree; NULL when there is none */
#define CFW_PACKAGE_MAX (16 * 1024 * 1024)
char *cfw_firmware_package(uint32_t build);
/* an ESP32 image of the library as it goes into an app slot, with the server block filled from hostPort
   (host[:port]); NULL when there is none or the host cannot go into the block */
uint8_t *cfw_firmware_esp32_image(uint32_t build, const char *hostPort, size_t *length);
/* the image the box gets, 0 for none; false if the box is no longer known */
bool cfw_firmware_assign(const char *boxId, uint32_t build);
/* the most images a release package brings */
#define CFW_PACKAGE_IMAGES_MAX 4
/* an image (CC3200 slot image, ESP32 app image or body, or the original ESP32 firmware as app image or in a
   flash dump, with patch applied; patch may be NULL) into the library, or for a release package (zip) each of its
   images with its setup page; images holds *count entries, *count is set to the number added */
bool cfw_firmware_import(const char *tmpPath, uint32_t channel, const char *source, const char *githubTag, const char *notes,
                         const cfw_esp32_patch_t *patch, cfw_image_t *images, size_t *count, char *message, size_t messageSize);
bool cfw_firmware_save_meta(const cfw_image_t *image);
/* a setup page is an HTML file of at most this many bytes */
#define CFW_PAGE_MAX 65536
bool cfw_page_looks_like(const uint8_t *data, size_t size);
/* a setup page for the image of platform and build, or with build 0 as the default page of the
   images without one; its value and version (the cfw-page-version meta, else fallbackLabel, else the value in
   hex) into page and label; false with message when it is no page or cannot be stored */
bool cfw_firmware_set_page(const char *platform, uint32_t build, const uint8_t *data, size_t size, const char *fallbackLabel, uint32_t *page,
                           char *label, size_t labelSize, char *message, size_t messageSize);
/* the default page: its value (0: none), version and the firmware it needs at least ("" when it names none) */
uint32_t cfw_firmware_default_page(char *label, size_t labelSize, char *required, size_t requiredSize);
bool cfw_firmware_delete(const char *platform, uint32_t build);
char *cfw_firmware_temp_path(void);
const char *cfw_channel_name(uint32_t channel);
uint32_t cfw_channel_parse(const char *name);
void cfw_firmware_deinit(void);

cJSON *cfw_github_releases_json(void);
error_t cfw_github_check(char *message, size_t messageSize);
error_t cfw_github_download(const char *tag, char *message, size_t messageSize);
