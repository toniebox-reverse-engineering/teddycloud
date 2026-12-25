#pragma once

/* Data formats of the custom firmware (CC3200 and ESP32 box). No server state. */

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#define CFW_TBS_MIN 16
#define CFW_TBS_MAX 256

#define CFW_TBS_KIND_PROFILE 1
#define CFW_TBS_KIND_EVENT 2
#define CFW_TBS_KIND_GLOBAL 3

#define CFW_TBS_ORIGIN_BOX 0
#define CFW_TBS_ORIGIN_SERVER 1

/* record keys of the settings files */
#define CFW_RECORD_RESUME 0x01
#define CFW_RECORD_SHUFFLE 0x02
#define CFW_RECORD_SLEEP_MINUTES 0x03
#define CFW_RECORD_SPEAKER_LIMIT 0x04
#define CFW_RECORD_HEADPHONE_LIMIT 0x05
#define CFW_RECORD_LED 0x06
#define CFW_RECORD_BOTH_EARS_OFF 0x07
#define CFW_RECORD_SLAP_LOCK 0x08
#define CFW_RECORD_TILT_LOCK 0x09
#define CFW_RECORD_VOLUME_LOCK 0x0A
#define CFW_RECORD_IDLE_BATTERY 0x0B
#define CFW_RECORD_IDLE_STATION 0x0C
#define CFW_RECORD_GLOBAL_RESUME 0x0D
#define CFW_RECORD_ACTION 0x10
#define CFW_RECORD_TONES 0x11
#define CFW_RECORD_TEMPORARY 0x12

typedef struct
{
    uint8_t key;
    uint8_t length;
    const uint8_t *value;
} cfw_record_t;

uint32_t cfw_le32(const uint8_t *data);
void cfw_put_le32(uint8_t *data, uint32_t value);

/* UID bytes B0 ... B7; the ruid holds B0 in its most significant byte (content path order) */
void cfw_ruid_to_bytes(uint64_t ruid, uint8_t bytes[8]);
uint64_t cfw_ruid_from_bytes(const uint8_t bytes[8]);
uint64_t cfw_ruid_from_words(uint32_t low, uint32_t high);

uint32_t cfw_crc32(const uint8_t *data, size_t length);
/* the version of the setup page as the box reports it in its update check */
uint32_t cfw_page_version(const uint8_t *data, size_t length);
bool cfw_tbs_valid(const uint8_t *file, size_t length);
size_t cfw_tbs_build(uint8_t kind, uint8_t origin, uint32_t timestamp, const uint8_t *body, size_t bodyLength, uint8_t *file);
uint8_t cfw_tbs_kind(const uint8_t *file);
uint8_t cfw_tbs_origin(const uint8_t *file);
uint32_t cfw_tbs_timestamp(const uint8_t *file);
const uint8_t *cfw_tbs_body(const uint8_t *file);
/* an empty profile is how "no settings" reaches the boxes */
bool cfw_tbs_is_empty_profile(const uint8_t *file, size_t length);
bool cfw_tbs_next_record(const uint8_t *file, size_t *pos, cfw_record_t *record);

size_t cfw_event_for_basic_box(const uint8_t *file, uint8_t *out);
bool cfw_event_temporary(const uint8_t *file);
/* the body cfw_report_body writes is at most this long */
#define CFW_REPORT_BODY_MAX 64
size_t cfw_report_body(uint32_t packed, uint32_t values, uint32_t idle, uint8_t *body);
size_t cfw_strip_volume_fields(uint8_t *message, size_t length);

/* the build block at the end of a CC3200 slot image (before its digest text) and in old ESP32 images: the
   offsets of its fields */
#define CFW_BUILD_BLOCK_SIZE 176
#define CFW_BUILD_BLOCK_MAGIC 0xBEAC0005u
#define CFW_BUILD_BLOCK_BUILD 8
#define CFW_BUILD_BLOCK_DEBUG 12
#define CFW_BUILD_BLOCK_REVISION 16
#define CFW_BUILD_BLOCK_DATE 24
#define CFW_BUILD_BLOCK_FLAGS 92
#define CFW_BUILD_BLOCK_FAMILY 93
#define CFW_BUILD_BLOCK_KIND 100
#define CFW_BUILD_BLOCK_TAIL 108 /* the magic once more */

/* App images of the ESP32 box (ESP-IDF "App Image Format") */
#define CFW_ESP32_SLOT_SIZE 0x220000
#define CFW_ESP32_PROJECT "toniebox-cfw-esp32"
#define CFW_ESP32_PROJECT_ORIGINAL "toniebox-esp32-eu"
/* the app description: its offset in the image, its fields */
#define CFW_ESP32_APP_DESC 32
#define CFW_ESP32_DESC_VERSION 16
#define CFW_ESP32_DESC_PROJECT 48
#define CFW_ESP32_DESC_TIME 80
#define CFW_ESP32_DESC_DATE 96

typedef struct
{
    size_t length;         /* image bytes, appended SHA-256 included */
    size_t checksumOffset; /* the checksum byte after the segments */
    bool hashAppended;
    uint16_t chipId;
    uint8_t flashMode;
    uint8_t flashSizeFreq;
    char project[33];
    char version[33];
    size_t serverBlock; /* offset of the server block */
    size_t serverBlocks;
    size_t buildBlock; /* offset of the build block (slot image layout, family CFW1) */
    size_t buildBlocks;
} cfw_esp32_image_t;

/* the structure of an app image at data (size bytes, more may follow); false when it is none */
bool cfw_esp32_parse(const uint8_t *data, size_t size, cfw_esp32_image_t *image);
/* the checksum over the segments' data */
uint8_t cfw_esp32_checksum(const uint8_t *data, size_t size);
/* writes host (at most 64 characters) and port into the server block; checksum and hash are the caller's */
bool cfw_esp32_set_server(uint8_t *data, const cfw_esp32_image_t *image, const char *host, uint16_t port);
/* the build number of an ESP32 image: build date ("Mmm dd yyyy") and time ("hh:mm:ss") of the app description, read
   as UTC, in Unix seconds; 0: empty or not in that form */
uint32_t cfw_esp32_build_time(const uint8_t *data);
/* the app slot of a flash dump (partition table at 0x9000) holding the image of the project with the highest
   version: its offset; false when there is none */
bool cfw_esp32_dump_app(const uint8_t *data, size_t size, const char *project, size_t *offset);
/* replaces from with to (not longer than from) wherever from ends a zero-terminated string, the rest of it
   zero-filled; the number of replacements */
size_t cfw_esp32_replace_string(uint8_t *data, size_t size, const char *from, const char *to);

/* one file of a zip archive (release package of the custom firmware) */
typedef struct
{
    const char *name; /* not terminated */
    size_t nameLength;
    uint16_t method; /* 0: stored; the data can be used only then */
    const uint8_t *data;
    size_t size;
} cfw_zip_entry_t;

bool cfw_zip_is(const uint8_t *data, size_t length);
/* the local file at *pos of a zip archive, *pos moved past it; false at the end of the files or at a broken or
   unsupported entry (sizes only in a data descriptor, data beyond the archive) */
bool cfw_zip_next(const uint8_t *zip, size_t length, size_t *pos, cfw_zip_entry_t *entry);

/* the content of <meta name="<name>" content="..."> of a setup page (cfw-page-version: its version,
   cfw-page-requires: the oldest firmware it works with), at most labelSize - 1 printable characters; false when
   the page has none */
bool cfw_page_meta(const uint8_t *page, size_t size, const char *name, char *label, size_t labelSize);
/* version is older than reference; false when either is no CFW_x.y.z version */
bool cfw_version_older(const char *version, const char *reference);
