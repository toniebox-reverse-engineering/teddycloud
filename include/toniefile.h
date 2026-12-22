
#pragma once
#include <stdint.h>
#include "fs_ext.h"

#define OPUS_FRAME_SIZE_MS OPUS_FRAMESIZE_60_MS
#define OPUS_SAMPLING_RATE 48000
// #define OPUS_BIT_RATE 96000
#define OPUS_FRAME_SIZE OPUS_SAMPLING_RATE * 60 / 1000 /* samples: 60ms at 48kHz */
#define OPUS_CHANNELS 2
#define OPUS_PRE_SKIP 312 /* samples: delay of the encoder at 48kHz */
#define OPUS_PACKET_PAD 64
#define OPUS_PACKET_MINSIZE 64

#define TONIEFILE_FRAME_SIZE 4096
#define TONIEFILE_MAX_CHAPTERS 100
/* the box plays at most 99 tracks, toniefile_new_chapter() refuses the 100th */
#define TONIEFILE_MAX_TRACKS (TONIEFILE_MAX_CHAPTERS - 1)
/* sources one encode may take; joined sources share a track, so this may exceed TONIEFILE_MAX_TRACKS */
#define TONIEFILE_MAX_SOURCES 256
#define TONIEFILE_PAD_END 64

#define OGG_HEADER_LENGTH 27
/* max lacing values per ogg page (255), minus a safety margin for the packet
   that finally fills the block */
#define OGG_SEGMENTS_RESERVE 8
/*
    quint32 Signature;
    quint8 Version;
    quint8 Flags;
    quint64 GranulePosition;
    quint32 SerialNumber;
    quint32 SequenceNumber;
    quint32 Checksum;
    quint8 TotalSegments;
*/

#define TEDDY_BENCH_AUDIO_ID_DEDUCT 0x50000000
#define SPECIAL_AUDIO_ID_ONE 1

typedef struct toniefile_s toniefile_t;

typedef struct
{
    bool_t active;
    size_t current_source;
    error_t error;
    OsTaskId taskId;
    bool_t quit;
    bool_t stop_on_playback_stop;
    OsTaskParameters taskParams;
    void *ctx;
} stream_ctx_t;

typedef struct
{
    char *source;
    size_t skip_seconds;
    char *targetFile;
    bool_t append;
    bool_t sweep;
} ffmpeg_stream_ctx_t;

/* a track that starts inside a source: at this many samples (48 kHz, per channel) from its start */
typedef struct
{
    size_t source;
    uint64_t sample;
} toniefile_cut_t;

toniefile_t *toniefile_create(const char *fullPath, uint32_t audio_id, bool append, int32_t size);
error_t toniefile_close(toniefile_t *ctx);
error_t toniefile_encode(toniefile_t *ctx, int16_t *sample_buffer, size_t samples_available);
/* writes the audio that is still buffered, fills the last block with silence and ends it with an end of stream page:
   call it before toniefile_close when the source ended, otherwise the end of the audio is lost */
error_t toniefile_finish(toniefile_t *ctx);
/* whether the file of a stream ends with a whole block whose last page ends the stream; size gets the file's size */
bool toniefile_stream_ended(const char *fullPath, uint32_t *size);
error_t toniefile_write_header(toniefile_t *ctx);
error_t toniefile_new_chapter(toniefile_t *ctx);

bool toniefile_is_valid(const char *file_path);

FILE *ffmpeg_decode_audio_start(const char *input_source);
FILE *ffmpeg_decode_audio_start_skip(const char *input_source, size_t skip_seconds, size_t skip_bytes);
error_t ffmpeg_decode_audio_end(FILE *ffmpeg_pipe, error_t error);
error_t ffmpeg_decode_audio(FILE *ffmpeg_pipe, int16_t *buffer, size_t size, size_t *blocks_read);
/* join may be NULL; join[i] set means source i continues the track of source i - 1 instead of starting a new one.
   cuts may be NULL; they start a new track inside a source and are sorted by source, then by sample. A cut at or
   behind the end of its source starts no track. */
error_t ffmpeg_stream(char source[][PATH_LEN], size_t source_len, const bool_t *join, const toniefile_cut_t *cuts, size_t cuts_len, size_t *current_source, const char *target_taf, size_t skip_seconds, bool_t *active, bool_t *sweep, bool_t append, bool_t isStream);
error_t ffmpeg_convert(char source[][PATH_LEN], size_t source_len, const bool_t *join, const toniefile_cut_t *cuts, size_t cuts_len, size_t *current_source, const char *target_taf, size_t skip_seconds);
void ffmpeg_stream_task(void *param);
