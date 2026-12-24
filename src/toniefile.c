

#include <ctype.h>
#include "error_text.h"
#include <sys/types.h>
#include <time.h>
#include <stdbool.h>
#include <stdint.h>
#include <string.h>
#include <stdio.h>

#include "toniefile.h"
#include "handler.h"
#include "hash/sha1.h"
#include "error.h"
#include "path.h"
#include "fs_port.h"
#include "fs_ext.h"
#include "os_port.h"
#include "os_ext.h"
#include "debug.h"
#include "opus.h"
#include "ogg/ogg.h"
#include "server_helpers.h"
#include "version.h"
#include "proto/toniebox.pb.taf-header.pb-c.h"

struct toniefile_s
{
    const char *fullPath;
    FsFile *file;
    size_t file_pos;
    size_t audio_length;

    /* opus */
    OpusEncoder *enc;
    opus_int16 audio_frame[OPUS_CHANNELS * OPUS_FRAME_SIZE];
    int audio_frame_used;

    /* ogg */
    ogg_stream_state os;
    uint64_t ogg_granule_position;
    uint64_t ogg_packet_count;

    /* TAF */
    TonieboxAudioFileHeader taf;
    Sha1Context sha1;
    size_t taf_block_num;
};

static void toniefile_comment_add(uint8_t *buffer, size_t *length, const char *str)
{
    uint32_t value = strlen(str);
    osMemcpy(&buffer[*length], &value, sizeof(uint32_t));
    *length += sizeof(uint32_t);
    osStrcpy((char *)&buffer[*length], str);
    *length += strlen(str);
}

static size_t toniefile_header(uint8_t *buffer, size_t length, TonieboxAudioFileHeader *tafHeader)
{
    uint16_t proto_frame_size = TONIEFILE_FRAME_SIZE - 4;

    tafHeader->_fill.len = proto_frame_size;
    tafHeader->_fill.data = osAllocMem(tafHeader->_fill.len);
    osMemset(tafHeader->_fill.data, 0x00, tafHeader->_fill.len);

    size_t dataLength = toniebox_audio_file_header__get_packed_size(tafHeader);
    tafHeader->_fill.len = tafHeader->_fill.len + (proto_frame_size - dataLength);

    dataLength = toniebox_audio_file_header__get_packed_size(tafHeader);

    if (dataLength == proto_frame_size + 1)
    {
        tafHeader->_fill.len--;
    }
    size_t size = 0;

    if (dataLength != proto_frame_size && dataLength != proto_frame_size - 1)
    {
        TRACE_ERROR("TAF header size %" PRIuSIZE " not equal to frame size %" PRIu16 "\r\n", dataLength, proto_frame_size);
    }
    else if (dataLength > length)
    {
        TRACE_ERROR("TAF header size %" PRIuSIZE " bigger than buffer %" PRIu16 "\r\n", dataLength, proto_frame_size);
    }
    else
    {
        size = toniebox_audio_file_header__pack(tafHeader, buffer);
    }

    osFreeMem(tafHeader->_fill.data);

    return size;
}

toniefile_t *toniefile_create(const char *fullPath, uint32_t audio_id, bool append, int32_t size)
{
    int err;
    TonieboxAudioFileHeader *tafHeader = NULL;

    toniefile_t *ctx = osAllocMem(sizeof(toniefile_t));
    osMemset(ctx, 0x00, sizeof(toniefile_t));

    int32_t tonie_audio_size = TONIE_LENGTH_MAX;
    if (size > 0)
    {
        tonie_audio_size = size;
    }

    /* init TAF header */
    toniebox_audio_file_header__init(&ctx->taf);
    ctx->taf.audio_id = audio_id;
    ctx->taf.num_bytes = tonie_audio_size; // TONIE_LENGTH_MAX;
    ctx->taf.n_track_page_nums = 0;
    ctx->taf.track_page_nums = osAllocMem(sizeof(uint32_t) * TONIEFILE_MAX_CHAPTERS);
    sha1Init(&ctx->sha1);

    /* open file */
    ctx->fullPath = fullPath;
    if (!fsFileExists(fullPath))
    {
        append = false;
    }
    if (append)
    {
        ctx->file = fsOpenFileEx(fullPath, "r+");
        TRACE_INFO("Append to TAF: %s\n", fullPath);

        if (ctx->file != NULL)
        {
            char buffer[TONIEFILE_FRAME_SIZE];
            size_t read_length = 0;
            fsSeekFile(ctx->file, 4, SEEK_SET);
            fsReadFile(ctx->file, buffer, TONIEFILE_FRAME_SIZE - 4, &read_length);
            tafHeader = toniebox_audio_file_header__unpack(NULL, read_length, (uint8_t *)buffer);
            if (tafHeader == NULL)
            {
                TRACE_ERROR("Cannot parse existing TAF header, refusing to append: %s\n", fullPath);
                fsCloseFile(ctx->file);
                osFreeMem(ctx->taf.track_page_nums);
                osFreeMem(ctx);
                return NULL;
            }
            audio_id = tafHeader->audio_id;
            ctx->taf.audio_id = audio_id;
            /* tafHeader is still needed further down (ogg/page state) and freed there */
        }
    }
    else
    {
        ctx->file = fsOpenFile(fullPath, FS_FILE_MODE_WRITE | FS_FILE_MODE_CREATE | FS_FILE_MODE_TRUNC);
        TRACE_INFO("Create TAF: %s\n", fullPath);
    }

    if (ctx->file == NULL)
    {
        TRACE_ERROR("Cannot create / open file: %s\n", fullPath);
        fsCloseFile(ctx->file);
        osFreeMem(ctx->taf.track_page_nums);
        osFreeMem(ctx);
        return NULL;
    }
    toniefile_write_header(ctx);
    fsSeekFile(ctx->file, TONIEFILE_FRAME_SIZE, SEEK_SET);

    /* init OPUS */
    ctx->enc = opus_encoder_create(OPUS_SAMPLING_RATE, OPUS_CHANNELS, OPUS_APPLICATION_AUDIO, &err);
    if (err != OPUS_OK)
    {
        TRACE_ERROR("Cannot create opus encoder: %s\n", opus_strerror(err));
        fsCloseFile(ctx->file);
        osFreeMem(ctx->taf.track_page_nums);
        osFreeMem(ctx);
        return NULL;
    }

    opus_encoder_ctl(ctx->enc, OPUS_SET_BITRATE(get_settings()->encode.bitrate * 1000));
    opus_encoder_ctl(ctx->enc, OPUS_SET_VBR(1));
    opus_encoder_ctl(ctx->enc, OPUS_SET_EXPERT_FRAME_DURATION(OPUS_FRAME_SIZE_MS));

    /* init OGG */
    ogg_stream_init(&ctx->os, audio_id);

    // TODO: read header data to check if the same header channel / sampling rate is used
    unsigned char header_data[] = {
        'O', 'p', 'u', 's', 'H', 'e', 'a', 'd',                         // "OpusHead" string
        1,                                                              // Version
        OPUS_CHANNELS,                                                  // Channel count
        0x38, 0x01,                                                     // Pre-skip
        OPUS_SAMPLING_RATE & 0xFF, OPUS_SAMPLING_RATE >> 8, 0x00, 0x00, // Original sample rate; 0xFFFFFFF implies unknown
        0, 0,                                                           // Output gain
        0                                                               // Channel mapping family
    };

    unsigned char comment_data[0x1B4];

    size_t comment_data_pos = 0;
    osMemset(comment_data, '0', sizeof(comment_data));
    osStrcpy((char *)&comment_data[comment_data_pos], "OpusTags");
    comment_data_pos += 8;

    bool_t customTags = true;
    if (customTags)
    {
        toniefile_comment_add(comment_data, &comment_data_pos, "teddyCloud");

        int comments = 2;
        osMemcpy(&comment_data[comment_data_pos], &comments, sizeof(uint32_t));
        comment_data_pos += sizeof(uint32_t);

        char *version_str = custom_asprintf("version=%s", BUILD_FULL_NAME_LONG);
        toniefile_comment_add(comment_data, &comment_data_pos, version_str);
        osFreeMem(version_str);
    }
    else
    {
        int comments = 3;
        toniefile_comment_add(comment_data, &comment_data_pos, "libopus 1.2.1");
        osMemcpy(&comment_data[comment_data_pos], &comments, sizeof(uint32_t));
        comment_data_pos += sizeof(uint32_t);
        toniefile_comment_add(comment_data, &comment_data_pos, "encoder=opusenc from opus-tools 0.1.10");
        toniefile_comment_add(comment_data, &comment_data_pos, "encoder_options=--bitrate 64 --vbr --comp 10 --framesize 20");
    }

    /* add padding of first block */
    int remain = sizeof(comment_data) - comment_data_pos - 4;
    osMemcpy(&comment_data[comment_data_pos], &remain, sizeof(uint32_t));
    comment_data_pos += sizeof(uint32_t);
    osMemcpy(&comment_data[comment_data_pos], "pad=", 4);

    /* write packets */
    ogg_packet header_packet;
    ogg_packet comment_packet;

    header_packet.packet = header_data;
    header_packet.bytes = sizeof(header_data);
    header_packet.b_o_s = 1;
    header_packet.e_o_s = 0;
    header_packet.granulepos = 0;
    header_packet.packetno = ctx->ogg_packet_count++;

    comment_packet.packet = comment_data;
    comment_packet.bytes = sizeof(comment_data);
    comment_packet.b_o_s = 0;
    comment_packet.e_o_s = 0;
    comment_packet.granulepos = 0;
    comment_packet.packetno = ctx->ogg_packet_count++;

    ogg_stream_packetin(&ctx->os, &header_packet);
    ogg_stream_packetin(&ctx->os, &comment_packet);

    ctx->file_pos = 0;
    ogg_page og;
    if (!append)
    {
        while (ogg_stream_flush(&ctx->os, &og))
        {
            /* write the freshly padded block of frames*/
            if (fsWriteFile(ctx->file, og.header, og.header_len) != NO_ERROR)
            {
                return NULL;
            }
            /* write the freshly padded block of frames*/
            if (fsWriteFile(ctx->file, og.body, og.body_len) != NO_ERROR)
            {
                return NULL;
            }
            ctx->file_pos += og.header_len + og.body_len;
            ctx->audio_length += og.header_len + og.body_len;

            sha1Update(&ctx->sha1, og.header, og.header_len);
            sha1Update(&ctx->sha1, og.body, og.body_len);
        }
    }
    else
    {
        while (ogg_stream_flush(&ctx->os, &og))
        {
        }

        char buffer[TONIEFILE_FRAME_SIZE];
        ctx->file_pos = TONIEFILE_FRAME_SIZE;
        fsSeekFile(ctx->file, ctx->file_pos, SEEK_SET);
        size_t read_length = 0;
        while (true)
        {
            error_t error = fsReadFile(ctx->file, buffer, TONIEFILE_FRAME_SIZE, &read_length);
            if (error != NO_ERROR && error != ERROR_END_OF_FILE)
            {
                TRACE_ERROR("Cannot read file, error=%" PRIu16 "\n", error);
                break;
            }
            if (read_length == 0)
            {
                break;
            }
            ctx->file_pos += read_length;
            ctx->audio_length += read_length;
            sha1Update(&ctx->sha1, buffer, read_length);
        }

        size_t block_rest = (ctx->file_pos % TONIEFILE_FRAME_SIZE);
        if (block_rest != 0)
        {
            TRACE_WARNING("Seeking back paddings to block size %" PRIuSIZE "\r\n", block_rest);
        }
        ctx->file_pos -= block_rest;
        ctx->audio_length -= block_rest;
        fsSeekFile(ctx->file, ctx->file_pos, SEEK_SET);

        ctx->ogg_granule_position = tafHeader->ogg_granule_position;
        ctx->ogg_packet_count = tafHeader->ogg_packet_count;
        ctx->taf_block_num = tafHeader->taf_block_num;
        ctx->os.pageno = tafHeader->pageno;
        toniebox_audio_file_header__free_unpacked(tafHeader, NULL);
        // fsSeekFile(ctx->file, ctx->file_pos, SEEK_SET);
        //  TRACE_WARNING("Seek file to %" PRIuSIZE ", blockrest=%" PRIuSIZE "\r\n", ctx->file_pos, block_rest);
    }

    toniefile_new_chapter(ctx);
    return ctx;
}

error_t toniefile_write_header(toniefile_t *ctx)
{
    uint8_t buffer[TONIEFILE_FRAME_SIZE];
    uint8_t sha1[SHA1_DIGEST_SIZE];

    if (ctx->taf.sha1_hash.data == NULL)
    {
        // osMemset(sha1, 0xFF, sizeof(sha1));
        ctx->taf.sha1_hash.data = sha1;
        ctx->taf.sha1_hash.len = SHA1_DIGEST_SIZE;
    }

    ctx->taf.ogg_granule_position = ctx->ogg_granule_position;
    ctx->taf.ogg_packet_count = ctx->ogg_packet_count;
    ctx->taf.taf_block_num = ctx->taf_block_num;
    ctx->taf.pageno = ctx->os.pageno;
    ctx->taf.has_ogg_granule_position = true;
    ctx->taf.has_ogg_packet_count = true;
    ctx->taf.has_taf_block_num = true;
    ctx->taf.has_pageno = true;

    osMemset(buffer, 0x00, sizeof(buffer));
    uint32_t proto_size = (uint32_t)toniefile_header(buffer, sizeof(buffer), &ctx->taf);

    fsSeekFile(ctx->file, 0, SEEK_SET);
    uint8_t proto_be[4];
    proto_be[0] = proto_size >> 24;
    proto_be[1] = proto_size >> 16;
    proto_be[2] = proto_size >> 8;
    proto_be[3] = proto_size;
    if (fsWriteFile(ctx->file, proto_be, sizeof(proto_be)) != NO_ERROR)
    {
        return ERROR_WRITE_FAILED;
    }

    fsSeekFile(ctx->file, 4, SEEK_SET);
    if (fsWriteFile(ctx->file, buffer, proto_size) != NO_ERROR)
    {
        return ERROR_WRITE_FAILED;
    }
    return NO_ERROR;
}

error_t toniefile_close(toniefile_t *ctx)
{
    ctx->taf.sha1_hash.data = osAllocMem(SHA1_DIGEST_SIZE);
    ctx->taf.sha1_hash.len = SHA1_DIGEST_SIZE;
    ctx->taf.num_bytes = ctx->audio_length;
    sha1Final(&ctx->sha1, ctx->taf.sha1_hash.data);

    /* A track that started in the block that was still being filled has no audio in the file: the block
       is not written. Such a start points behind the end and makes the positions of all tracks unreadable. */
    while (ctx->taf.n_track_page_nums > 1 && ctx->taf.track_page_nums[ctx->taf.n_track_page_nums - 1] >= ctx->taf_block_num)
    {
        TRACE_WARNING("The last track has no audio in the file, it is left out\r\n");
        ctx->taf.n_track_page_nums--;
    }

    error_t error = toniefile_write_header(ctx);

    fsCloseFile(ctx->file);

    if (!isValidTaf(ctx->fullPath, true))
    {
        TRACE_ERROR("SHA1 not valid or length different for TAF %s. File may be corrupted!\r\n", ctx->fullPath);
    }

    osFreeMem(ctx->taf.sha1_hash.data);
    osFreeMem(ctx->taf.track_page_nums);
    opus_encoder_destroy(ctx->enc);
    ogg_stream_clear(&ctx->os);

    osFreeMem(ctx);

    return error;
}

static void toniefile_samples_copy(opus_int16 *dst, int *dst_used, opus_int16 *src, int *src_used, int samples)
{
    osMemcpy(&dst[*dst_used * OPUS_CHANNELS], &src[*src_used * OPUS_CHANNELS], samples * sizeof(uint16_t) * OPUS_CHANNELS);
    *dst_used += samples;
    *src_used += samples;
}

error_t toniefile_new_chapter(toniefile_t *ctx)
{
    if (ctx->taf.n_track_page_nums >= TONIEFILE_MAX_CHAPTERS - 1)
    {
        return ERROR_FAILURE;
    }
    /* A track starts at a block. Two in the same block would leave the first one without audio, and a
       second track in the very first block cannot be found in the file at all. So the audio continues
       the track that started in this block. */
    if (ctx->taf.n_track_page_nums > 0 && ctx->taf.track_page_nums[ctx->taf.n_track_page_nums - 1] == ctx->taf_block_num)
    {
        TRACE_WARNING("A track already starts in block 0x%08" PRIX32 ", no second one\r\n", (uint32_t)ctx->taf_block_num);
        return NO_ERROR;
    }
    ctx->taf.track_page_nums[ctx->taf.n_track_page_nums++] = ctx->taf_block_num;
    TRACE_INFO("new chapter at 0x%08" PRIX32 "\r\n", (uint32_t)ctx->taf_block_num);

    return NO_ERROR;
}

error_t toniefile_encode(toniefile_t *ctx, int16_t *sample_buffer, size_t samples_available)
{
    int samples_processed = 0;
    uint8_t output_frame[TONIEFILE_FRAME_SIZE];

    // TRACE_INFO("samples_available: %" PRIuSIZE "\n", samples_available);
    while (samples_processed < samples_available)
    {
        /* get the maximum copyable number of samples */
        size_t samples = OPUS_FRAME_SIZE - ctx->audio_frame_used;
        size_t samples_remaining = samples_available - samples_processed;
        if (samples > samples_remaining)
        {
            samples = samples_remaining;
        }
        // TRACE_INFO("  samples: %lu (%u/%" PRIuSIZE ")\n", samples, samples_processed, samples_available);

        toniefile_samples_copy(ctx->audio_frame, &ctx->audio_frame_used, sample_buffer, &samples_processed, samples);

        /* buffer full? */
        if (ctx->audio_frame_used >= OPUS_FRAME_SIZE)
        {
            int page_used = (ctx->file_pos % TONIEFILE_FRAME_SIZE) + OGG_HEADER_LENGTH + ctx->os.lacing_fill - ctx->os.lacing_returned + ctx->os.body_fill - ctx->os.body_returned;
            int page_remain = TONIEFILE_FRAME_SIZE - page_used;

            int frame_payload = (page_remain / 256) * 255 + (page_remain % 256) - 1;
            int reconstructed = (frame_payload / 255) + 1 + frame_payload;

            /* when due to segment sizes we would end up with a 1 byte gap, make sure that the next run will have at least 64 byte.
             * reason why this could happen is that "adding one byte" would require one segment more and thus occupies two byte more.
             * if this would happen, just reduce the calculated free space such that there is room for another segment.
             */
            bool frame_payload_minified = false;
            if (page_remain != reconstructed && frame_payload > OPUS_PACKET_MINSIZE)
            {
                frame_payload -= OPUS_PACKET_MINSIZE;
                frame_payload_minified = true;
            }
            if (frame_payload < OPUS_PACKET_MINSIZE - 1)
            {
                TRACE_ERROR("Not enough space in this block, mini=%X, frame_payload=%i, page_remain=%i, reconstructed=%i\r\n", frame_payload_minified, frame_payload, page_remain, reconstructed);
                return ERROR_FAILURE;
            }

            int frame_len = opus_encode(ctx->enc, ctx->audio_frame, OPUS_FRAME_SIZE, output_frame, frame_payload);
            // TRACE_INFO("opus_encode: %d/%d\r\n", frame_len, frame_payload);

            if (frame_len <= 0)
            {
                TRACE_ERROR("Cannot encode: %s\r\n", opus_strerror(frame_len));
                return ERROR_FAILURE;
            }

            /* An ogg page can hold at most 255 lacing values (segments) and every
               packet consumes at least one of them. Very small packets - which
               opus produces for silence or very quiet passages - would therefore
               run out of segments long before the 4096 byte block is filled.
               libogg then splits the page, the extra page header shifts the write
               position and the block alignment check below fails, aborting the
               whole (web radio) stream. Make sure every packet is big enough that
               the remaining space can still be filled with the remaining segments. */
            int segments_left = 255 - (int)ctx->os.lacing_fill - OGG_SEGMENTS_RESERVE;
            if (segments_left < 1)
            {
                segments_left = 1;
            }
            int min_payload = (page_remain + segments_left - 1) / segments_left;
            if (min_payload > frame_payload)
            {
                min_payload = frame_payload;
            }
            if (frame_len < min_payload)
            {
                int ret = opus_packet_pad(output_frame, frame_len, min_payload);
                if (ret < 0)
                {
                    TRACE_ERROR("Cannot pad: %s\r\n", opus_strerror(ret));
                    return ERROR_FAILURE;
                }
                frame_len = min_payload;
            }

            /* we did not exactly hit the destination size and are close to block size. pad packet */
            if (frame_payload - frame_len < OPUS_PACKET_PAD)
            {
                int target_length = frame_payload;

                int ret = opus_packet_pad(output_frame, frame_len, target_length);
                // TRACE_INFO("opus_packet_pad: %d -> %d\r\n", frame_len, target_length);
                if (ret < 0)
                {
                    TRACE_ERROR("Cannot pad: %s\r\n", opus_strerror(ret));
                    return ERROR_FAILURE;
                }
                frame_len = target_length;
            }

            /* we have to retrieve the actually encoded samples in this frame */
            int frames = opus_packet_get_samples_per_frame(output_frame, OPUS_SAMPLING_RATE) * opus_packet_get_nb_frames(output_frame, frame_len);
            if (frames != OPUS_FRAME_SIZE)
            {
                TRACE_ERROR("frame count unexpected: %d instead of %d\r\n", frames, OPUS_FRAME_SIZE);
            }
            ctx->ogg_granule_position += frames;

            /* now fill output page */
            ogg_packet op;
            op.packet = output_frame;
            op.bytes = frame_len;
            op.b_o_s = 0;
            op.e_o_s = 0;
            op.granulepos = ctx->ogg_granule_position;
            op.packetno = ctx->ogg_packet_count;

            ctx->ogg_packet_count++;

            ogg_stream_packetin(&ctx->os, &op);

            page_used = (ctx->file_pos % TONIEFILE_FRAME_SIZE) + OGG_HEADER_LENGTH + ctx->os.lacing_fill + ctx->os.body_fill;
            page_remain = TONIEFILE_FRAME_SIZE - page_used;

            // TRACE_INFO("(%" PRIuSIZE " MOD 4096) + 27 + %li + %li;\r\n", ctx->file_pos, ctx->os.lacing_fill, ctx->os.body_fill)

            if (page_remain < TONIEFILE_PAD_END)
            {
                if (page_remain)
                {
                    TRACE_INFO("unexpected small padding at %" PRIu64 " (%" PRIu64 " s)\r\n", ctx->ogg_granule_position, ctx->ogg_granule_position / OPUS_FRAME_SIZE * 60 / 1000);
                    return ERROR_FAILURE;
                }

                ogg_page og;
                while (ogg_stream_flush(&ctx->os, &og))
                {
                    if (fsWriteFile(ctx->file, og.header, og.header_len) != NO_ERROR)
                    {
                        return ERROR_FAILURE;
                    }
                    if (fsWriteFile(ctx->file, og.body, og.body_len) != NO_ERROR)
                    {
                        return ERROR_FAILURE;
                    }
                    size_t prev = ctx->file_pos;
                    ctx->file_pos += og.header_len + og.body_len;
                    ctx->audio_length += og.header_len + og.body_len;
                    // TRACE_INFO("Header_len %" PRIuSIZE " Body_len %" PRIuSIZE " prev %" PRIuSIZE " File_pos %" PRIuSIZE "\r\n", og.header_len, og.body_len, prev, ctx->file_pos);

                    sha1Update(&ctx->sha1, og.header, og.header_len);
                    sha1Update(&ctx->sha1, og.body, og.body_len);

                    if ((prev / TONIEFILE_FRAME_SIZE) != (ctx->file_pos / TONIEFILE_FRAME_SIZE))
                    {
                        ctx->taf_block_num++;
                        if (ctx->file_pos % TONIEFILE_FRAME_SIZE)
                        {
                            TRACE_ERROR("Block alignment mismatch 0x%08" PRIX32 "\r\n", (uint32_t)ctx->file_pos);
                            return ERROR_FAILURE;
                        }
                    }
                }
            }
            /* fill again */
            ctx->audio_frame_used = 0;
        }
    }

    return NO_ERROR;
}

bool toniefile_is_valid(const char *file_path)
{
    bool is_valid = false;

    tonie_info_t *tonieInfo;
    tonieInfo = getTonieInfo(file_path, false, get_settings());
    is_valid = tonieInfo->valid;
    freeTonieInfo(tonieInfo);

    return is_valid;
}

// Function to decode audio from FFmpeg's standard output
FILE *ffmpeg_decode_audio_start(const char *input_source)
{
    return ffmpeg_decode_audio_start_skip(input_source, 0, 0);
}

FILE *ffmpeg_decode_audio_start_skip(const char *input_source, size_t skip_seconds, size_t skip_bytes)
{
#ifdef FFMPEG_DECODING
    TRACE_INFO("Start ffmpeg for decoding...\r\n");

    // Construct the FFmpeg command based on the input source
    char ffmpeg_command[1024]; // Adjust the buffer size as needed

    /* input_source is attacker-controllable (content source URL/path), so it
       must be shell-quoted - never interpolated raw into the command line. */
    char quoted_source[sizeof(ffmpeg_command)];
    if (!osShellQuote(quoted_source, sizeof(quoted_source), input_source))
    {
        TRACE_ERROR("ffmpeg source cannot be passed to the shell: %s\r\n", input_source);
        return NULL;
    }

    int written;
    if (skip_bytes == 0)
    {
        written = snprintf(ffmpeg_command, sizeof(ffmpeg_command), "ffmpeg -i %s -f s16le -acodec pcm_s16le -ar 48000 -ac 2 -ss %" PRIuSIZE " -", quoted_source, skip_seconds);
    }
    else
    {
        written = snprintf(ffmpeg_command, sizeof(ffmpeg_command), "tail -c +%" PRIuSIZE " %s | ffmpeg -i - -f s16le -acodec pcm_s16le -ar 48000 -ac 2 -ss %" PRIuSIZE " -", skip_bytes + 1, quoted_source, skip_seconds);
    }

    /* bail out on truncation so a partially built (and potentially
       quote-unbalanced) command is never executed */
    if (written < 0 || (size_t)written >= sizeof(ffmpeg_command))
    {
        TRACE_ERROR("ffmpeg command too long for source\r\n");
        return NULL;
    }

    TRACE_INFO("FFmpeg command: %s\r\n", ffmpeg_command);

    FILE *ffmpeg_pipe = NULL;

    // Open a pipe to execute the FFmpeg command
    ffmpeg_pipe = osPopen(ffmpeg_command, "r");
    if (ffmpeg_pipe == NULL)
    {
        TRACE_ERROR("Could not open FFmpeg pipe\n");
        return ffmpeg_pipe;
    }
    return ffmpeg_pipe;
#else
    return NULL;
#endif
}

/* A plain number of seconds like 12.345000 at the start of a line, as samples. Digits only, not strtod:
   that follows the locale and takes more than a plain number. */
static bool_t ffmpeg_parse_seconds(const char *p, uint64_t *sample)
{
    uint64_t seconds = 0;
    uint64_t micros = 0;
    size_t digits = 0;
    for (; isdigit((unsigned char)*p) && digits < 9; p++, digits++)
    {
        seconds = seconds * 10 + (uint64_t)(*p - '0');
    }
    if (digits == 0 || isdigit((unsigned char)*p))
    {
        return false;
    }
    if (*p == '.')
    {
        p++;
        uint64_t scale = 100000;
        for (; isdigit((unsigned char)*p); p++)
        {
            micros += (uint64_t)(*p - '0') * scale;
            scale /= 10;
        }
    }
    if (*p != '\0' && *p != '\r' && *p != '\n')
    {
        return false;
    }
    *sample = seconds * OPUS_SAMPLING_RATE + micros * OPUS_SAMPLING_RATE / 1000000;
    return true;
}

/* The sample count at the end of the last ogg page that starts in a block of a TAF. A block starts with a page. */
static bool_t toniefile_block_end_granule(FsFile *file, uint32_t block, uint64_t *granule)
{
    uint8_t buffer[TONIEFILE_FRAME_SIZE];
    size_t length = 0;
    /* fsSeekFile takes an int */
    if (block >= INT32_MAX / TONIEFILE_FRAME_SIZE - 1)
    {
        return false;
    }
    if (fsSeekFile(file, TONIEFILE_FRAME_SIZE + TONIEFILE_FRAME_SIZE * (int_t)block, SEEK_SET) != NO_ERROR || fsReadFile(file, buffer, sizeof(buffer), &length) != NO_ERROR)
    {
        return false;
    }
    bool_t found = false;
    size_t pos = 0;
    while (pos + OGG_HEADER_LENGTH <= length && osMemcmp(&buffer[pos], "OggS", 4) == 0)
    {
        size_t segments = buffer[pos + 26];
        if (pos + OGG_HEADER_LENGTH + segments > length)
        {
            break;
        }
        size_t body = 0;
        for (size_t i = 0; i < segments; i++)
        {
            body += buffer[pos + OGG_HEADER_LENGTH + i];
        }
        uint64_t value = 0;
        for (size_t i = 0; i < 8; i++)
        {
            value |= (uint64_t)buffer[pos + 6 + i] << (8 * i);
        }
        /* all bits set: no packet ends on this page */
        if (value != UINT64_MAX)
        {
            *granule = value;
            found = true;
        }
        pos += OGG_HEADER_LENGTH + segments + body;
    }
    return found;
}

/* The starts of the tracks of a TAF as samples of its decoded audio, see ffmpeg_read_chapters */
static error_t toniefile_read_tracks(const char *input_source, uint64_t *samples, size_t max, size_t *count)
{
    /* the header of this very file: getTonieInfo may follow a content json to another one */
    FsFile *file = fsOpenFile(input_source, FS_FILE_MODE_READ);
    if (file == NULL)
    {
        return ERROR_FILE_OPENING_FAILED;
    }
    TonieboxAudioFileHeader *tafHeader = readTafHeader(file, input_source);
    error_t error = (tafHeader == NULL) ? ERROR_INVALID_FILE : NO_ERROR;
    /* the first track listed is the start of the file, whatever its block */
    for (size_t i = 1; error == NO_ERROR && i < tafHeader->n_track_page_nums; i++)
    {
        uint32_t block = tafHeader->track_page_nums[i];
        if (block == 0)
        {
            continue;
        }
        /* A track starts where the block before it ends. The decoder leaves out the few samples the Opus
           header tells it to skip, so this is that little behind the start: the encoder is then past the
           block it has to end, not just short of it, and a TAF keeps its track starts when encoded again. */
        uint64_t granule = 0;
        if (!toniefile_block_end_granule(file, block - 1, &granule))
        {
            TRACE_ERROR("Track %" PRIuSIZE " of %s starts at block %" PRIu32 ", which cannot be read\r\n", i, input_source, block);
            error = ERROR_INVALID_FILE;
            break;
        }
        if (granule == 0)
        {
            continue;
        }
        if (*count < max)
        {
            samples[*count] = granule;
        }
        (*count)++;
    }
    if (tafHeader != NULL)
    {
        toniebox_audio_file_header__free_unpacked(tafHeader, NULL);
    }
    fsCloseFile(file);
    if (error != NO_ERROR)
    {
        *count = 0;
        return error;
    }
    TRACE_INFO("%" PRIuSIZE " tracks start inside %s\r\n", *count, input_source);
    return NO_ERROR;
}

error_t ffmpeg_read_chapters(const char *input_source, uint64_t *samples, size_t max, size_t *count)
{
    *count = 0;
    if (toniefile_is_valid(input_source))
    {
        /* ffprobe cannot read a TAF, and its chapters are its tracks */
        return toniefile_read_tracks(input_source, samples, max, count);
    }
#ifdef FFMPEG_DECODING
    char command[1024];
    char quoted_source[sizeof(command)];
    if (!osShellQuote(quoted_source, sizeof(quoted_source), input_source))
    {
        TRACE_ERROR("ffprobe source cannot be passed to the shell: %s\r\n", input_source);
        return ERROR_INVALID_PARAMETER;
    }
    /* One line for each chapter with its start in seconds, like 12.345000. The starts are taken as they
       are: in an MP3 or M4B they match the decoded audio. A file whose audio begins later than its other
       streams, like a video, would need the start of the audio taken off. */
    int written = snprintf(command, sizeof(command), "ffprobe -v error -show_entries chapter=start_time -of csv=p=0 -i %s", quoted_source);
    if (written < 0 || (size_t)written >= sizeof(command))
    {
        TRACE_ERROR("ffprobe command too long for source\r\n");
        return ERROR_INVALID_PARAMETER;
    }
    TRACE_INFO("ffprobe command: %s\r\n", command);

    FILE *pipe = osPopen(command, "r");
    if (pipe == NULL)
    {
        TRACE_ERROR("Could not open ffprobe pipe\r\n");
        return ERROR_ABORTED;
    }
    char line[128];
    bool_t first = true;
    while (fgets(line, sizeof(line), pipe) != NULL)
    {
        uint64_t sample;
        if (!ffmpeg_parse_seconds(line, &sample))
        {
            first = false;
            continue;
        }
        /* A chapter at the very start is the track the source starts anyway. So is the first chapter
           when it begins a moment later, as some tools write it: it would only count as a track more. */
        bool_t is_start = sample == 0 || (first && sample < OPUS_SAMPLING_RATE / 2);
        first = false;
        if (is_start)
        {
            continue;
        }
        if (*count < max)
        {
            samples[*count] = sample;
        }
        (*count)++;
    }
    int error_code = osPclose(pipe);
    if (error_code != 0)
    {
        TRACE_ERROR("ffprobe ended with code=%i for %s\r\n", error_code, input_source);
        *count = 0;
        return ERROR_ABORTED;
    }
    TRACE_INFO("%" PRIuSIZE " chapters start inside %s\r\n", *count, input_source);
    return NO_ERROR;
#else
    return ERROR_NOT_IMPLEMENTED;
#endif
}

error_t ffmpeg_decode_audio_end(FILE *ffmpeg_pipe, error_t error)
{
#ifdef FFMPEG_DECODING
    if (ffmpeg_pipe == NULL)
        return ERROR_ABORTED;
    /*
    char line[1024]; // Adjust the buffer size as needed
    if (error == NO_ERROR)
    {
        TRACE_INFO("%s", "");
    }
    else
    {
        TRACE_ERROR("%s", "");
    }
    while (fgets(line, sizeof(line), ffmpeg_pipe) != NULL)
    {
        if (error == NO_ERROR)
        {
            TRACE_INFO_RESUME("%s", (const char *)line);
        }
        else
        {
            TRACE_ERROR_RESUME("%s", (const char *)line);
        }
    }
    if (error == NO_ERROR)
    {
        TRACE_INFO_RESUME("%s", "\r\n");
    }
    else
    {
        TRACE_ERROR_RESUME("%s", "\r\n");
    }*/
    // Close the FFmpeg pipe
    int error_code = osPclose(ffmpeg_pipe);

    TRACE_INFO("Stopped ffmpeg with code=%i...\r\n", error_code);
    if (error_code == 0)
        return NO_ERROR;
    return ERROR_ABORTED;
#else
    return ERROR_NOT_IMPLEMENTED;
#endif
}

error_t ffmpeg_decode_audio(FILE *ffmpeg_pipe, int16_t *buffer, size_t size, size_t *blocks_read)
{
    if (ffmpeg_pipe == NULL)
        return ERROR_ABORTED;

    *blocks_read = 0;
    size_t chunk_size = 4096; // Adjust the chunk size as needed
    // Read and process audio data from the FFmpeg pipe
    while (*blocks_read < size)
    {
        // Determine how many samples to read in the current iteration
        size_t remaining_samples = size - *blocks_read;
        size_t samples_to_read = (remaining_samples < chunk_size) ? remaining_samples : chunk_size;

        // Read a chunk of audio data from the pipe
        size_t read = fread(&buffer[*blocks_read], sizeof(int16_t), samples_to_read, ffmpeg_pipe);

        if (read == 0)
        {
            if (*blocks_read > 0)
            {
                return NO_ERROR;
            }
            else
            {
                return ERROR_END_OF_STREAM; // End of audio data
            }
        }
        *blocks_read += read;
    }
    return NO_ERROR;
}

/* Encodes the samples of a buffer and starts a new track where a cut of this source lies. A cut only
   starts its track once audio follows it, so one at the very end of a source leaves no empty track. */
static error_t toniefile_encode_cuts(toniefile_t *taf, int16_t *buffer, size_t frames, const toniefile_cut_t *cuts, size_t cuts_len, size_t *next_cut, size_t source, uint64_t *source_frames)
{
    error_t error = NO_ERROR;
    while (frames > 0 && error == NO_ERROR)
    {
        size_t count = frames;
        if (*next_cut < cuts_len && cuts[*next_cut].source == source)
        {
            if (cuts[*next_cut].sample <= *source_frames)
            {
                if (toniefile_new_chapter(taf) != NO_ERROR)
                {
                    TRACE_WARNING("More than %d tracks, a split continues the last track\r\n", TONIEFILE_MAX_TRACKS);
                }
                (*next_cut)++;
                continue;
            }
            uint64_t until_cut = cuts[*next_cut].sample - *source_frames;
            if (until_cut < count)
            {
                count = (size_t)until_cut;
            }
        }
        error = toniefile_encode(taf, buffer, count);
        buffer += count * OPUS_CHANNELS;
        frames -= count;
        *source_frames += count;
    }
    return error;
}

/* the cuts of the sources before this one are done with, whether they were reached or not */
static void toniefile_skip_cuts(const toniefile_cut_t *cuts, size_t cuts_len, size_t *next_cut, size_t source)
{
    while (*next_cut < cuts_len && cuts[*next_cut].source < source)
    {
        TRACE_WARNING("Source %" PRIuSIZE " ended before its split at sample %" PRIu64 ", no track starts there\r\n", cuts[*next_cut].source, cuts[*next_cut].sample);
        (*next_cut)++;
    }
}

error_t ffmpeg_convert(char source[][PATH_LEN], size_t source_len, const bool_t *join, const toniefile_cut_t *cuts, size_t cuts_len, size_t *current_source, const char *target_taf, size_t skip_seconds)
{
    bool_t active = true;
    bool_t sweep = false;
    return ffmpeg_stream(source, source_len, join, cuts, cuts_len, current_source, target_taf, skip_seconds, &active, &sweep, false, false);
}

error_t ffmpeg_stream(char source[][PATH_LEN], size_t source_len, const bool_t *join, const toniefile_cut_t *cuts, size_t cuts_len, size_t *current_source, const char *target_taf, size_t skip_seconds, bool_t *active, bool_t *sweep, bool_t append, bool_t isStream)
{
    TRACE_INFO("Encode %" PRIuSIZE " sources: \r\n", source_len);
    for (size_t i = 0; i < source_len; i++)
    {
        TRACE_INFO(" %s%s\r\n", source[i], (join != NULL && i > 0 && join[i]) ? " (joined)" : "");
    }
    TRACE_INFO("as TAF to %s\r\n", target_taf);
    if (skip_seconds > 0)
    {
        TRACE_INFO(" and skip %" PRIuSIZE " seconds\r\n", skip_seconds);
    }

    FILE *ffmpeg_pipe = NULL;
    error_t error = NO_ERROR;
    size_t cs;
    if (current_source == NULL)
    {
        current_source = &cs;
    }
    *current_source = 0;

    size_t skip_bytes = 0;
    if (toniefile_is_valid(source[*current_source]))
    {
        skip_bytes = 0x1000;
        TRACE_INFO(" detected TAF file, skipping %" PRIuSIZE " bytes\r\n", skip_bytes);
    }

    ffmpeg_pipe = ffmpeg_decode_audio_start_skip(source[*current_source], skip_seconds, skip_bytes);
    if (ffmpeg_pipe == NULL)
    {
        return ERROR_ABORTED;
    }

    int32_t size = 0;
    if (isStream)
    {
        size = get_settings()->encode.stream_max_size - TONIE_HEADER_LENGTH;
    }
    toniefile_t *taf = toniefile_create(target_taf, time(NULL) - TEDDY_BENCH_AUDIO_ID_DEDUCT, append, size);
    if (!taf)
    {
        TRACE_ERROR("toniefile_create() failed, aborting\r\n");
        ffmpeg_decode_audio_end(ffmpeg_pipe, error);
        return ERROR_ABORTED;
    }

    int16_t sample_buffer[2 * 4096];
    size_t samples = sizeof(sample_buffer) / sizeof(uint16_t);
    size_t blocks_read = 0;
    size_t next_cut = 0;
    uint64_t source_frames = 0;
    if (cuts == NULL)
    {
        cuts_len = 0;
    }

    *active = true;
    while (*active)
    {
        error = ffmpeg_decode_audio(ffmpeg_pipe, sample_buffer, samples, &blocks_read);
        if (error != NO_ERROR && error != ERROR_END_OF_STREAM)
        {
            TRACE_ERROR("Could not decode sample error=%s read=%" PRIuSIZE "\r\n", error2text(error), blocks_read);
            break;
        }
        else if (error == ERROR_END_OF_STREAM)
        {
            error = NO_ERROR;
            (*current_source)++;
            if (*current_source < source_len)
            {
                error = ffmpeg_decode_audio_end(ffmpeg_pipe, error);
                ffmpeg_pipe = NULL;
                if (error != NO_ERROR)
                {
                    TRACE_ERROR("Could not close FFmpeg pipe error=%s\r\n", error2text(error));
                    break;
                }
                TRACE_INFO("Decode next source: %s\r\n", source[*current_source]);
                source_frames = 0;
                toniefile_skip_cuts(cuts, cuts_len, &next_cut, *current_source);
                skip_bytes = 0;
                if (toniefile_is_valid(source[*current_source]))
                {
                    skip_bytes = 0x1000;
                    TRACE_INFO(" detected TAF file, skipping %" PRIuSIZE " bytes\r\n", skip_bytes);
                }
                ffmpeg_pipe = ffmpeg_decode_audio_start_skip(source[*current_source], skip_seconds, skip_bytes);
                if (ffmpeg_pipe == NULL)
                {
                    error = ERROR_ABORTED;
                    break;
                }
                if (join == NULL || !join[*current_source])
                {
                    if (toniefile_new_chapter(taf) != NO_ERROR)
                    {
                        /* callers check the track count up front where they can, so keep
                           encoding into the last track like before, but say so */
                        TRACE_WARNING("More than %d tracks, %s continues the last track\r\n", TONIEFILE_MAX_TRACKS, source[*current_source]);
                    }
                }
                continue;
            }
            else
            {
                toniefile_skip_cuts(cuts, cuts_len, &next_cut, *current_source);
                TRACE_INFO("Encoded all sources\r\n");
            }
            break;
        }
        if (*sweep == false)
        {
            error = toniefile_encode_cuts(taf, sample_buffer, blocks_read / OPUS_CHANNELS, cuts, cuts_len, &next_cut, *current_source, &source_frames);
        }
        if (error != NO_ERROR && error != ERROR_END_OF_STREAM)
        {
            TRACE_ERROR("Could not encode toniesample error=%s\r\n", error2text(error));
            break;
        }
    }
    if (!(*active))
    {
        TRACE_INFO("Encoding aborted, active flag set to false\r\n");
    }
    else
    {
        *active = false;
    }

    if (error == ERROR_END_OF_STREAM)
    {
        error = NO_ERROR;
    }

    if (error == NO_ERROR)
    {
        error = ffmpeg_decode_audio_end(ffmpeg_pipe, error);
        if (error != NO_ERROR)
        {
            TRACE_ERROR("Could not close FFmpeg pipe error=%s\r\n", error2text(error));
        }
    }
    else
    {
        ffmpeg_decode_audio_end(ffmpeg_pipe, error);
    }
    toniefile_close(taf);

    if (error == NO_ERROR)
    {
        TRACE_INFO("TAF encoding successful\r\n");
    }
    else if (isStream)
    {
        TRACE_INFO("TAF encoding stopped (streaming)\r\n");
    }
    else
    {
        TRACE_ERROR("TAF encoding failed, deleting TAF\r\n");
        fsDeleteFile(target_taf);
    }

    return error;
}

void ffmpeg_stream_task(void *param)
{
    stream_ctx_t *stream_ctx = (stream_ctx_t *)param;
    ffmpeg_stream_ctx_t *ffmpeg_ctx = (ffmpeg_stream_ctx_t *)stream_ctx->ctx;

    /* Heap-allocate the (~400 KB) source array instead of putting it on the task
       stack. osCreateTask's requested stackSize is not honored by the pthread
       backend, so on small default thread stacks (notably musl/Alpine, ~128 KB)
       this stack array overflowed and crashed the stream task. See issue #160. */
    char (*source)[PATH_LEN] = osAllocMem(sizeof(char[99][PATH_LEN]));
    if (source == NULL)
    {
        TRACE_ERROR("ffmpeg_stream_task: failed to allocate source buffer\r\n");
        stream_ctx->error = ERROR_OUT_OF_MEMORY;
        stream_ctx->quit = true;
        osDeleteTask((OsTaskId)OS_SELF_TASK_ID);
        return;
    }
    strncpy(source[0], ffmpeg_ctx->source, PATH_LEN - 1);
    source[0][PATH_LEN - 1] = '\0';
    stream_ctx->error = ffmpeg_stream(source, 1, NULL, NULL, 0, &stream_ctx->current_source, ffmpeg_ctx->targetFile, ffmpeg_ctx->skip_seconds, &stream_ctx->active, &ffmpeg_ctx->sweep, ffmpeg_ctx->append, true);
    osFreeMem(source);
    stream_ctx->quit = true;
    osDeleteTask((OsTaskId) OS_SELF_TASK_ID);
}
