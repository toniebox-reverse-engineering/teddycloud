#include <stdbool.h>
#include <string.h>

#include "ogg/ogg.h"

#include "debug.h"
#include "fs_ext.h"
#include "ogg_track.h"

#define TAF_BLOCK_SIZE 4096u          /* a TAF block starts with an Ogg page, and no page crosses its end */
#define TAF_AUDIO_START TAF_BLOCK_SIZE /* the first block is the TAF header */
#define OGG_HEADERS_SIZE 512u         /* the OpusHead and the OpusTags page */

#define OGG_PAGE_HEADER_SIZE 27u
#define OGG_FLAG_EOS 0x04

/* Reads the page at offset. False if there is no complete page before end. */
static bool read_page(FILE *src, uint32_t offset, uint32_t end, uint8_t *buffer, ogg_page *page)
{
    size_t available = end - offset;
    if (available > TAF_BLOCK_SIZE)
    {
        available = TAF_BLOCK_SIZE;
    }
    if (fseek(src, (long)offset, SEEK_SET) != 0)
    {
        return false;
    }
    available = fread(buffer, 1, available, src);
    if (available < OGG_PAGE_HEADER_SIZE || memcmp(buffer, "OggS", 4) != 0)
    {
        return false;
    }

    size_t segments = buffer[26];
    size_t header_len = OGG_PAGE_HEADER_SIZE + segments;
    size_t body_len = 0;
    if (header_len > available)
    {
        return false;
    }
    for (size_t i = 0; i < segments; i++)
    {
        body_len += buffer[OGG_PAGE_HEADER_SIZE + i];
    }
    if (header_len + body_len > available)
    {
        return false;
    }

    page->header = buffer;
    page->header_len = (long)header_len;
    page->body = &buffer[header_len];
    page->body_len = (long)body_len;
    return true;
}

static void write_le(uint8_t *dst, uint64_t value, size_t bytes)
{
    for (size_t i = 0; i < bytes; i++)
    {
        dst[i] = (uint8_t)(value >> (8 * i));
    }
}

/* The position the audio before start ends at, 0 if there is none. */
static ogg_int64_t position_before(FILE *src, uint32_t start)
{
    uint8_t buffer[TAF_BLOCK_SIZE];
    ogg_page page;
    ogg_int64_t position = 0;

    if (start < TAF_AUDIO_START + TAF_BLOCK_SIZE)
    {
        return 0;
    }
    for (uint32_t offset = start - TAF_BLOCK_SIZE; offset < start && read_page(src, offset, start, buffer, &page);
         offset += (uint32_t)(page.header_len + page.body_len))
    {
        /* -1: no packet ends on this page */
        if (ogg_page_granulepos(&page) >= 0)
        {
            position = ogg_page_granulepos(&page);
        }
    }
    return position;
}

/* Copies the pages [offset, end) and numbers them from *pageno on. The last page ends the stream if last is set. */
static error_t copy_pages(FILE *src, uint32_t offset, uint32_t end, ogg_int64_t position, uint32_t *pageno, bool last, FILE *dst)
{
    uint8_t buffer[TAF_BLOCK_SIZE];
    ogg_page page;

    while (offset < end)
    {
        if (!read_page(src, offset, end, buffer, &page))
        {
            TRACE_WARNING("No Ogg page at 0x%08X, the rest of the track is copied unchanged\r\n", (unsigned int)offset);
            return fsCopyFileRange(src, offset, end, dst);
        }
        size_t page_len = (size_t)(page.header_len + page.body_len);
        offset += (uint32_t)page_len;

        if (ogg_page_granulepos(&page) >= position)
        {
            write_le(&page.header[6], (uint64_t)(ogg_page_granulepos(&page) - position), 8);
        }
        write_le(&page.header[18], (*pageno)++, 4);
        if (last && offset >= end)
        {
            page.header[5] |= OGG_FLAG_EOS;
        }
        ogg_page_checksum_set(&page);

        if (fwrite(buffer, 1, page_len, dst) != page_len)
        {
            return ERROR_WRITE_FAILED;
        }
    }
    return NO_ERROR;
}

error_t oggTrackExport(FILE *src, uint32_t start, uint32_t end, FILE *dst)
{
    uint32_t pageno = 0;
    error_t error = NO_ERROR;

    if (src == NULL || dst == NULL || start < TAF_AUDIO_START || end < start)
    {
        return ERROR_INVALID_PARAMETER;
    }
    /* the first track starts with the header pages already */
    if (start > TAF_AUDIO_START)
    {
        error = copy_pages(src, TAF_AUDIO_START, TAF_AUDIO_START + OGG_HEADERS_SIZE, 0, &pageno, false, dst);
    }
    if (error == NO_ERROR)
    {
        error = copy_pages(src, start, end, position_before(src, start), &pageno, true, dst);
    }
    return error;
}
