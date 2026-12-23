#pragma once

#include <stdint.h>
#include <stdio.h>

#include "error.h"

/* Writes one track of a TAF as an Ogg file of its own: the header pages of the TAF followed by its audio
 * pages [start, end), with positions and page numbers that count from the start of the track.
 * start and end are file offsets of TAF blocks. */
error_t oggTrackExport(FILE *src, uint32_t start, uint32_t end, FILE *dst);
