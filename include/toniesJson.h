#pragma once

#include <stdint.h>
#include <stddef.h>
#include <stdbool.h>
#include "error.h"

#define TONIES_SEARCH_MAX 60

typedef struct
{
    uint16_t no;
    char *model;
    uint32_t *audio_ids;
    uint8_t audio_ids_count;
    uint8_t *hashes;
    uint8_t hashes_count;
    char *title;
    char *series;
    char *episodes;
    char **tracks;
    uint8_t tracks_count;
    uint32_t release;
    char *language;
    char *category;
    char *picture;
    bool custom;
} toniesJson_item_t;

typedef struct
{
    char *series;
    char *episode;
    uint32_t release;
    char *language;
    char *category;
    char *image;
    char *sample;
    char *web;
    char *shop_id;
    char **track_desc;
    uint8_t track_desc_count;
} toniesV2Json_data_t;

typedef struct
{
    uint32_t audio_id;
    char *hash;
    uint32_t size;
    uint8_t tracks;
    uint8_t confidence;
} toniesV2Json_ids_t;

typedef struct
{
    char *article;
    toniesV2Json_data_t *data;
    uint8_t data_count;
    toniesV2Json_ids_t *ids;
    uint8_t ids_count;
} toniesV2Json_item_t;

void tonies_init();
error_t tonies_update();
void tonies_startUpdateTask();
void tonies_waitForUpdate();
error_t toniesV2_update();
error_t tonieboxes_update();
/* the picture (URL or path) of a box model, to be freed; NULL if the model has none */
char *tonieboxes_picture(const char *model);
void tonies_readJson(char *source, toniesJson_item_t **retCache, size_t *retCount);
void toniesV2_readJson(char *source, toniesV2Json_item_t **toniesCache, size_t *toniesCount);
toniesJson_item_t *tonies_byAudioId(uint32_t audio_id);
toniesJson_item_t *tonies_byAudioIdHash(uint32_t audio_id, uint8_t *hash);
toniesJson_item_t *tonies_byAudioIdPreferHash(uint32_t audio_id, uint8_t *hash);
toniesJson_item_t *tonies_byModel(char *model);
/* whether url is the picture of a tonie; only while the images are not cached, their cache entries know it then */
bool tonies_hasPicture(const char *url);
toniesJson_item_t *tonies_byAudioIdHashModel(uint32_t audio_id, uint8_t *hash, char *model);
bool tonies_byModelSeriesEpisode(char *model, char *series, char *episode, toniesJson_item_t *result[TONIES_SEARCH_MAX], size_t *result_size);
void tonies_deinit();