#pragma once

#include <stdbool.h>
#include <stdint.h>
#include <stdio.h>
#include "fs_port.h"

#ifdef _WIN32
#include <direct.h>
#define PATH_MAX 260
#else
#include <unistd.h>
#include <limits.h>
#ifndef PATH_MAX
#define PATH_MAX 260
#endif
#endif
#define PATH_LEN PATH_MAX

void fsFixPath(char_t *path);
FsFile *fsOpenFileEx(const char_t *path, char *mode);
error_t fsCompareFiles(const char_t *source_path, const char_t *target_path, size_t *diff_position);
bool fsFileContains(const char_t *path, const char *search_str);
error_t fsCopyFile(const char_t *source_path, const char_t *target_path, bool_t overwrite);
/* Copies the bytes [offset, end) of the open file src to the current position of dst */
error_t fsCopyFileRange(FILE *src, uint32_t offset, uint32_t end, FILE *dst);
error_t fsMoveFile(const char_t *source_path, const char_t *target_path, bool_t overwrite);
/* Replaces the content of a file. If that fails, for example because the disk is full, the old content stays. */
error_t fsReplaceFile(const char_t *path, const void *data, size_t length);
error_t fsCreateDirEx(const char_t *path, bool_t recursive);
error_t fsRemoveFilename(char *dir);