#include <assert.h>
#include <signal.h>
#include <stdlib.h>
#include <string.h>
#include <sys/resource.h>
#include <sys/stat.h>
#include <unistd.h>

#include "error.h"
#include "fs_ext.h"
#include "tests.h"

void test_fs_remove_filename(void)
{
    char path[] = "dir/file.bin";
    assert(fsRemoveFilename(path) == NO_ERROR);
    assert(strcmp(path, "dir") == 0);

    char dir[] = "dir/";
    assert(fsRemoveFilename(dir) == NO_ERROR);
    assert(strcmp(dir, "dir/") == 0);

    char bare[] = "file.bin";
    assert(fsRemoveFilename(bare) != NO_ERROR);
    assert(fsRemoveFilename(NULL) != NO_ERROR);

    /* An empty string used to be indexed at [-1]. Put a separator in front of it, so the
       old code mistook the empty string for a directory path and returned NO_ERROR. */
    char area[2] = {'/', '\0'};
    assert(fsRemoveFilename(&area[1]) != NO_ERROR);
}

static void assert_content(const char *path, const char *expected, size_t length)
{
    static char content[20000];
    FILE *file = fopen(path, "rb");
    assert(file != NULL);
    assert(fread(content, 1, sizeof(content), file) == length);
    assert(memcmp(content, expected, length) == 0);
    fclose(file);
}

void test_fs_replace_file(void)
{
    static char large[10000];
    memset(large, 'x', sizeof(large));
    struct stat info;

    char before_dir[PATH_LEN];
    assert(getcwd(before_dir, sizeof(before_dir)) != NULL);
    char dir[] = "/tmp/test_c_XXXXXX";
    assert(mkdtemp(dir) != NULL);
    assert(chdir(dir) == 0);

    /* a new file, then a shorter and an empty one */
    assert(fsReplaceFile("a.ini", large, sizeof(large)) == NO_ERROR);
    assert_content("a.ini", large, sizeof(large));
    assert(chmod("a.ini", 0600) == 0);
    assert(fsReplaceFile("a.ini", "", 0) == NO_ERROR);
    assert_content("a.ini", "", 0);
    assert(fsReplaceFile("a.ini", "old", 3) == NO_ERROR);
    assert_content("a.ini", "old", 3);
    assert(stat("a.ini", &info) == 0 && (info.st_mode & 07777) == 0600);

    /* a link stays a link */
    assert(symlink("a.ini", "link.ini") == 0);
    assert(fsReplaceFile("link.ini", "new", 3) == NO_ERROR);
    assert(lstat("link.ini", &info) == 0 && S_ISLNK(info.st_mode));
    assert_content("a.ini", "new", 3);

    /* no more than 4096 bytes can be written, like on a full disk: once it shows on close, once on write */
    struct rlimit limit, before;
    assert(getrlimit(RLIMIT_FSIZE, &before) == 0);
    limit = before;
    limit.rlim_cur = 4096;
    signal(SIGXFSZ, SIG_IGN);
    assert(setrlimit(RLIMIT_FSIZE, &limit) == 0);
    error_t on_close = fsReplaceFile("a.ini", large, 4097);
    error_t on_write = fsReplaceFile("a.ini", large, sizeof(large));
    assert(setrlimit(RLIMIT_FSIZE, &before) == 0);
    signal(SIGXFSZ, SIG_DFL);
    assert(on_close != NO_ERROR);
    assert(on_write != NO_ERROR);
    assert_content("a.ini", "new", 3);
    assert(access("a.ini.tmp", F_OK) != 0);

    assert(fsReplaceFile("missing/a.ini", "new", 3) != NO_ERROR);

    /* the new content is complete, but cannot replace the target */
    assert(mkdir("dir.ini", 0700) == 0);
    assert(fsReplaceFile("dir.ini", "new", 3) != NO_ERROR);
    assert_content("dir.ini.tmp", "new", 3);
    assert(remove("dir.ini.tmp") == 0 && rmdir("dir.ini") == 0);

    assert(remove("link.ini") == 0 && remove("a.ini") == 0);
    assert(chdir(before_dir) == 0 && rmdir(dir) == 0);
}
