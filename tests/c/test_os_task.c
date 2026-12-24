#define _GNU_SOURCE /* pthread_setattr_default_np */
#include <assert.h>
#include <pthread.h>
#include <stdio.h>
#include <string.h>
#include <time.h>

#include "os_port.h"
#include "tests.h"

#define TASKS 64

/* a field of /proc/self/status (VmSize in kB, Threads), -1 if there is none */
static long status_field(const char *name)
{
    FILE *file = fopen("/proc/self/status", "r");
    if (file == NULL)
    {
        return -1;
    }
    char line[256];
    long value = -1;
    size_t length = strlen(name);
    while (fgets(line, sizeof(line), file) != NULL)
    {
        if (strncmp(line, name, length) == 0 && line[length] == ':')
        {
            sscanf(line + length + 1, "%ld", &value);
            break;
        }
    }
    fclose(file);
    return value;
}

static void ending_task(void *arg)
{
    (void)arg;
    osDeleteTask((OsTaskId)OS_SELF_TASK_ID);
}

/* Tasks that end themselves (a stream, a TAP being generated) give their stack back: nothing joins a task, and a
   joinable thread nobody joins keeps its stack mapped after it ended. */
void test_os_task_ends_without_its_stack(void)
{
    if (status_field("VmSize") < 0)
    {
        printf("         no /proc/self/status, skipped\n");
        return;
    }
    pthread_attr_t attr;
    size_t stack = 0;
    assert(pthread_attr_init(&attr) == 0);
    assert(pthread_attr_getstacksize(&attr, &stack) == 0);
    pthread_attr_destroy(&attr);

    long threads = status_field("Threads");
    long before = status_field("VmSize");
    for (int i = 0; i < TASKS; i++)
    {
        assert(osCreateTask("ending", ending_task, NULL, &OS_TASK_DEFAULT_PARAMS) != (OsTaskId)OS_INVALID_TASK_ID);
    }
    /* until they have all ended: up to 30 s on a loaded runner; threads of earlier tests may end meanwhile, so
       fewer than before is fine too */
    for (int i = 0; i < 3000 && status_field("Threads") > threads; i++)
    {
        nanosleep(&(struct timespec){.tv_nsec = 10 * 1000 * 1000}, NULL);
    }
    assert(status_field("Threads") <= threads);

    /* a stack each if they keep them; glibc keeps a few given back (up to 40 MB) for the next threads */
    long grown = (status_field("VmSize") - before) * 1024;
    printf("         %d tasks ended, address space grew by %ld MB (a stack is %zu MB)\n", TASKS, grown / (1024 * 1024), stack / (1024 * 1024));
    fflush(stdout);
    assert(grown < (long)(TASKS / 2 * stack));
}

static size_t task_stack_size;
static pthread_mutex_t task_mutex = PTHREAD_MUTEX_INITIALIZER;
static pthread_cond_t task_done = PTHREAD_COND_INITIALIZER;

static void stack_size_task(void *arg)
{
    (void)arg;
    size_t size = 0;
    pthread_attr_t attr;
    assert(pthread_getattr_np(pthread_self(), &attr) == 0);
    assert(pthread_attr_getstacksize(&attr, &size) == 0);
    pthread_attr_destroy(&attr);

    pthread_mutex_lock(&task_mutex);
    task_stack_size = size;
    pthread_cond_signal(&task_done);
    pthread_mutex_unlock(&task_mutex);
    osDeleteTask((OsTaskId)OS_SELF_TASK_ID);
}

/* Encoding a TAF in a task needs more stack than the 128 KB a thread has by default with musl (Alpine, #589). */
void test_os_task_has_a_big_stack(void)
{
#ifdef __GLIBC__
    /* the default of musl */
    pthread_attr_t before;
    pthread_attr_t small;
    assert(pthread_getattr_default_np(&before) == 0);
    assert(pthread_attr_init(&small) == 0);
    assert(pthread_attr_setstacksize(&small, 128 * 1024) == 0);
    assert(pthread_setattr_default_np(&small) == 0);
#endif
    pthread_mutex_lock(&task_mutex);
    task_stack_size = 0;
    assert(osCreateTask("stack", stack_size_task, NULL, &OS_TASK_DEFAULT_PARAMS) != (OsTaskId)OS_INVALID_TASK_ID);
    while (task_stack_size == 0)
    {
        pthread_cond_wait(&task_done, &task_mutex);
    }
    pthread_mutex_unlock(&task_mutex);
#ifdef __GLIBC__
    assert(pthread_setattr_default_np(&before) == 0);
    pthread_attr_destroy(&small);
    pthread_attr_destroy(&before);
#endif
    printf("         a task has %zu KB of stack\n", task_stack_size / 1024);
    fflush(stdout);
    /* the C library may take a little of it for itself */
    assert(task_stack_size >= 1024 * 1024);
}
