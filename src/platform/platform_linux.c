
#include <sys/random.h>
#include <sys/types.h>
#include <sys/socket.h>
#include <netinet/in.h>
#include <netdb.h>
#include <unistd.h>
#include <errno.h>
#include <poll.h>
#ifndef POLLRDHUP
/* Linux (asm-generic/poll.h); poll.h names it only with _GNU_SOURCE, whose error_t clashes with cyclone's */
#define POLLRDHUP 0x2000
#endif
#include <stdlib.h>
#include <string.h>
#include <pthread.h>
#include <sys/socket.h>
#include <netinet/in.h>
#include <arpa/inet.h>

#include "platform.h"
#include "fs_ext.h"
#include "tls.h"
#include "core/net.h"
#include "core/ethernet.h"
#include "core/ip.h"
#include "core/tcp.h"
#include "debug.h"

// Special IP addresses
const IpAddr IP_ADDR_ANY = {0};
const IpAddr IP_ADDR_UNSPECIFIED = {0};

typedef struct
{
    size_t buffer_used;
    size_t buffer_size;
    char *buffer;
} socket_buffer_t;

void platform_init()
{
}

void platform_deinit()
{
}

Socket *socketOpen(uint_t type, uint_t protocol)
{
    int ret = socket(PF_INET, SOCK_STREAM, IPPROTO_TCP);

    if (ret < 0)
    {
        return NULL;
    }
    Socket *info = osAllocMem(sizeof(Socket));

    info->descriptor = ret;
    info->interface = NULL;

    return info;
}

error_t socketBind(Socket *socket, const IpAddr *localIpAddr,
                   uint16_t localPort)
{
    struct sockaddr addr;
    memset(&addr, 0, sizeof(addr));

    struct sockaddr_in *sa = (struct sockaddr_in *)&addr;
    sa->sin_family = AF_INET;
    sa->sin_port = htons(localPort);
    sa->sin_addr.s_addr = localIpAddr->ipv4Addr;

    int enable = 1;
    if (setsockopt(socket->descriptor, SOL_SOCKET, SO_REUSEADDR, &enable, sizeof(int)) < 0)
    {
        perror("setsockopt(SO_REUSEADDR) failed");
        return ERROR_FAILURE;
    }

    int ret = bind(socket->descriptor, &addr, sizeof(addr));

    if (ret < 0)
    {
        return ERROR_FAILURE;
    }

    socket->localIpAddr = *localIpAddr;
    socket->localPort = localPort;

    // printf("socketBind done %d %s\n", ret, strerror(errno));

    return NO_ERROR;
}

error_t socketListen(Socket *socket, uint_t backlog)
{
    if (listen(socket->descriptor, backlog) < 0)
    {
        perror("listen failed\n");
        return ERROR_FAILURE;
    }

    return NO_ERROR;
}

Socket *socketAccept(Socket *socket, IpAddr *clientIpAddr,
                     uint16_t *clientPort)
{
    struct sockaddr addr;
    socklen_t addr_len = sizeof(addr);

    int ret = 0;
    do
    {
        ret = accept(socket->descriptor, &addr, &addr_len);
        if (ret < 0)
        {
            if (errno != EINTR)
            {
                perror("accept failed\n");
            }
            return NULL;
        }
    } while (0);

    struct sockaddr_in *sa = (struct sockaddr_in *)&addr;

    *clientPort = sa->sin_port;
    clientIpAddr->ipv4Addr = sa->sin_addr.s_addr;
    clientIpAddr->length = sizeof(clientIpAddr->ipv4Addr);

    Socket *newsock = osAllocMem(sizeof(Socket));

    newsock->descriptor = ret;
    newsock->interface = NULL;
    newsock->remoteIpAddr = *clientIpAddr;
    newsock->remotePort = *clientPort;

    return newsock;
}

error_t socketSetTimeout(Socket *socket, systime_t timeout)
{
    struct timeval tv;
    tv.tv_sec = timeout / 1000;
    tv.tv_usec = (timeout % 1000) * 1000;

    if (setsockopt(socket->descriptor, SOL_SOCKET, SO_RCVTIMEO, &tv, sizeof(tv)) < 0)
    {
        perror("setsockopt failed\n");
    }

    if (setsockopt(socket->descriptor, SOL_SOCKET, SO_SNDTIMEO, &tv, sizeof(tv)) < 0)
    {
        perror("setsockopt failed\n");
    }

    socket->timeout = timeout;

    return NO_ERROR;
}

void socketClose(Socket *socket)
{
    socket_buffer_t *buff = (socket_buffer_t *)socket->interface;
    if (buff)
    {
        osFreeMem(buff->buffer);
        osFreeMem(buff);
    }

    if (socket->descriptor)
    {
        close(socket->descriptor);
        socket->descriptor = 0;
    }

    free(socket);
}

error_t socketShutdown(Socket *socket, uint_t how)
{
    shutdown(socket->descriptor, how);
    return NO_ERROR;
}

error_t socketSetInterface(Socket *socket, NetInterface *interface)
{
    return NO_ERROR;
}

error_t socketConnect(Socket *socket, const IpAddr *remoteIpAddr,
                      uint16_t remotePort)
{
    struct sockaddr addr;
    memset(&addr, 0, sizeof(addr));

    struct sockaddr_in *sa = (struct sockaddr_in *)&addr;
    sa->sin_family = AF_INET;
    sa->sin_port = htons(remotePort);
    sa->sin_addr.s_addr = remoteIpAddr->ipv4Addr;

    int ret = connect(socket->descriptor, &addr, sizeof(addr));

    socket->remoteIpAddr = *remoteIpAddr;
    socket->remotePort = remotePort;

    return ret != -1 ? NO_ERROR : ERROR_ACCESS_DENIED;
}

error_t socketSend(Socket *socket, const void *data, size_t length,
                   size_t *written, uint_t flags)
{
    int_t n;
    error_t error;

    /* this is meant as a flush. not needed/possible? */
    if (!length)
    {
        return NO_ERROR;
    }

    // Send data
    n = send(socket->descriptor, data, length, MSG_NOSIGNAL);

    // Check return value
    if (n > 0)
    {
        // Total number of data that have been written
        if (written)
        {
            *written = n;
        }
        // Successful write operation
        error = NO_ERROR;
    }
    else
    {
        // Timeout error?
        if (errno == EAGAIN || errno == EWOULDBLOCK)
        {
            error = ERROR_TIMEOUT;
        }
        else
        {
            error = ERROR_WRITE_FAILED;
        }
    }

    return error;
}

error_t socketReceive(Socket *socket, void *data_in,
                      size_t size, size_t *received, uint_t flags)
{
    char *data = (char *)data_in;

    *received = 0;
    if (!size)
    {
        return NO_ERROR;
    }

    /* annoying part. the lib shall implement CRLF-breaking read. so we have to buffer data somewhere */
    socket_buffer_t *buff = (socket_buffer_t *)socket->interface;
    if (!buff)
    {
        buff = osAllocMem(sizeof(socket_buffer_t));
        buff->buffer_used = 0;
        buff->buffer_size = size;
        buff->buffer = osAllocMem(buff->buffer_size);
        buff->buffer[buff->buffer_size - 1] = '\0';
        socket->interface = (NetInterface *)buff;
    }

    do
    {
        size_t max_size = buff->buffer_size - buff->buffer_used;
        size_t return_count = 0;

        if (max_size > size)
        {
            max_size = size;
        }

        if ((flags & SOCKET_FLAG_BREAK_CHAR) && buff->buffer_used)
        {
            const char *ptr = NULL;

            /* First, check for the null terminator (0x00) in the buffer */
            const char *null_pos = memchr(buff->buffer, 0x00, buff->buffer_used);
            if (null_pos)
            {
                /* If null terminator is found, use strchr up to the null */
                ptr = strchr(buff->buffer, flags & 0xFF);
            }
            else
            {
                //TRACE_WARNING("buffer does not contain null terminator\r\n");
                /* If no null terminator, safely use memchr over the whole buffer */
                ptr = memchr(buff->buffer, flags & 0xFF, buff->buffer_used);
            }

            if (ptr)
            {
                return_count = 1 + (intptr_t)ptr - (intptr_t)buff->buffer;
            }
            else if (!max_size)
            {
                return_count = buff->buffer_used;
            }
        }

        if (!(flags & SOCKET_FLAG_WAIT_ALL) && !(flags & SOCKET_FLAG_BREAK_CHAR))
        {
            if (buff->buffer_used > 0)
            {
                return_count = buff->buffer_used;
            }
        }

        /* cap at the requested size, but never override a line end found above */
        if (buff->buffer_used >= size && (!return_count || return_count > size))
        {
            return_count = size;
        }

        /* we shall return that many bytes and have them in buffer */
        if (return_count > 0)
        {
            /* just make sure we have enough in buffer */
            if (return_count > buff->buffer_used)
            {
                return_count = buff->buffer_used;
            }

            *received = return_count;
            memcpy(data, &buff->buffer[0], return_count);
            buff->buffer_used -= return_count;
            memmove(&buff->buffer[0], &buff->buffer[return_count], buff->buffer_used);

            return NO_ERROR;
        }

        if (max_size > 0)
        {
            uint32_t posix_flags = 0;

            posix_flags |= (flags & SOCKET_FLAG_PEEK) ? MSG_PEEK : 0;
            posix_flags |= (flags & SOCKET_FLAG_WAIT_ALL) ? MSG_WAITALL : 0;

            int_t n = recv(socket->descriptor, &buff->buffer[buff->buffer_used], max_size, posix_flags);

            if (n <= 0)
            {
                /* receive failed, purge buffered content */
                if ((flags & SOCKET_FLAG_BREAK_CHAR) && buff->buffer_used)
                {
                    int copy_size = size;

                    if (copy_size > buff->buffer_used)
                    {
                        copy_size = buff->buffer_used;
                    }

                    *received = copy_size;
                    memcpy(data, buff->buffer, copy_size);
                    buff->buffer_used -= copy_size;
                    memmove(buff->buffer, &buff->buffer[copy_size], buff->buffer_used);

                    return NO_ERROR;
                }

                /* connection closed and obviously nothing left in buffer */
                if (n == 0)
                {
                    return ERROR_END_OF_STREAM;
                }

                /* would block, nothing in buffer */
                if ((errno == EAGAIN) || (errno == EWOULDBLOCK))
                {
                    return ERROR_TIMEOUT;
                }

                return ERROR_CONNECTION_FAILED;
            }

            buff->buffer_used += n;
        }
    } while (1);
}

void *resolve_host(const char *hostname)
{
    struct addrinfo hints;
    struct addrinfo *res;
    int status;

    memset(&hints, 0, sizeof hints);
    hints.ai_family = AF_INET;

    if ((status = getaddrinfo(hostname, NULL, &hints, &res)) != 0)
    {
        TRACE_ERROR("getaddrinfo %s\n", gai_strerror(status));
        return NULL;
    }

    return res;
}

bool resolve_get_ip(void *ctx, int pos, IpAddr *ipAddr)
{
    struct addrinfo *res = (struct addrinfo *)ctx;
    struct addrinfo *p = res;

    while (p)
    {
        if (!pos)
        {
            if (p->ai_family == AF_INET)
            {
                // ai_addr is a pointer to a sockaddr, which we know is a sockaddr_in because ai_family == AF_INET.
                struct sockaddr_in *ipv4 = (struct sockaddr_in *)p->ai_addr;
                memcpy(&ipAddr->ipv4Addr, &(ipv4->sin_addr), sizeof(struct in_addr));
                ipAddr->length = 4;
                return true;
            }
            // Handle the case of an IPv6 address
            else if (p->ai_family == AF_INET6)
            {
                struct sockaddr_in6 *ipv6 = (struct sockaddr_in6 *)p->ai_addr;
                memcpy(&ipAddr->ipv6Addr, &(ipv6->sin6_addr), sizeof(struct in6_addr));
                ipAddr->length = 6;
                return true;
            }
        }
        pos--;
        p = p->ai_next;
    }
    return false;
}

void resolve_free(void *res)
{
    freeaddrinfo(res);
}

/**
 * @brief Wait for a particular TCP event
 * @param[in] socket Handle referencing the socket
 * @param[in] eventMask Logic OR of all the TCP events that will complete the wait
 * @param[in] timeout Maximum time to wait
 * @return Logic OR of all the TCP events that satisfied the wait
 **/

uint_t tcpWaitForEvents(Socket *socket, uint_t eventMask, systime_t timeout)
{
    fd_set read_fds;
    struct timeval tv;

    if (socket == NULL)
        return 0;

    // Initialize the file descriptor set.
    FD_ZERO(&read_fds);
    FD_SET(socket->descriptor, &read_fds);

    // Set timeout.
    tv.tv_sec = timeout / 1000;
    tv.tv_usec = (timeout % 1000) * 1000;

    // Wait for the event.
    int result = select(socket->descriptor + 1, &read_fds, NULL, NULL, &tv);

    // Check if socket is ready for reading.
    if (result > 0 && FD_ISSET(socket->descriptor, &read_fds))
    {
        return eventMask;
    }

    return 0;
}

bool socketPeerClosed(Socket *socket)
{
    if (socket == NULL)
    {
        return false;
    }

    /* poll, not select: no limit on the descriptor's number. POLLRDHUP also tells a FIN behind data not read yet
       (a request that came after the one being answered); a half-close is taken for gone too, see platform.h. */
    struct pollfd pfd = {.fd = socket->descriptor, .events = POLLIN | POLLRDHUP};
    if (poll(&pfd, 1, 0) <= 0)
    {
        return false;
    }
    if (pfd.revents & (POLLRDHUP | POLLHUP | POLLERR | POLLNVAL))
    {
        return true;
    }

    socket_buffer_t *buff = (socket_buffer_t *)socket->interface;
    if (buff != NULL && buff->buffer_used > 0)
    {
        return false; /* read already and waiting for the next request: not a close */
    }
    uint8_t first = 0;
    ssize_t n = recv(socket->descriptor, &first, 1, MSG_PEEK | MSG_DONTWAIT);
    if (n == 0)
    {
        return true; /* FIN */
    }
    if (n < 0)
    {
        return errno != EAGAIN && errno != EWOULDBLOCK && errno != EINTR;
    }
    return first == 0x15; /* a TLS record of type alert */
}

error_t fsLinkFile(const char_t *existingPath, const char_t *newPath)
{
    return (link(existingPath, newPath) == 0) ? NO_ERROR : ERROR_FAILURE;
}

/**
 * @brief Get current time
 * @return Unix timestamp
 **/

time_t getCurrentUnixTime(void)
{
    return time(NULL);
}
static pthread_mutex_t log_mutex;
static pthread_once_t log_mutex_once = PTHREAD_ONCE_INIT;

static void log_mutex_init(void)
{
    pthread_mutexattr_t attr;
    pthread_mutexattr_init(&attr);
    pthread_mutexattr_settype(&attr, PTHREAD_MUTEX_RECURSIVE);
    pthread_mutex_init(&log_mutex, &attr);
    pthread_mutexattr_destroy(&attr);
}

void tc_log_lock(void)
{
    pthread_once(&log_mutex_once, log_mutex_init);
    pthread_mutex_lock(&log_mutex);
}

void tc_log_unlock(void)
{
    pthread_mutex_unlock(&log_mutex);
}

bool platform_supports_ansi_colors(void)
{
    char *term = getenv("TERM");
    if (term)
    {
        if (strncmp(term, "xterm", 5) == 0 ||
            strncmp(term, "rxvt", 4) == 0 ||
            // ... other terminals known to support ANSI colors ...
            0)
        {
            return true; // This terminal probably supports ANSI color codes.
        }
    }

    return false; // Default to not supported.
}

/*
 * Cyclone 2.6 asks the stack for a NetContext. teddycloud uses OS sockets and has no Cyclone stack
 * instance, so there is nothing to look up or lock.
 */
NetContext *netGetDefaultContext(void)
{
    return NULL;
}

void netLock(NetContext *context)
{
}

void netUnlock(NetContext *context)
{
}

Socket *socketOpenEx(NetContext *context, uint_t type, uint_t protocol)
{
    return socketOpen(type, protocol);
}

/*
 * Replaces Cyclone's osCreateTask (cyclone/common/os_port_posix.c, renamed there in the Makefile), which creates
 * joinable threads. Nothing joins a task, and a joinable thread keeps its stack mapped after it ended until it is
 * joined: every task that ends (a stream, a TAP being generated) left its stack, 8 MB by default, of address space
 * behind. A detached one gives it back when it ends. As Cyclone's, it takes neither the name nor the parameters.
 *
 * musl (Alpine) gives a thread only 128 KB of stack by default. The requests run in tasks, and encoding a TAF needs
 * more than that. The 8 MB of glibc stay.
 */
#define TASK_STACK_SIZE_MIN (2 * 1024 * 1024)

OsTaskId osCreateTask(const char_t *name, OsTaskCode taskCode, void *arg, const OsTaskParameters *params)
{
    (void)name;
    (void)params;
    pthread_t thread;
    pthread_attr_t attr;
    int ret = pthread_attr_init(&attr);
    if (ret == 0)
    {
        size_t stack_size = 0;
        ret = pthread_attr_setdetachstate(&attr, PTHREAD_CREATE_DETACHED);
        if (ret == 0)
        {
            ret = pthread_attr_getstacksize(&attr, &stack_size);
        }
        if (ret == 0 && stack_size < TASK_STACK_SIZE_MIN)
        {
            ret = pthread_attr_setstacksize(&attr, TASK_STACK_SIZE_MIN);
        }
        if (ret == 0)
        {
            ret = pthread_create(&thread, &attr, (void *(*)(void *))taskCode, arg);
        }
        pthread_attr_destroy(&attr);
    }
    /* pthread_t is a pointer on some libcs (musl), the plain -1 does not convert */
    return (ret == 0) ? (OsTaskId)thread : (OsTaskId)OS_INVALID_TASK_ID;
}
