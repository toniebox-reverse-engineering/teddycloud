/* Preloaded into the server under test: every host is 127.0.0.1 and port 443 is the one in LOCAL_GITHUB_PORT,
   so its requests to GitHub reach a server of the test. */
#define _GNU_SOURCE
#include <arpa/inet.h>
#include <dlfcn.h>
#include <netdb.h>
#include <stdlib.h>
#include <sys/socket.h>

int getaddrinfo(const char *node, const char *service, const struct addrinfo *hints, struct addrinfo **res)
{
    int (*real)(const char *, const char *, const struct addrinfo *, struct addrinfo **) = dlsym(RTLD_NEXT, "getaddrinfo");
    return real(node ? "127.0.0.1" : NULL, service, hints, res);
}

int connect(int fd, const struct sockaddr *addr, socklen_t length)
{
    int (*real)(int, const struct sockaddr *, socklen_t) = dlsym(RTLD_NEXT, "connect");
    if (addr->sa_family != AF_INET || ((const struct sockaddr_in *)addr)->sin_port != htons(443))
    {
        return real(fd, addr, length);
    }
    struct sockaddr_in local = *(const struct sockaddr_in *)addr;
    local.sin_port = htons(atoi(getenv("LOCAL_GITHUB_PORT")));
    return real(fd, (const struct sockaddr *)&local, sizeof(local));
}
