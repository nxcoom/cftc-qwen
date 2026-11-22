#include "net.h"
#include "log.h"
#include "util.h"

#include <arpa/inet.h>
#include <errno.h>
#include <fcntl.h>
#include <linux/netlink.h>
#include <linux/rtnetlink.h>
#include <netinet/tcp.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>
#include <unistd.h>

int64_t monotonic_ms(void) {
    struct timespec ts;
    clock_gettime(CLOCK_MONOTONIC, &ts);
    return (int64_t)ts.tv_sec * 1000 + ts.tv_nsec / 1000000;
}

static void dns_socket_state(void *arg, ares_socket_t fd, int readable, int writable) {
    resolver_t *r = arg;
    size_t i;
    for (i = 0; i < r->count; i++) if (r->fds[i].fd == fd) break;
    if (!readable && !writable) {
        if (i < r->count) r->fds[i] = r->fds[--r->count];
        return;
    }
    if (i == r->count) {
        if (r->count == MAX_DNS_FDS) { r->failed = 1; return; }
        r->count++;
    }
    r->fds[i] = (struct pollfd){.fd = fd,
        .events = (readable ? POLLIN : 0) | (writable ? POLLOUT : 0)};
}

int resolver_init(resolver_t *r) {
    memset(r, 0, sizeof(*r));
    struct ares_options options;
    memset(&options, 0, sizeof(options));
    options.timeout = 2000;
    options.tries = 2;
    options.sock_state_cb = dns_socket_state;
    options.sock_state_cb_data = r;
    return ares_init_options(&r->channel, &options,
        ARES_OPT_TIMEOUTMS | ARES_OPT_TRIES | ARES_OPT_SOCK_STATE_CB) == ARES_SUCCESS ? 0 : -1;
}

void resolver_destroy(resolver_t *r) {
    if (r->channel) ares_destroy(r->channel);
    memset(r, 0, sizeof(*r));
}

int resolver_pollfds(resolver_t *r, struct pollfd *fds) {
    memcpy(fds, r->fds, r->count * sizeof(*fds));
    return (int)r->count;
}

void resolver_process(resolver_t *r, struct pollfd *fds, int count) {
    for (int i = 0; i < count; i++) {
        if (!fds[i].revents) continue;
        ares_process_fd(r->channel,
            fds[i].revents & (POLLIN | POLLERR | POLLHUP) ? fds[i].fd : ARES_SOCKET_BAD,
            fds[i].revents & POLLOUT ? fds[i].fd : ARES_SOCKET_BAD);
    }
    ares_process_fd(r->channel, ARES_SOCKET_BAD, ARES_SOCKET_BAD);
}

typedef struct {
    int done;
    int status;
    edge_addr_t *addresses;
    size_t count;
} discovery_t;

static void discovery_done(void *arg, int status, int timeouts, struct ares_addrinfo *result) {
    (void)timeouts;
    discovery_t *d = arg;
    d->status = status;
    if (status == ARES_SUCCESS) {
        for (struct ares_addrinfo_node *p = result->nodes; p && d->count < MAX_EDGE_ADDRS; p = p->ai_next) {
            if (p->ai_addrlen > sizeof(d->addresses[0].addr)) continue;
            edge_addr_t *a = &d->addresses[d->count++];
            memcpy(&a->addr, p->ai_addr, p->ai_addrlen);
            a->len = p->ai_addrlen;
        }
    }
    ares_freeaddrinfo(result);
    d->done = 1;
}

static int resolve_edge_host(resolver_t *r, const char *host, const char *port, discovery_t *d) {
    struct ares_addrinfo_hints hints = {.ai_family = AF_UNSPEC,
        .ai_socktype = SOCK_STREAM, .ai_flags = ARES_AI_NUMERICSERV | ARES_AI_NOSORT};
    d->done = 0;
    ares_getaddrinfo(r->channel, host, port, &hints, discovery_done, d);
    int64_t deadline = monotonic_ms() + 15000;
    while (!d->done && !r->failed && monotonic_ms() < deadline) {
        struct pollfd fds[MAX_DNS_FDS];
        int n = resolver_pollfds(r, fds);
        if (poll(fds, (nfds_t)n, 100) < 0 && errno != EINTR) break;
        resolver_process(r, fds, n);
    }
    if (!d->done) ares_cancel(r->channel);
    return d->status == ARES_SUCCESS ? 0 : -1;
}

int discover_edges(const char *override, edge_addr_t *addresses, size_t *count) {
    resolver_t r;
    if (resolver_init(&r) != 0) return -1;
    discovery_t d = {.addresses = addresses};
    if (override) {
        char host[256], port[16];
        const char *colon = strrchr(override, ':');
        if (!colon || colon == override || !colon[1]) { resolver_destroy(&r); return -1; }
        size_t len = (size_t)(colon - override);
        const char *start = override;
        if (*start == '[' && len > 2 && start[len - 1] == ']') { start++; len -= 2; }
        if (len >= sizeof(host) || strlen(colon + 1) >= sizeof(port)) { resolver_destroy(&r); return -1; }
        memcpy(host, start, len); host[len] = 0;
        strcpy(port, colon + 1);
        resolve_edge_host(&r, host, port, &d);
    } else {
        /* Both official global regions; retain the address pool across retries,
         * so a temporary resolver outage cannot prevent reconnecting. */
        resolve_edge_host(&r, "region1.v2.argotunnel.com", EDGE_PORT, &d);
        size_t first = d.count;
        resolve_edge_host(&r, "region2.v2.argotunnel.com", EDGE_PORT, &d);
        /* Keep IPv4 before IPv6 within each region, then interleave regions.
         * In particular, IPv4-only boards should not need a failed IPv6 dial
         * before establishing half their HA connections. */
        edge_addr_t copy[MAX_EDGE_ADDRS];
        for (size_t region = 0; region < 2; region++) {
            size_t begin = region ? first : 0;
            size_t end = region ? d.count : first;
            size_t at = begin;
            for (int family = 0; family < 2; family++)
                for (size_t j = begin; j < end; j++)
                    if (addresses[j].addr.ss_family == (family ? AF_INET6 : AF_INET)) copy[at++] = addresses[j];
        }
        size_t p = 0, a = 0, b = first;
        while (a < first || b < d.count) {
            if (a < first) addresses[p++] = copy[a++];
            if (b < d.count) addresses[p++] = copy[b++];
        }
    }
    resolver_destroy(&r);
    *count = d.count;
    return d.count ? 0 : -1;
}

void net_tcp_keepalive(int fd) {
    int yes = 1, idle = 15, interval = 5, count = 3;
    setsockopt(fd, SOL_SOCKET, SO_KEEPALIVE, &yes, sizeof(yes));
    setsockopt(fd, IPPROTO_TCP, TCP_NODELAY, &yes, sizeof(yes));
    setsockopt(fd, IPPROTO_TCP, TCP_KEEPIDLE, &idle, sizeof(idle));
    setsockopt(fd, IPPROTO_TCP, TCP_KEEPINTVL, &interval, sizeof(interval));
    setsockopt(fd, IPPROTO_TCP, TCP_KEEPCNT, &count, sizeof(count));
#ifdef TCP_USER_TIMEOUT
    int timeout = 20000;
    /* Older kernels (including the target's 2.6.30) may not implement this. */
    setsockopt(fd, IPPROTO_TCP, TCP_USER_TIMEOUT, &timeout, sizeof(timeout));
#endif
}

void net_edge_send_buffer(int fd) {
    int limit = 16 * 1024;
#ifdef TCP_NOTSENT_LOWAT
    /* Retain the kernel's normal bandwidth-delay window while bounding bytes
     * not yet transmitted. Linux 2.6 on the target needs the fallback below. */
    if (setsockopt(fd, IPPROTO_TCP, TCP_NOTSENT_LOWAT, &limit, sizeof(limit)) == 0) return;
#endif
    setsockopt(fd, SOL_SOCKET, SO_SNDBUF, &limit, sizeof(limit));
}

int net_connect_addr(const edge_addr_t *a) {
    int fd = socket(a->addr.ss_family, SOCK_STREAM, 0);
    if (fd < 0) return -1;
    fcntl(fd, F_SETFD, FD_CLOEXEC);
    if (set_nonblock(fd, true) != 0) { close(fd); return -1; }
    net_tcp_keepalive(fd);
    if (connect(fd, (const struct sockaddr *)&a->addr, a->len) != 0 && errno != EINPROGRESS) {
        close(fd);
        return -1;
    }
    return fd;
}

int net_connect_ready(int fd) {
    int error = 0;
    socklen_t len = sizeof(error);
    if (getsockopt(fd, SOL_SOCKET, SO_ERROR, &error, &len) != 0) return -1;
    if (error) { errno = error; return -1; }
    return 0;
}

struct net_dial {
    int fd;
    int resolving;
    int abandoned;
    int socktype;
    int64_t deadline;
    struct ares_addrinfo *addresses;
    struct ares_addrinfo_node *next;
};

static void dial_resolved(void *arg, int status, int timeouts, struct ares_addrinfo *result) {
    (void)timeouts;
    net_dial_t *d = arg;
    d->resolving = 0;
    if (d->abandoned) { ares_freeaddrinfo(result); free(d); return; }
    if (status == ARES_SUCCESS) { d->addresses = result; d->next = result->nodes; }
    else ares_freeaddrinfo(result);
}

net_dial_t *net_dial_start(resolver_t *r, const char *host, const char *port,
                           int socktype, int timeout_ms) {
    net_dial_t *d = calloc(1, sizeof(*d));
    if (!d) return NULL;
    d->fd = -1;
    d->socktype = socktype;
    d->resolving = 1;
    d->deadline = monotonic_ms() + timeout_ms;
    struct ares_addrinfo_hints hints = {.ai_family = AF_UNSPEC, .ai_socktype = socktype,
        .ai_flags = ARES_AI_NUMERICSERV | ARES_AI_NOSORT};
    ares_getaddrinfo(r->channel, host, port, &hints, dial_resolved, d);
    return d;
}

int net_dial_step(net_dial_t *d, int *fd) {
    if (monotonic_ms() >= d->deadline) { errno = ETIMEDOUT; return -1; }
    if (d->resolving) return 0;
    if (d->fd >= 0) {
        struct pollfd pfd = {.fd = d->fd, .events = POLLOUT};
        if (poll(&pfd, 1, 0) == 0) return 0;
        if (net_connect_ready(d->fd) == 0) {
            *fd = d->fd; d->fd = -1;
            return 1;
        }
        close(d->fd); d->fd = -1;
    }
    while (d->next) {
        struct ares_addrinfo_node *p = d->next;
        d->next = p->ai_next;
        d->fd = socket(p->ai_family, d->socktype, 0);
        if (d->fd < 0) continue;
        fcntl(d->fd, F_SETFD, FD_CLOEXEC);
        if (set_nonblock(d->fd, true) != 0) { close(d->fd); d->fd = -1; continue; }
        if (d->socktype == SOCK_STREAM) net_tcp_keepalive(d->fd);
        if (connect(d->fd, p->ai_addr, p->ai_addrlen) == 0) {
            *fd = d->fd; d->fd = -1;
            return 1;
        }
        if (errno == EINPROGRESS) return 0;
        close(d->fd); d->fd = -1;
    }
    return -1;
}

int net_dial_fd(const net_dial_t *d) { return d ? d->fd : -1; }

void net_dial_destroy(net_dial_t *d) {
    if (!d) return;
    if (d->fd >= 0) close(d->fd);
    d->fd = -1;
    ares_freeaddrinfo(d->addresses);
    d->addresses = NULL;
    if (d->resolving) d->abandoned = 1; /* DNS callback owns the final reference. */
    else free(d);
}

int network_watch_open(void) {
    int fd = socket(AF_NETLINK, SOCK_RAW, NETLINK_ROUTE);
    if (fd < 0) return -1;
    struct sockaddr_nl addr = {.nl_family = AF_NETLINK,
        .nl_groups = RTMGRP_LINK | RTMGRP_IPV4_IFADDR | RTMGRP_IPV6_IFADDR |
                     RTMGRP_IPV4_ROUTE | RTMGRP_IPV6_ROUTE};
    if (bind(fd, (struct sockaddr *)&addr, sizeof(addr)) != 0 || set_nonblock(fd, true) != 0) {
        close(fd); return -1;
    }
    fcntl(fd, F_SETFD, FD_CLOEXEC);
    return fd;
}

int network_watch_changed(int fd) {
    union { char bytes[8192]; struct nlmsghdr alignment; } buf;
    int changed = 0;
    ssize_t n;
    while ((n = recv(fd, buf.bytes, sizeof(buf.bytes), 0)) > 0) {
        for (struct nlmsghdr *h = (struct nlmsghdr *)buf.bytes; NLMSG_OK(h, n); h = NLMSG_NEXT(h, n)) {
            if (h->nlmsg_type == RTM_NEWLINK || h->nlmsg_type == RTM_DELLINK ||
                h->nlmsg_type == RTM_NEWADDR || h->nlmsg_type == RTM_DELADDR ||
                h->nlmsg_type == RTM_NEWROUTE || h->nlmsg_type == RTM_DELROUTE) changed = 1;
        }
    }
    return changed;
}
