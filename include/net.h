#pragma once

#include <ares.h>
#include <poll.h>
#include <stdint.h>
#include <sys/socket.h>

#define MAX_EDGE_ADDRS 64
#define MAX_DNS_FDS 128

typedef struct {
    ares_channel_t *channel;
    struct pollfd fds[MAX_DNS_FDS];
    size_t count;
    int failed;
} resolver_t;

typedef struct {
    struct sockaddr_storage addr;
    socklen_t len;
} edge_addr_t;

typedef struct net_dial net_dial_t;

int64_t monotonic_ms(void);
int resolver_init(resolver_t *resolver);
void resolver_destroy(resolver_t *resolver);
int resolver_pollfds(resolver_t *resolver, struct pollfd *fds);
void resolver_process(resolver_t *resolver, struct pollfd *fds, int count);
/* Initial discovery failure is deliberately fatal, as in cloudflared. */
int discover_edges(const char *override, edge_addr_t *addresses, size_t *count);

net_dial_t *net_dial_start(resolver_t *resolver, const char *host, const char *port,
                           int socktype, int timeout_ms);
/* 1 = connected (fd ownership transferred), 0 = pending, -1 = failed. */
int net_dial_step(net_dial_t *dial, int *fd);
int net_dial_fd(const net_dial_t *dial);
void net_dial_destroy(net_dial_t *dial);
int net_connect_addr(const edge_addr_t *addr);
int net_connect_ready(int fd);
void net_tcp_keepalive(int fd);
void net_edge_send_buffer(int fd);
int network_watch_open(void);
int network_watch_changed(int fd);
