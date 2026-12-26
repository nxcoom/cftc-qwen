#pragma once

#include "common.h"

#include <openssl/ssl.h>
#include <stddef.h>
#include <stdint.h>

/* One origin connection: a plain fd (TCP/unix) optionally wrapped in TLS.
 * The TLS handshake runs nonblocking inside the worker's poll loop. */
typedef struct {
    int fd;
    SSL *ssl;
    int tls_handshaking;
    int64_t tls_deadline;
} origin_conn_t;

/* Shared, mutex-guarded state for all HA workers of one tunnel. */
typedef struct origin_runtime origin_runtime_t;

origin_runtime_t *origin_runtime_new(void);
void origin_runtime_free(origin_runtime_t *rt);

/* Adopt a connected fd. For TLS services this starts the handshake; poll the
 * fd for POLLOUT (and POLLIN) and call origin_tls_step until it returns 1.
 * `request_host` is the eyeball Host (used by matchSNItoHost). */
int origin_conn_adopt(origin_runtime_t *rt, origin_conn_t *conn, int fd, const route_t *rule,
                      const char *request_host);
/* 1 = handshake complete, 0 = pending, -1 = failed. */
int origin_tls_step(origin_conn_t *conn);
void origin_conn_close(origin_conn_t *conn);

/* I/O wrappers: plain recv/send or SSL_read/SSL_write. Return values follow
 * recv/send semantics; SSL want-read/write maps to EAGAIN. */
ssize_t origin_recv(origin_conn_t *conn, void *buf, size_t len);
ssize_t origin_send(origin_conn_t *conn, const void *buf, size_t len);

/* Keep-alive pool: plain HTTP origins only, keyed by "http://host:port".
 * LIFO with idle TTL and a per-rule cap. */
int origin_pool_take(origin_runtime_t *rt, const char *host, const char *port, int ttl_ms);
void origin_pool_put(origin_runtime_t *rt, const char *host, const char *port, int fd,
                     int ttl_ms, int max_idle);

/* Synchronous AF_UNIX dial (no DNS needed for socket paths). */
int origin_dial_unix(const char *path);
/* Apply tcpKeepAlive to a connected origin fd (0 disables). */
void origin_apply_keepalive(int fd, int keepalive_ms);