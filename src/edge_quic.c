/* QUIC transport to the Cloudflare edge (ngtcp2 + OpenSSL 3.5 QUIC TLS).
 * Wire protocol follows cloudflared's argotunnel: the client opens the first
 * bidi stream as the control stream (capnp RPC registration), the edge opens
 * data streams carrying [signature]["01"][ConnectRequest] and RPC-signature
 * streams for configuration pushes. ALPN "argotunnel", SNI quic.cftunnel.com.
 *
 * One worker thread per HA connection, mirroring edge_h2.c's poll-loop model:
 * UDP socket + origin fds + c-ares + ngtcp2 expiry timers. */
#include "edge_quic.h"
#include "capnp_minimal.h"
#include "cloudflare_ca_pem.h"
#include "config.h"
#include "control_stream.h"
#include "net.h"
#include "origin.h"
#include "quic_rpc.h"
#include "route.h"
#include "util.h"
#include "vless.h"
#include "log.h"

#include <arpa/inet.h>
#include <errno.h>
#include <fcntl.h>
#include <ngtcp2/ngtcp2.h>
#include <ngtcp2/ngtcp2_crypto.h>
#include <ngtcp2/ngtcp2_crypto_ossl.h>
#include <openssl/err.h>
#include <openssl/rand.h>
#include <openssl/ssl.h>
#include <poll.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <strings.h>
#include <sys/socket.h>
#include <unistd.h>

#define QUIC_ALPN "argotunnel"
#define QUIC_SNI "quic.cftunnel.com"
#define QUIC_CONN_WINDOW (30 * 1024 * 1024)
#define QUIC_STREAM_WINDOW (6 * 1024 * 1024)
#define QUIC_MAX_STREAMS 1024
#define QUIC_IDLE_TIMEOUT_MS 5000
#define QUIC_HANDSHAKE_TIMEOUT_MS 5000
#define QUIC_KEEPALIVE_MS 1000
#define QUIC_REGISTER_TIMEOUT_MS 15000
#define QUIC_STREAM_QUEUE_HIGH (16 * 1024 * 1024)
#define QUIC_EDGE_QUEUE_HIGH (256 * 1024)
#define QUIC_ORIGIN_BUFFER_LIMIT (64 * 1024)
#define QUIC_WS_BUFFER (256 * 1024)
#define QUIC_MAX_POLL_FDS 1025
#define QUIC_TX_BUF 1452

typedef enum {
    QS_NEW = 0,      /* signature not yet identified */
    QS_CONTROL,      /* client-opened control stream */
    QS_RPC,          /* edge-opened RPC stream (config push) */
    QS_HTTP,         /* ConnectRequest type http */
    QS_WS,           /* ConnectRequest type websocket (incl. VLESS/websockify) */
    QS_TCP,          /* ConnectRequest type tcp (raw WARP) */
    QS_VLESS,        /* local /vless extension */
    QS_STATUS,
    QS_HELLO,
    QS_REJECT
} qstream_kind_t;

typedef struct qstream {
    int64_t id;
    qstream_kind_t kind;
    int sig_done;
    int version_done;
    uint8_t req_version[2];
    int head_done;          /* ConnectRequest parsed */
    uint8_t *in;            /* pre-head accumulation */
    size_t in_len, in_cap;
    quic_connect_request_t req;
    char method[16];
    char host[256];
    char path[512];
    route_t rule;
    int rule_set;
    /* origin */
    origin_conn_t origin;
    int origin_fd;
    net_dial_t *dial;
    int origin_adopted;
    int pooled;
    int client_eof;
    int origin_write_closed;
    /* edge-bound output */
    uint8_t *out;
    size_t out_len, out_cap, out_sent;
    uint64_t out_acked;      /* highest acked absolute stream offset */
    uint64_t out_base;       /* stream offset of out[0] */
    int out_fin;            /* append FIN after out is drained */
    int fin_sent;
    int reset;
    /* origin-bound output */
    uint8_t *to_origin;
    size_t to_origin_len, to_origin_cap, to_origin_sent;
    int to_origin_fin;
    /* HTTP response parsing */
    int resp_head_done;
    int resp_status;
    int resp_chunked;
    int resp_conn_close;
    size_t resp_content_length;
    int resp_has_cl;
    size_t resp_body_sent;
    size_t chunk_remaining;
    int chunk_state;
    char chunk_line[128];
    size_t chunk_line_len;
    uint8_t *origin_in;
    size_t origin_in_len, origin_in_cap;
    /* WS framing (edge->origin decode, origin->edge encode) */
    uint8_t *ws_in;
    size_t ws_in_len, ws_in_cap;
    int ws_head_sent;
    vless_stream_t vless;
    /* control stream */
    uint8_t *ctrl_in;
    size_t ctrl_in_len, ctrl_in_cap;
    quic_rpc_server_t rpc;
    struct qstream *next;
} qstream_t;

typedef struct {
    const tunnel_token_t *token;
    const tunnel_options_t *options;
    ingress_config_t *config;      /* shared, guarded by config_lock */
    pthread_mutex_t *config_lock;
    SSL_CTX *tls_ctx;
    origin_runtime_t *origins;
    transport_selector_t *selector;
    pthread_mutex_t *selector_lock;
    const edge_addr_t *edges;
    unsigned *edge_in_use;
    size_t edge_count;
    uint8_t client_id[16];
    atomic_uint *network_generation;
    atomic_int *fatal_error;
    volatile sig_atomic_t *shutdown;
} quic_runtime_t;

typedef struct {
    quic_runtime_t *rt;
    unsigned index;
    ngtcp2_conn *conn;
    ngtcp2_crypto_conn_ref conn_ref;
    ngtcp2_crypto_ossl_ctx *ossl_ctx;
    SSL *ssl;
    int fd;
    ngtcp2_path_storage ps;
    qstream_t *streams;
    size_t stream_count;
    int64_t control_id;
    int registered;
    int unregister_acked;
    int stopping;
    int handshake_done;
    int64_t register_deadline;
    int64_t drain_deadline;
    resolver_t resolver;
    unsigned attempt;
    uint8_t txbuf[QUIC_TX_BUF];
} quic_ctx_t;

static void control_send_registration(quic_ctx_t *c);

static uint64_t quic_now(void) { return (uint64_t)monotonic_ms() * NGTCP2_MILLISECONDS; }

static ngtcp2_conn *quic_get_conn(ngtcp2_crypto_conn_ref *conn_ref) {
    quic_ctx_t *c = conn_ref->user_data;
    return c->conn;
}

static qstream_t *qfind(quic_ctx_t *c, int64_t id) {
    for (qstream_t *s = c->streams; s; s = s->next)
        if (s->id == id) return s;
    return NULL;
}

static qstream_t *qadd(quic_ctx_t *c, int64_t id) {
    if (c->stream_count >= QUIC_MAX_STREAMS) return NULL;
    qstream_t *s = calloc(1, sizeof(*s));
    if (!s) return NULL;
    s->id = id;
    s->origin_fd = -1;
    s->origin.fd = -1;
    s->next = c->streams;
    c->streams = s;
    c->stream_count++;
    return s;
}

static void qfree(qstream_t *s) {
    origin_conn_close(&s->origin);
    net_dial_destroy(s->dial);
    quic_connect_request_free(&s->req);
    quic_rpc_server_free(&s->rpc);
    free(s->in);
    free(s->out);
    free(s->to_origin);
    free(s->origin_in);
    free(s->ws_in);
    free(s->vless.in);
    free(s->ctrl_in);
    free(s);
}

static void qremove(quic_ctx_t *c, int64_t id) {
    qstream_t **pp = &c->streams;
    while (*pp) {
        if ((*pp)->id == id) {
            qstream_t *s = *pp;
            *pp = s->next;
            c->stream_count--;
            qfree(s);
            return;
        }
        pp = &(*pp)->next;
    }
}

static void qclear(quic_ctx_t *c) {
    while (c->streams) {
        qstream_t *s = c->streams;
        c->streams = s->next;
        qfree(s);
    }
    c->stream_count = 0;
}

/* Append bytes to a stream's edge-bound buffer.
 * ngtcp2 retains vec.base pointers into this buffer until the data is acked
 * (see ngtcp2_conn_writev_stream docs), so it must never be realloc'd while
 * any submitted byte is unacked. Grow only when nothing is in flight;
 * otherwise the caller must backpressure until acks drain the buffer. */
static int qout_append(qstream_t *s, const uint8_t *data, size_t len, int fin) {
    if (s->out_len + len > QUIC_STREAM_QUEUE_HIGH) return -1;
    if (s->out_len + len > s->out_cap) {
        int in_flight = s->out_sent > 0 &&
                        s->out_acked < s->out_base + s->out_sent;
        if (in_flight) return -1; /* backpressure: retry after acks */
        size_t cap = s->out_cap ? s->out_cap : 4096;
        while (cap < s->out_len + len) cap *= 2;
        uint8_t *next = realloc(s->out, cap);
        if (!next) return -1;
        s->out = next;
        s->out_cap = cap;
    }
    memcpy(s->out + s->out_len, data, len);
    s->out_len += len;
    if (fin) s->out_fin = 1;
    return 0;
}

static int qorigin_append(qstream_t *s, const uint8_t *data, size_t len, int fin) {
    if (s->to_origin_len + len > QUIC_STREAM_QUEUE_HIGH) return -1;
    if (s->to_origin_len + len > s->to_origin_cap) {
        size_t cap = s->to_origin_cap ? s->to_origin_cap : 4096;
        while (cap < s->to_origin_len + len) cap *= 2;
        uint8_t *next = realloc(s->to_origin, cap);
        if (!next) return -1;
        s->to_origin = next;
        s->to_origin_cap = cap;
    }
    memcpy(s->to_origin + s->to_origin_len, data, len);
    s->to_origin_len += len;
    if (fin) s->to_origin_fin = 1;
    return 0;
}

/* --- ngtcp2 callbacks -------------------------------------------------------- */

static void cb_rand(uint8_t *dest, size_t destlen, const ngtcp2_rand_ctx *rand_ctx) {
    (void)rand_ctx;
    if (RAND_bytes(dest, (int)destlen) != 1)
        for (size_t i = 0; i < destlen; i++) dest[i] = (uint8_t)(rand() & 0xff);
}

static int cb_get_new_connection_id2(ngtcp2_conn *conn, ngtcp2_cid *cid,
                                     ngtcp2_stateless_reset_token *token, size_t cidlen,
                                     void *user_data) {
    (void)conn; (void)user_data;
    if (RAND_bytes(cid->data, (int)cidlen) != 1) return NGTCP2_ERR_CALLBACK_FAILURE;
    cid->datalen = cidlen;
    if (RAND_bytes(token->data, NGTCP2_STATELESS_RESET_TOKENLEN) != 1)
        return NGTCP2_ERR_CALLBACK_FAILURE;
    return 0;
}

static int cb_recv_crypto_data(ngtcp2_conn *conn, ngtcp2_encryption_level level,
                               uint64_t offset, const uint8_t *data, size_t datalen,
                               void *user_data) {
    (void)user_data;
    return ngtcp2_crypto_recv_crypto_data_cb(conn, level, offset, data, datalen, user_data);
}

static int cb_handshake_completed(ngtcp2_conn *conn, void *user_data) {
    quic_ctx_t *c = user_data;
    c->handshake_done = 1;
    LOG_INFO("conn=%u quic handshake completed", c->index);
    /* The control stream is the first client-opened bidi stream; it can only
     * be opened once the peer's stream limit is known (after handshake). */
    if (c->control_id < 0) {
        int rv = ngtcp2_conn_open_bidi_stream(conn, &c->control_id, NULL);
        if (rv != 0) {
            LOG_ERROR("conn=%u open control stream failed: %s", c->index,
                      ngtcp2_strerror(rv));
            return NGTCP2_ERR_CALLBACK_FAILURE;
        }
        qstream_t *cs = qadd(c, c->control_id);
        if (!cs) return NGTCP2_ERR_CALLBACK_FAILURE;
        cs->kind = QS_CONTROL;
        control_send_registration(c);
    }
    return 0;
}

static int cb_stream_open(ngtcp2_conn *conn, int64_t stream_id, void *user_data) {
    (void)conn;
    quic_ctx_t *c = user_data;
    if (!qadd(c, stream_id)) return NGTCP2_ERR_CALLBACK_FAILURE;
    return 0;
}

static int cb_stream_close(ngtcp2_conn *conn, uint32_t flags, int64_t stream_id,
                           uint64_t rx_app_error_code, uint64_t tx_app_error_code,
                           void *user_data, void *stream_user_data) {
    (void)conn; (void)flags; (void)stream_user_data;
    quic_ctx_t *c = user_data;
    LOG_DEBUG("quic stream %lld closed rx_err=%llu tx_err=%llu", (long long)stream_id,
              (unsigned long long)rx_app_error_code, (unsigned long long)tx_app_error_code);
    qstream_t *s = qfind(c, stream_id);
    if (s && (s->origin_fd >= 0 || s->dial || s->out_len > s->out_sent)) {
        /* Edge closed its send side but we still have response data to send.
         * Keep the stream until our output is drained. */
        s->client_eof = 1;
        return 0;
    }
    qremove(c, stream_id);
    return 0;
}

static int cb_stream_reset(ngtcp2_conn *conn, int64_t stream_id, uint64_t final_size,
                           uint64_t app_error_code, void *user_data, void *stream_user_data) {
    (void)conn; (void)final_size; (void)app_error_code; (void)stream_user_data;
    quic_ctx_t *c = user_data;
    qstream_t *s = qfind(c, stream_id);
    if (s) {
        s->reset = 1;
        origin_conn_close(&s->origin);
        s->origin_fd = -1;
        net_dial_destroy(s->dial);
        s->dial = NULL;
    }
    return 0;
}

static int cb_stream_stop_sending(ngtcp2_conn *conn, int64_t stream_id,
                                  uint64_t app_error_code, void *user_data,
                                  void *stream_user_data) {
    (void)app_error_code; (void)stream_user_data;
    quic_ctx_t *c = user_data;
    qstream_t *s = qfind(c, stream_id);
    if (s) {
        s->reset = 1;
        origin_conn_close(&s->origin);
        s->origin_fd = -1;
    }
    ngtcp2_conn_shutdown_stream_read(conn, 0, stream_id, 0);
    return 0;
}

static int cb_acked_stream_data_offset(ngtcp2_conn *conn, int64_t stream_id,
                                       uint64_t offset, uint64_t datalen, void *user_data,
                                       void *stream_user_data) {
    (void)conn; (void)stream_user_data;
    quic_ctx_t *c = user_data;
    qstream_t *s = qfind(c, stream_id);
    if (!s) return 0;
    /* ngtcp2 no longer references bytes below offset+datalen; compact them
     * out of the buffer so long downloads do not grow it without bound. */
    uint64_t acked = offset + datalen;
    if (acked > s->out_acked) s->out_acked = acked;
    if (s->out_len && s->out_acked >= s->out_base + s->out_len) {
        s->out_base += s->out_len;
        s->out_len = 0;
        s->out_sent = 0;
    }
    return 0;
}

static int cb_extend_max_stream_data(ngtcp2_conn *conn, int64_t stream_id,
                                     uint64_t max_data, void *user_data,
                                     void *stream_user_data) {
    (void)conn; (void)stream_id; (void)max_data; (void)user_data; (void)stream_user_data;
    return 0;
}

static int cb_extend_max_local_streams_bidi(ngtcp2_conn *conn, uint64_t max_streams,
                                            void *user_data) {
    (void)conn; (void)max_streams; (void)user_data;
    return 0;
}

static int cb_recv_version_negotiation(ngtcp2_conn *conn, const ngtcp2_pkt_hd *hd,
                                       const uint32_t *sv, size_t nsv, void *user_data) {
    (void)conn; (void)hd; (void)sv; (void)nsv; (void)user_data;
    return NGTCP2_ERR_CALLBACK_FAILURE;
}

static int cb_path_validation(ngtcp2_conn *conn, uint32_t flags, const ngtcp2_path *path,
                              const ngtcp2_path *fallback_path,
                              ngtcp2_path_validation_result res, void *user_data) {
    (void)conn; (void)flags; (void)path; (void)fallback_path; (void)res; (void)user_data;
    return 0;
}

static int cb_select_preferred_addr(ngtcp2_conn *conn, ngtcp2_path *dest,
                                    const ngtcp2_preferred_addr *paddr, void *user_data) {
    (void)conn; (void)dest; (void)paddr; (void)user_data;
    return 0; /* stay on the current path */
}

static int cb_recv_new_token(ngtcp2_conn *conn, const uint8_t *token, size_t tokenlen,
                             void *user_data) {
    (void)conn; (void)token; (void)tokenlen; (void)user_data;
    return 0;
}

static int cb_recv_rx_key(ngtcp2_conn *conn, ngtcp2_encryption_level level, void *user_data) {
    (void)conn; (void)level; (void)user_data;
    return 0;
}

static int cb_early_data_rejected(ngtcp2_conn *conn, void *user_data) {
    (void)conn; (void)user_data;
    return 0;
}

/* recv_stream_data is implemented after the request/response helpers below. */
static int cb_recv_stream_data(ngtcp2_conn *conn, uint32_t flags, int64_t stream_id,
                               uint64_t offset, const uint8_t *data, size_t datalen,
                               void *user_data, void *stream_user_data);
/* --- request dispatch -------------------------------------------------------- */

static void send_connect_response(qstream_t *s, const char *error,
                                  const quic_metadata_t *meta, size_t nmeta) {
    uint8_t buf[65536];
    size_t n = quic_connect_response_encode(error, meta, nmeta, buf, sizeof(buf));
    if (!n) return;
    qout_append(s, (const uint8_t *)QUIC_DATA_SIGNATURE, QUIC_SIGNATURE_LEN, 0);
    qout_append(s, (const uint8_t *)QUIC_DATA_VERSION, 2, 0);
    qout_append(s, buf, n, 0);
}

static void send_error_response(qstream_t *s, int status, const char *msg) {
    quic_metadata_t meta[1];
    snprintf(meta[0].key, sizeof(meta[0].key), "HttpStatus");
    snprintf(meta[0].value, sizeof(meta[0].value), "%d", status);
    send_connect_response(s, msg ? msg : "error", meta, 1);
    s->out_fin = 1;
    s->kind = QS_REJECT;
}

/* Build the origin HTTP/1.1 request head from ConnectRequest metadata. */
static int build_origin_request(qstream_t *s, int ws_mode) {
    char req[16384];
    size_t pos = 0;
    const char *method = quic_metadata_get(&s->req, "HttpMethod");
    if (!method || !*method) method = "GET";
    const char *host_header = s->host;
    if (s->rule_set && s->rule.origin.http_host_header[0])
        host_header = s->rule.origin.http_host_header;
    int n = snprintf(req + pos, sizeof(req) - pos, "%s %s HTTP/1.1\r\nHost: %s\r\n",
                     method, s->path, host_header);
    if (n <= 0 || (size_t)n >= sizeof(req) - pos) return -1;
    pos += (size_t)n;
    if (s->rule_set && s->rule.origin.http_host_header[0] && s->host[0]) {
        n = snprintf(req + pos, sizeof(req) - pos, "X-Forwarded-Host: %s\r\n", s->host);
        if (n <= 0 || (size_t)n >= sizeof(req) - pos) return -1;
        pos += (size_t)n;
    }
    if (ws_mode) {
        n = snprintf(req + pos, sizeof(req) - pos,
                     "Connection: Upgrade\r\nUpgrade: websocket\r\nSec-WebSocket-Version: 13\r\n");
        if (n <= 0 || (size_t)n >= sizeof(req) - pos) return -1;
        pos += (size_t)n;
    } else {
        /* HTTP/1.1 persists by default; asking for keep-alive lets the origin
         * keep the socket open so it can be pooled for the next request. */
        n = snprintf(req + pos, sizeof(req) - pos, "Connection: keep-alive\r\n");
        if (n <= 0 || (size_t)n >= sizeof(req) - pos) return -1;
        pos += (size_t)n;
    }
    /* Cookie merge + header forwarding */
    char cookies[2048];
    size_t cookie_len = 0;
    cookies[0] = 0;
    for (size_t i = 0; i < s->req.count; i++) {
        const char *key = s->req.metadata[i].key;
        if (strncasecmp(key, "HttpHeader:", 11) != 0) continue;
        const char *name = key + 11;
        const char *value = s->req.metadata[i].value;
        if (!strcasecmp(name, "cookie")) {
            int cn = snprintf(cookies + cookie_len, sizeof(cookies) - cookie_len, "%s%s",
                              cookie_len ? "; " : "", value);
            if (cn > 0 && (size_t)cn < sizeof(cookies) - cookie_len) cookie_len += (size_t)cn;
            continue;
        }
        if (!strcasecmp(name, "host") || !strcasecmp(name, "connection") ||
            !strcasecmp(name, "keep-alive") || !strcasecmp(name, "proxy-connection") ||
            !strcasecmp(name, "transfer-encoding") || !strcasecmp(name, "te") ||
            !strcasecmp(name, "trailer") || !strcasecmp(name, "upgrade") ||
            !strncasecmp(name, "cf-cloudflared-", 15) || !strncasecmp(name, "cf-int-", 7))
            continue;
        if (ws_mode && (!strcasecmp(name, "sec-websocket-key") ||
                        !strcasecmp(name, "sec-websocket-version") ||
                        !strcasecmp(name, "sec-websocket-extensions") ||
                        !strcasecmp(name, "sec-websocket-protocol"))) {
            /* forwarded below with the upgrade headers */
        }
        n = snprintf(req + pos, sizeof(req) - pos, "%s: %s\r\n", name, value);
        if (n > 0 && (size_t)n < sizeof(req) - pos) pos += (size_t)n;
    }
    if (cookie_len) {
        n = snprintf(req + pos, sizeof(req) - pos, "Cookie: %s\r\n", cookies);
        if (n <= 0 || (size_t)n >= sizeof(req) - pos) return -1;
        pos += (size_t)n;
    }
    if (pos + 2 >= sizeof(req)) return -1;
    memcpy(req + pos, "\r\n", 2);
    pos += 2;
    return qorigin_append(s, (const uint8_t *)req, pos, 0);
}

/* --- origin dial helpers ------------------------------------------------------ */

static int qadopt_origin(quic_ctx_t *c, qstream_t *s, int fd) {
    if (origin_conn_adopt(c->rt->origins, &s->origin, fd, &s->rule, s->host) != 0) {
        close(fd);
        return -1;
    }
    s->origin_fd = fd;
    s->origin_adopted = 1;
    if (!s->origin.ssl)
        origin_apply_keepalive(fd, s->rule_set ? s->rule.origin.tcp_keepalive_ms : 30000);
    return 0;
}

static int qdial_origin(quic_ctx_t *c, qstream_t *s, const char *host, const char *port) {
    int timeout = s->rule_set && s->rule.origin.connect_timeout_ms >= 0
                      ? s->rule.origin.connect_timeout_ms : 30000;
    s->dial = net_dial_start(&c->resolver, host, port, SOCK_STREAM, timeout);
    return s->dial ? 0 : -1;
}


/* --- path helpers (mirror edge_h2.c) ------------------------------------------- */

static int path_matches_prefix_quic(const char *path, const char *prefix) {
    if (!path || !prefix || !*prefix || *path != '/') return 0;
    path++;
    size_t prefix_len = strlen(prefix);
    if (strncmp(path, prefix, prefix_len) != 0) return 0;
    char next = path[prefix_len];
    return next == 0 || next == '/' || next == '?' || next == '#';
}

static int parse_websockify_quic(const char *path, const char *prefix, char *host,
                                 size_t host_len, char *port, size_t port_len) {
    if (!path || !prefix || !*prefix) return 0;
    if (*path != '/') return 0;
    path++;
    size_t prefix_len = strlen(prefix);
    if (strncmp(path, prefix, prefix_len) != 0) return 0;
    path += prefix_len;
    if (*path != '/') return 0;
    path++;
    const char *slash = strchr(path, '/');
    if (!slash || slash == path) return -1;
    size_t hlen = (size_t)(slash - path);
    if (hlen >= host_len) return -1;
    memcpy(host, path, hlen);
    host[hlen] = 0;
    const char *p = slash + 1;
    const char *end = p;
    while (*end && *end != '/' && *end != '?' && *end != '#') end++;
    if (end == p) return -1;
    size_t plen = (size_t)(end - p);
    if (plen >= port_len) return -1;
    memcpy(port, p, plen);
    port[plen] = 0;
    return 1;
}

/* --- VLESS (reuse vless.c) ------------------------------------------------------ */

typedef struct { quic_ctx_t *ctx; qstream_t *s; } qws_send_ctx_t;

static int qvless_connect(void *user_data, const char *host, const char *port, int socktype) {
    qws_send_ctx_t *w = user_data;
    if (w->s->dial || w->s->origin_fd >= 0) return -1;
    w->s->dial = net_dial_start(&w->ctx->resolver, host, port, socktype, 15000);
    return w->s->dial ? 0 : -1;
}

static int qvless_send_origin(void *user_data, const uint8_t *data, size_t len, int datagram) {
    qws_send_ctx_t *w = user_data;
    (void)datagram;
    return qorigin_append(w->s, data, len, 0);
}

static int qvless_send_ws(void *user_data, const uint8_t *data, size_t len) {
    qws_send_ctx_t *w = user_data;
    /* frame as binary WebSocket message toward the edge */
    uint8_t hdr[10];
    size_t hlen;
    hdr[0] = 0x82;
    if (len < 126) { hdr[1] = (uint8_t)len; hlen = 2; }
    else if (len <= 0xffff) {
        hdr[1] = 126; hdr[2] = (uint8_t)(len >> 8); hdr[3] = (uint8_t)len; hlen = 4;
    } else {
        hdr[1] = 127;
        for (int i = 0; i < 8; i++) hdr[2 + i] = (uint8_t)((uint64_t)len >> ((7 - i) * 8));
        hlen = 10;
    }
    if (qout_append(w->s, hdr, hlen, 0) != 0) return -1;
    return qout_append(w->s, data, len, 0);
}

/* --- WS frame encoding toward edge ---------------------------------------------- */

static int qws_send_binary(qstream_t *s, const uint8_t *data, size_t len) {
    uint8_t hdr[10];
    size_t hlen;
    hdr[0] = 0x82;
    if (len < 126) { hdr[1] = (uint8_t)len; hlen = 2; }
    else if (len <= 0xffff) {
        hdr[1] = 126; hdr[2] = (uint8_t)(len >> 8); hdr[3] = (uint8_t)len; hlen = 4;
    } else {
        hdr[1] = 127;
        for (int i = 0; i < 8; i++) hdr[2 + i] = (uint8_t)((uint64_t)len >> ((7 - i) * 8));
        hlen = 10;
    }
    if (qout_append(s, hdr, hlen, 0) != 0) return -1;
    return qout_append(s, data, len, 0);
}

/* --- dispatch ------------------------------------------------------------------ */

static void dispatch_connect(quic_ctx_t *c, qstream_t *s) {
    /* request host/path from metadata, like cf-tunnel's buildHTTPRequest */
    const char *host = quic_metadata_get(&s->req, "HttpHost");
    if (!host || !*host) host = s->req.dest;
    snprintf(s->host, sizeof(s->host), "%s", host ? host : "");
    const char *method = quic_metadata_get(&s->req, "HttpMethod");
    snprintf(s->method, sizeof(s->method), "%s", method && *method ? method : "GET");
    /* path from dest URL */
    const char *dest = s->req.dest;
    const char *p = strstr(dest, "://");
    p = p ? p + 3 : dest;
    const char *slash = strchr(p, '/');
    const char *q = strchr(p, '?');
    if (slash) snprintf(s->path, sizeof(s->path), "%s", slash);
    else if (q) snprintf(s->path, sizeof(s->path), "/%s", q);
    else snprintf(s->path, sizeof(s->path), "/");

    pthread_mutex_lock(c->rt->config_lock);
    ingress_config_t cfg = *c->rt->config;
    pthread_mutex_unlock(c->rt->config_lock);
    const route_t *hr = route_match(&cfg, s->host, s->path);

    int ws_type = s->req.type == QUIC_CONN_WS;

    /* local extensions first, like the h2 transport */
    if (hr && c->rt->options->vless_path && ws_type &&
        path_matches_prefix_quic(s->path, c->rt->options->vless_path)) {
        s->kind = QS_VLESS;
        send_connect_response(s, "", NULL, 0);
        return;
    }
    char ws_host[256], ws_port[16];
    if (hr && c->rt->options->websockify_path && ws_type &&
        parse_websockify_quic(s->path, c->rt->options->websockify_path, ws_host,
                              sizeof(ws_host), ws_port, sizeof(ws_port)) == 1) {
        s->kind = QS_WS;
        if (qdial_origin(c, s, ws_host, ws_port) != 0) {
            send_error_response(s, 502, "websockify dial failed");
            return;
        }
        send_connect_response(s, "", NULL, 0);
        return;
    }

    if (!hr) {
        send_error_response(s, 404, "no ingress rule matched");
        return;
    }
    s->rule = *hr;
    s->rule_set = 1;

    if (hr->service == SERVICE_STATUS) {
        s->kind = QS_STATUS;
        quic_metadata_t meta[2];
        snprintf(meta[0].key, sizeof(meta[0].key), "HttpStatus");
        snprintf(meta[0].value, sizeof(meta[0].value), "%d", hr->status_code);
        snprintf(meta[1].key, sizeof(meta[1].key), "HttpHeader:Content-Length");
        snprintf(meta[1].value, sizeof(meta[1].value), "0");
        send_connect_response(s, "", meta, 2);
        s->out_fin = 1;
        return;
    }
    if (hr->service == SERVICE_HELLO) {
        s->kind = QS_HELLO;
        quic_metadata_t meta[3];
        snprintf(meta[0].key, sizeof(meta[0].key), "HttpStatus");
        snprintf(meta[0].value, sizeof(meta[0].value), "200");
        snprintf(meta[1].key, sizeof(meta[1].key), "HttpHeader:Content-Type");
        snprintf(meta[1].value, sizeof(meta[1].value), "text/plain; charset=utf-8");
        snprintf(meta[2].key, sizeof(meta[2].key), "HttpHeader:Content-Length");
        snprintf(meta[2].value, sizeof(meta[2].value), "11");
        send_connect_response(s, "", meta, 3);
        qout_append(s, (const uint8_t *)"hello world", 11, 1);
        return;
    }
    if (s->req.type == QUIC_CONN_TCP) {
        if (hr->service != SERVICE_TCP && hr->service != SERVICE_TCP_WS) {
            send_error_response(s, 502, "tcp connect to non-tcp service");
            return;
        }
        s->kind = QS_TCP;
        if (qdial_origin(c, s, hr->host, hr->port) != 0) {
            send_error_response(s, 502, "origin dial failed");
            return;
        }
        /* raw TCP: ack with empty ConnectResponse after dial completes */
        return;
    }
    if (hr->service == SERVICE_TCP || hr->service == SERVICE_TCP_WS) {
        /* ssh/rdp/smb/tcp over WebSocket: frame layer both directions */
        if (!ws_type) {
            send_error_response(s, 502, "tcp service requires websocket");
            return;
        }
        s->kind = QS_WS;
        if (qdial_origin(c, s, hr->host, hr->port) != 0) {
            send_error_response(s, 502, "origin dial failed");
            return;
        }
        /* 101 upgrade ack with Sec-WebSocket-Accept when a key was sent */
        const char *key = NULL;
        for (size_t i = 0; i < s->req.count; i++)
            if (!strcasecmp(s->req.metadata[i].key, "HttpHeader:Sec-WebSocket-Key"))
                key = s->req.metadata[i].value;
        quic_metadata_t meta[4];
        size_t n = 0;
        snprintf(meta[n].key, sizeof(meta[n].key), "HttpStatus");
        snprintf(meta[n].value, sizeof(meta[n].value), "101");
        n++;
        if (key && *key) {
            char accept[128];
            websocket_accept(key, accept, sizeof(accept));
            snprintf(meta[n].key, sizeof(meta[n].key), "HttpHeader:Connection");
            snprintf(meta[n].value, sizeof(meta[n].value), "Upgrade");
            n++;
            snprintf(meta[n].key, sizeof(meta[n].key), "HttpHeader:Upgrade");
            snprintf(meta[n].value, sizeof(meta[n].value), "websocket");
            n++;
            snprintf(meta[n].key, sizeof(meta[n].key), "HttpHeader:Sec-WebSocket-Accept");
            snprintf(meta[n].value, sizeof(meta[n].value), "%s", accept);
            n++;
        }
        send_connect_response(s, "", meta, n);
        s->ws_head_sent = 1;
        return;
    }
    /* HTTP/HTTPS/UNIX services */
    s->kind = QS_HTTP;
    if (hr->service == SERVICE_UNIX || hr->service == SERVICE_UNIX_TLS) {
        int fd = origin_dial_unix(hr->host);
        if (fd < 0 || qadopt_origin(c, s, fd) != 0) {
            send_error_response(s, 502, "unix origin dial failed");
            return;
        }
    } else {
        int pooled_fd = -1;
        if (hr->service == SERVICE_HTTP && !ws_type)
            pooled_fd = origin_pool_take(c->rt->origins, hr->host, hr->port,
                                         hr->origin.keepalive_timeout_ms);
        if (pooled_fd >= 0) {
            if (qadopt_origin(c, s, pooled_fd) != 0) {
                send_error_response(s, 502, "origin adopt failed");
                return;
            }
            s->pooled = 1;
        } else if (qdial_origin(c, s, hr->host, hr->port) != 0) {
            send_error_response(s, 502, "origin dial failed");
            return;
        }
    }
    if (build_origin_request(s, ws_type) != 0) {
        send_error_response(s, 502, "request build failed");
        return;
    }
}


/* --- HTTP response parsing ------------------------------------------------------ */

/* Emit the ConnectResponse head from an origin HTTP/1.1 response head. */
static int emit_response_head(qstream_t *s, char *head) {
    char *line_end = strstr(head, "\r\n");
    if (!line_end) return -1;
    *line_end = 0;
    int status = 502;
    sscanf(head, "HTTP/%*s %d", &status);
    s->resp_status = status;
    quic_metadata_t meta[64];
    size_t n = 0;
    snprintf(meta[n].key, sizeof(meta[n].key), "HttpStatus");
    snprintf(meta[n].value, sizeof(meta[n].value), "%d", status);
    n++;
    char *p = line_end + 2;
    while (*p && n < 64) {
        char *e = strstr(p, "\r\n");
        if (!e || e == p) break;
        *e = 0;
        char *colon = strchr(p, ':');
        if (colon) {
            *colon = 0;
            char *name = p;
            char *value = colon + 1;
            while (*value == ' ' || *value == '\t') value++;
            if (!strcasecmp(name, "content-length")) {
                char *endp = NULL;
                unsigned long long v = strtoull(value, &endp, 10);
                if (endp && endp != value) {
                    s->resp_has_cl = 1;
                    s->resp_content_length = (size_t)v;
                }
            } else if (!strcasecmp(name, "transfer-encoding")) {
                if (strncasecmp(value, "chunked", 7) == 0) {
                    s->resp_chunked = 1;
                    s->resp_has_cl = 0;
                }
            } else if (!strcasecmp(name, "connection")) {
                /* case-insensitive substring check without GNU strcasestr */
                for (const char *v = value; *v; v++) {
                    if (strncasecmp(v, "close", 5) == 0) { s->resp_conn_close = 1; break; }
                }
            }
            int hop = !strcasecmp(name, "connection") || !strcasecmp(name, "keep-alive") ||
                      !strcasecmp(name, "proxy-authenticate") ||
                      !strcasecmp(name, "proxy-authorization") ||
                      !strcasecmp(name, "proxy-connection") || !strcasecmp(name, "te") ||
                      !strcasecmp(name, "trailer") || !strcasecmp(name, "transfer-encoding");
            int upgrade_hdr = !strcasecmp(name, "upgrade") ||
                              !strcasecmp(name, "sec-websocket-accept");
            int control = name[0] == ':' || !strncasecmp(name, "cf-int-", 7) ||
                          !strncasecmp(name, "cf-cloudflared-", 15) ||
                          !strncasecmp(name, "cf-proxy-", 9);
            if ((!hop && !control) || upgrade_hdr) {
                snprintf(meta[n].key, sizeof(meta[n].key), "HttpHeader:%s", name);
                snprintf(meta[n].value, sizeof(meta[n].value), "%s", value);
                n++;
            }
        }
        p = e + 2;
    }
    send_connect_response(s, "", meta, n);
    return 0;
}

static int qbody_emit(qstream_t *s, const uint8_t *data, size_t len, int *done) {
    *done = 0;
    if (s->resp_has_cl) {
        size_t remaining = s->resp_content_length - s->resp_body_sent;
        if (len > remaining) len = remaining;
        s->resp_body_sent += len;
        *done = s->resp_body_sent >= s->resp_content_length;
    }
    if (len && qout_append(s, data, len, 0) != 0) return -1;
    if (*done) s->out_fin = 1;
    return 0;
}

static int qchunked_emit(qstream_t *s, const uint8_t *data, size_t len, int *done) {
    *done = 0;
    size_t i = 0;
    while (i < len) {
        if (s->chunk_state == 0 || s->chunk_state == 3) {
            while (i < len && data[i] != '\n') {
                if (s->chunk_line_len + 1 >= sizeof(s->chunk_line)) return -1;
                s->chunk_line[s->chunk_line_len++] = (char)data[i++];
            }
            if (i >= len) return 0;
            i++;
            size_t ll = s->chunk_line_len;
            if (ll && s->chunk_line[ll - 1] == '\r') ll--;
            s->chunk_line[ll] = 0;
            s->chunk_line_len = 0;
            if (s->chunk_state == 3) {
                if (ll == 0) { *done = 1; s->out_fin = 1; return 0; }
                continue;
            }
            char *semi = strchr(s->chunk_line, ';');
            if (semi) *semi = 0;
            char *endp = NULL;
            unsigned long long sz = strtoull(s->chunk_line, &endp, 16);
            if (!endp || endp == s->chunk_line) return -1;
            if (sz == 0) { s->chunk_state = 3; continue; }
            s->chunk_remaining = (size_t)sz;
            s->chunk_state = 1;
        } else if (s->chunk_state == 1) {
            size_t take = len - i;
            if (take > s->chunk_remaining) take = s->chunk_remaining;
            if (take && qout_append(s, data + i, take, 0) != 0) return -1;
            i += take;
            s->chunk_remaining -= take;
            if (!s->chunk_remaining) s->chunk_state = 2;
        } else {
            if (data[i] == '\r') { i++; continue; }
            if (data[i] == '\n') { i++; s->chunk_state = 0; continue; }
            return -1;
        }
    }
    return 0;
}

static void qresponse_complete(quic_ctx_t *c, qstream_t *s) {
    int reuse = s->rule_set && s->rule.service == SERVICE_HTTP && !s->origin.ssl &&
                s->origin_fd >= 0 && s->rule.origin.keepalive_connections > 0 &&
                s->rule.origin.keepalive_timeout_ms > 0 && !s->resp_conn_close &&
                (s->resp_has_cl || s->resp_chunked);
    if (reuse) {
        int fd = s->origin_fd;
        s->origin_fd = -1;
        s->origin.fd = -1;
        origin_pool_put(c->rt->origins, s->rule.host, s->rule.port, fd,
                        s->rule.origin.keepalive_timeout_ms, s->rule.origin.keepalive_connections);
    } else {
        origin_conn_close(&s->origin);
        s->origin_fd = -1;
    }
    s->out_fin = 1;
}

/* Process origin response bytes for an HTTP stream. */
static void http_origin_data(quic_ctx_t *c, qstream_t *s, const uint8_t *buf, size_t n) {
    if (!s->resp_head_done) {
        if (buffer_append(&s->origin_in, &s->origin_in_len, &s->origin_in_cap,
                          QUIC_ORIGIN_BUFFER_LIMIT, buf, n) != 0) {
            send_error_response(s, 502, "origin response head too large");
            origin_conn_close(&s->origin);
            s->origin_fd = -1;
            return;
        }
        uint8_t *end = NULL;
        for (size_t j = 3; j < s->origin_in_len; j++) {
            if (s->origin_in[j - 3] == '\r' && s->origin_in[j - 2] == '\n' &&
                s->origin_in[j - 1] == '\r' && s->origin_in[j] == '\n') {
                end = s->origin_in + j + 1;
                break;
            }
        }
        if (!end) return;
        size_t head_len = (size_t)(end - s->origin_in);
        char hdrbuf[QUIC_ORIGIN_BUFFER_LIMIT + 1];
        memcpy(hdrbuf, s->origin_in, head_len);
        hdrbuf[head_len] = 0;
        size_t body_len = s->origin_in_len - head_len;
        const uint8_t *body = s->origin_in + head_len;
        if (emit_response_head(s, hdrbuf) != 0) {
            send_error_response(s, 502, "bad origin response");
            origin_conn_close(&s->origin);
            s->origin_fd = -1;
            return;
        }
        s->resp_head_done = 1;
        s->origin_in_len = 0;
        int done = 0;
        if (s->resp_chunked) {
            if (qchunked_emit(s, body, body_len, &done) != 0) {
                s->reset = 1;
                return;
            }
        } else if (qbody_emit(s, body, body_len, &done) != 0) {
            s->reset = 1;
            return;
        }
        if (!done && s->resp_has_cl && s->resp_content_length == 0) done = 1;
        if (done) qresponse_complete(c, s);
        return;
    }
    int done = 0;
    if (s->resp_chunked) {
        if (qchunked_emit(s, buf, n, &done) != 0) { s->reset = 1; return; }
    } else if (s->resp_has_cl) {
        if (qbody_emit(s, buf, n, &done) != 0) { s->reset = 1; return; }
    } else {
        if (qout_append(s, buf, n, 0) != 0) { s->reset = 1; return; }
    }
    if (done) qresponse_complete(c, s);
}

/* --- control stream ------------------------------------------------------------- */

static void control_send_registration(quic_ctx_t *c) {
    qstream_t *s = qfind(c, c->control_id);
    if (!s) return;
    tunnel_auth_t auth = {.account_tag = c->rt->token->account_tag,
                          .tunnel_secret = c->rt->token->tunnel_secret,
                          .tunnel_secret_len = c->rt->token->tunnel_secret_len};
    static const char *const features[] = {"allow_remote_config"};
    conn_options_t opts = {.client_id = c->rt->client_id,
                           .version = MINI_VERSION,
                           .arch = "linux",
                           .features = features,
                           .feature_count = 1,
                           .compression_quality = 0,
                           .replace_existing = false,
                           .num_previous_attempts = (uint8_t)(c->attempt > 255 ? 255 : c->attempt)};
    uint8_t reg[8192];
    size_t reg_len = 0;
    if (control_stream_encode_register(&auth, c->rt->token->tunnel_id, 16,
                                       (uint8_t)c->index, &opts, reg, sizeof(reg),
                                       &reg_len) != 0) {
        LOG_ERROR("conn=%u failed to encode quic registration", c->index);
        c->stopping = 1;
        return;
    }
    LOG_INFO("conn=%u quic control stream: sending registration (%zu bytes)", c->index, reg_len);
    qout_append(s, reg, reg_len, 0);
}

static void rpc_apply_config(quic_ctx_t *c, qstream_t *s);

static void control_handle_data(quic_ctx_t *c, qstream_t *s, const uint8_t *data, size_t len) {
    if (buffer_append(&s->ctrl_in, &s->ctrl_in_len, &s->ctrl_in_cap, 64 * 1024, data, len) != 0)
        return;
    size_t pos = 0;
    while (pos < s->ctrl_in_len) {
        size_t msg = capnp_wire_message_size(s->ctrl_in + pos, s->ctrl_in_len - pos);
        if (!msg) break;
        /* The edge bootstraps our CloudflaredServer on the control stream as
         * its liveness probe; answer with the capability or the tunnel is
         * marked degraded. Also serve any RPC calls the edge places here. */
        {
            capnp_reader_t r;
            if (capnp_read_message(s->ctrl_in + pos, msg, &r) == 0) {
                size_t root; uint16_t dw, pc;
                if (capnp_read_struct_ptr(&r, 0, &root, &dw, &pc) == 0) {
                    uint16_t which = capnp_read_uint16(&r, root, 0);
                    if (which == 8) { /* Bootstrap */
                        uint32_t answer_id = capnp_read_uint32(&r, root, 0);
                        uint8_t reply[512];
                        size_t n = quic_rpc_bootstrap_reply(answer_id, reply, sizeof(reply));
                        if (n) qout_append(s, reply, n, 0);
                        pos += msg;
                        continue;
                    }
                    if (which == 2) { /* Call (e.g. updateConfiguration) */
                        uint8_t out[16384]; size_t out_len = 0; int config_ready = 0;
                        quic_rpc_server_feed(&s->rpc, s->ctrl_in + pos, msg,
                                             out, sizeof(out), &out_len, &config_ready);
                        if (out_len) qout_append(s, out, out_len, 0);
                        if (config_ready) rpc_apply_config(c, s);
                        pos += msg;
                        continue;
                    }
                }
            }
        }
        registration_result_t rr;
        if (control_stream_decode_response(s->ctrl_in + pos, msg, &rr) == 0) {
            if (rr.is_bootstrap) {
                /* edge resolved our CloudflaredServer bootstrap; nothing to do */
            } else if (rr.unregister_ack) {
                c->unregister_acked = 1;
                LOG_INFO("conn=%u unregistered tunnel connection", c->index);
            } else if (rr.success) {
                c->registered = 1;
                LOG_INFO("conn=%u registered location=%s", c->index, rr.location);
                LOG_INFO("registered: uuid=%s location=%s remote=%d", rr.uuid, rr.location,
                         rr.tunnel_is_remote);
                pthread_mutex_lock(c->rt->selector_lock);
                transport_note_registered(c->rt->selector, TRANSPORT_QUIC, monotonic_ms());
                pthread_mutex_unlock(c->rt->selector_lock);
            } else if (rr.error[0]) {
                LOG_ERROR("conn=%u registration error: %s retry=%d", c->index, rr.error,
                          rr.should_retry);
                c->stopping = 1;
                if (!rr.should_retry && !strstr(rr.error, "EDUPCONN") &&
                    !strstr(rr.error, "Duplicate") && !strstr(rr.error, "duplicate"))
                    atomic_store(c->rt->fatal_error, 1);
            }
        }
        pos += msg;
    }
    if (pos) {
        memmove(s->ctrl_in, s->ctrl_in + pos, s->ctrl_in_len - pos);
        s->ctrl_in_len -= pos;
    }
}

/* --- RPC stream (config push) ---------------------------------------------------- */

static void rpc_apply_config(quic_ctx_t *c, qstream_t *s) {
    int version = 0;
    char err[256] = {0};
    ingress_config_t *next = calloc(1, sizeof(*next));
    int ok = 0;
    if (next) {
        pthread_mutex_lock(c->rt->config_lock);
        next->defaults = c->rt->config->defaults;
        next->version = c->rt->config->version;
        pthread_mutex_unlock(c->rt->config_lock);
        /* QUIC push: version is an RPC parameter, config Data is bare JSON */
        char *wrapped = malloc(s->rpc.config_json_len + 64);
        if (wrapped) {
            int n = snprintf(wrapped, s->rpc.config_json_len + 64,
                             "{\"version\":%d,\"config\":", s->rpc.config_version);
            memcpy(wrapped + n, s->rpc.config_json, s->rpc.config_json_len);
            size_t total = (size_t)n + s->rpc.config_json_len;
            wrapped[total++] = '}';
            ok = config_parse_remote(wrapped, total, next, &version, err, sizeof(err)) == 0;
            free(wrapped);
        }
        if (ok) {
            pthread_mutex_lock(c->rt->config_lock);
            if (version > c->rt->config->version) {
                ingress_clear(c->rt->config);
                *c->rt->config = *next;
                LOG_INFO("applied remote config version=%d routes=%zu", version, next->count);
            } else {
                version = c->rt->config->version;
            }
            pthread_mutex_unlock(c->rt->config_lock);
        }
        ingress_clear(next);
        free(next);
    }
    uint8_t reply[2048];
    size_t n = quic_rpc_config_reply(&s->rpc, ok ? version : s->rpc.config_version,
                                     ok ? "" : err, reply, sizeof(reply));
    if (n) qout_append(s, reply, n, 0);
}

static void rpc_stream_data(quic_ctx_t *c, qstream_t *s, const uint8_t *data, size_t len) {
    uint8_t out[16384];
    size_t out_len = 0;
    int config_ready = 0;
    if (quic_rpc_server_feed(&s->rpc, data, len, out, sizeof(out), &out_len, &config_ready) < 0) {
        LOG_ERROR("conn=%u malformed rpc stream data", c->index);
        s->reset = 1;
        return;
    }
    if (out_len) qout_append(s, out, out_len, 0);
    if (config_ready) rpc_apply_config(c, s);
}

/* --- recv_stream_data -------------------------------------------------------------- */

static void ws_stream_data(quic_ctx_t *c, qstream_t *s, const uint8_t *data, size_t len) {
    if (buffer_append(&s->ws_in, &s->ws_in_len, &s->ws_in_cap, QUIC_WS_BUFFER, data, len) != 0) {
        s->reset = 1;
        return;
    }
    for (;;) {
        uint8_t *plain = malloc(QUIC_WS_BUFFER);
        if (!plain) { s->reset = 1; return; }
        size_t used = 0;
        int opcode = 0;
        ssize_t n = ws_read_frame(s->ws_in, s->ws_in_len, &used, plain, QUIC_WS_BUFFER, &opcode);
        if (n == 0 && used == 0) { free(plain); break; }
        if (n < 0 || opcode == 0x8) {
            if (n < 0) s->reset = 1;
            else {
                origin_conn_close(&s->origin);
                s->origin_fd = -1;
                const uint8_t close_frame[] = {0x88, 0};
                qout_append(s, close_frame, sizeof(close_frame), 1);
            }
            s->ws_in_len = 0;
            free(plain);
            break;
        }
        if (opcode == 0x9) {
            uint8_t pong[2] = {0x8a, (uint8_t)n};
            qout_append(s, pong, 2, 0);
            if (n) qout_append(s, plain, (size_t)n, 0);
        } else if (opcode == 0x2 || opcode == 0x1 || opcode == 0x0) {
            if (s->kind == QS_VLESS) {
                qws_send_ctx_t w = {.ctx = c, .s = s};
                if (vless_handle_client_data(&s->vless, (int)s->id, plain, (size_t)n,
                                             qvless_connect, qvless_send_origin, &w,
                                             qvless_send_ws, &w) != 0)
                    s->reset = 1;
            } else if (s->origin_fd >= 0 || s->dial) {
                if (qorigin_append(s, plain, (size_t)n, 0) != 0) s->reset = 1;
            }
        }
        memmove(s->ws_in, s->ws_in + used, s->ws_in_len - used);
        s->ws_in_len -= used;
        free(plain);
        if (s->reset) break;
    }
}

static int cb_recv_stream_data(ngtcp2_conn *conn, uint32_t flags, int64_t stream_id,
                               uint64_t offset, const uint8_t *data, size_t datalen,
                               void *user_data, void *stream_user_data) {
    (void)conn; (void)offset; (void)stream_user_data;
    quic_ctx_t *c = user_data;
    qstream_t *s = qfind(c, stream_id);
    if (!s) return 0;
    int fin = (flags & NGTCP2_STREAM_DATA_FLAG_FIN) != 0;

    if (s->kind == QS_NEW) {
        if (buffer_append(&s->in, &s->in_len, &s->in_cap, 1024 * 1024, data, datalen) != 0)
            return NGTCP2_ERR_CALLBACK_FAILURE;
        if (!s->sig_done) {
            if (s->in_len < QUIC_SIGNATURE_LEN) return 0;
            if (!memcmp(s->in, QUIC_DATA_SIGNATURE, QUIC_SIGNATURE_LEN)) {
                s->sig_done = 1;
                memmove(s->in, s->in + QUIC_SIGNATURE_LEN, s->in_len - QUIC_SIGNATURE_LEN);
                s->in_len -= QUIC_SIGNATURE_LEN;
            } else if (!memcmp(s->in, QUIC_RPC_SIGNATURE, QUIC_SIGNATURE_LEN)) {
                s->sig_done = 1;
                s->kind = QS_RPC;
                quic_rpc_server_init(&s->rpc);
                memmove(s->in, s->in + QUIC_SIGNATURE_LEN, s->in_len - QUIC_SIGNATURE_LEN);
                s->in_len -= QUIC_SIGNATURE_LEN;
            } else {
                LOG_ERROR("conn=%u quic stream %lld unknown signature", c->index,
                          (long long)stream_id);
                return NGTCP2_ERR_CALLBACK_FAILURE;
            }
        }
        if (s->kind == QS_RPC) {
            rpc_stream_data(c, s, s->in, s->in_len);
            s->in_len = 0;
            if (fin) s->client_eof = 1;
            return 0;
        }
        /* data stream: 2-byte version then capnp ConnectRequest. The edge uses
         * "01" for eyeball requests and 0x0000 for management probes; accept
         * both rather than tearing down the connection. Consume the version
         * exactly once — re-reading it on later chunks would corrupt the buffer. */
        if (!s->version_done) {
            if (s->in_len < 2) return 0;
            if (memcmp(s->in, QUIC_DATA_VERSION, 2) != 0) {
                LOG_DEBUG("conn=%u quic stream %lld non-01 version %02x%02x (management?)",
                          c->index, (long long)stream_id, s->in[0], s->in[1]);
            }
            s->req_version[0] = s->in[0];
            s->req_version[1] = s->in[1];
            memmove(s->in, s->in + 2, s->in_len - 2);
            s->in_len -= 2;
            s->version_done = 1;
        }
        size_t msg = capnp_wire_message_size(s->in, s->in_len);
        if (!msg) return 0;
        if (quic_connect_request_decode(s->in, msg, &s->req) != 0) {
            char hx[1601]; size_t k;
            for (k = 0; k < msg && k < 800; k++) sprintf(hx + k*2, "%02x", s->in[k]);
            hx[k*2] = 0;
            LOG_ERROR("conn=%u quic stream %lld bad ConnectRequest msg=%zu raw=%s",
                      c->index, (long long)stream_id, msg, hx);
            return NGTCP2_ERR_CALLBACK_FAILURE;
        }
        memmove(s->in, s->in + msg, s->in_len - msg);
        s->in_len -= msg;
        s->head_done = 1;
        dispatch_connect(c, s);
        /* leftover bytes are body */
        if (s->in_len && !s->reset) {
            if (s->kind == QS_HTTP || s->kind == QS_TCP)
                qorigin_append(s, s->in, s->in_len, 0);
            else if (s->kind == QS_WS || s->kind == QS_VLESS)
                ws_stream_data(c, s, s->in, s->in_len);
            s->in_len = 0;
        }
        if (fin) s->client_eof = 1;
        return 0;
    }

    if (s->kind == QS_CONTROL) {
        control_handle_data(c, s, data, datalen);
        if (fin) c->stopping = 1;
        return 0;
    }
    if (s->kind == QS_RPC) {
        rpc_stream_data(c, s, data, datalen);
        if (fin) s->client_eof = 1;
        return 0;
    }
    if (s->reset) return 0;
    if (s->kind == QS_HTTP || s->kind == QS_TCP) {
        if (qorigin_append(s, data, datalen, 0) != 0) s->reset = 1;
    } else if (s->kind == QS_WS || s->kind == QS_VLESS) {
        ws_stream_data(c, s, data, datalen);
    }
    if (fin) s->client_eof = 1;
    return 0;
}

/* --- origin pump ------------------------------------------------------------------ */

static void pump_origins_quic(quic_ctx_t *c) {
    for (qstream_t *s = c->streams; s; s = s->next) {
        if (s->reset) continue;
        if (s->kind == QS_HTTP && s->origin_fd >= 0) {
        }
        /* dial completion */
        if (s->dial) {
            int fd = -1;
            int n = net_dial_step(s->dial, &fd);
            if (n == 0) continue;
            net_dial_destroy(s->dial);
            s->dial = NULL;
            if (n < 0) {
                if (s->kind == QS_HTTP && !s->resp_head_done)
                    send_error_response(s, 502, "origin dial failed");
                else if (s->kind == QS_TCP || s->kind == QS_WS)
                    send_error_response(s, 502, "origin dial failed");
                else s->reset = 1;
                continue;
            }
            if (s->kind == QS_VLESS || (s->kind == QS_WS && !s->rule_set)) {
                s->origin_fd = fd;
                s->origin.fd = fd;
                origin_apply_keepalive(fd, 30000);
            } else if (qadopt_origin(c, s, fd) != 0) {
                send_error_response(s, 502, "origin tls setup failed");
                continue;
            }
            if (s->kind == QS_TCP) {
                /* raw TCP: empty ConnectResponse ack, then bidirectional pump */
                send_connect_response(s, "", NULL, 0);
            }
        }
        /* TLS handshake */
        if (s->origin.ssl && s->origin.tls_handshaking) {
            int n = origin_tls_step(&s->origin);
            if (n < 0) {
                send_error_response(s, 502, "origin tls handshake failed");
                continue;
            }
            if (n == 0) continue;
        }
        if (s->origin_fd < 0) continue;
        if (s->kind == QS_HTTP) {
        }
        /* flush origin-bound bytes */
        while (s->to_origin_sent < s->to_origin_len) {
            ssize_t n = origin_send(&s->origin, s->to_origin + s->to_origin_sent,
                                    s->to_origin_len - s->to_origin_sent);
            if (n < 0) {
                if (errno == EAGAIN || errno == EINTR) break;
                s->reset = 1;
                break;
            }
            s->to_origin_sent += (size_t)n;
        }
        if (s->to_origin_sent == s->to_origin_len && s->to_origin_len) {
            s->to_origin_len = 0;
            s->to_origin_sent = 0;
        }
        if (s->client_eof && !s->origin_write_closed && s->to_origin_len == 0 &&
            !s->origin.tls_handshaking && s->kind != QS_HTTP &&
            !(s->kind == QS_VLESS && vless_is_udp(&s->vless))) {
            /* HTTP requests carry their own framing; half-closing here races
             * the request flush when FIN arrives with the ConnectRequest. */
            shutdown(s->origin_fd, SHUT_WR);
            s->origin_write_closed = 1;
        }
        /* read origin response; leave headroom so qout_append can grow the
         * buffer without hitting the in-flight realloc guard. */
        if (s->out_len - s->out_sent >= QUIC_EDGE_QUEUE_HIGH) continue;
        if (s->out_len + 32768 > s->out_cap) {
            int in_flight = s->out_sent > 0 && s->out_acked < s->out_base + s->out_sent;
            if (in_flight) continue; /* wait for acks to drain before growing */
        }
        uint8_t buf[16384];
        ssize_t n = origin_recv(&s->origin, buf, sizeof(buf));
        if (n > 0) {
            if (s->kind == QS_HTTP) {
                http_origin_data(c, s, buf, (size_t)n);
            } else if (s->kind == QS_WS) {
                if (qws_send_binary(s, buf, (size_t)n) != 0) s->reset = 1;
            } else if (s->kind == QS_VLESS) {
                qws_send_ctx_t w = {.ctx = c, .s = s};
                if (vless_send_origin_data(&s->vless, buf, (size_t)n, qvless_send_ws, &w) != 0)
                    s->reset = 1;
            } else if (s->kind == QS_TCP) {
                if (qout_append(s, buf, (size_t)n, 0) != 0) s->reset = 1;
            }
        } else if (n == 0) {
            if (s->kind == QS_WS) {
                const uint8_t close_frame[] = {0x88, 0};
                qout_append(s, close_frame, sizeof(close_frame), 0);
            }
            s->out_fin = 1;
            origin_conn_close(&s->origin);
            s->origin_fd = -1;
        } else if (errno != EAGAIN && errno != EINTR) {
            s->out_fin = 1;
            origin_conn_close(&s->origin);
            s->origin_fd = -1;
        }
    }
}

/* --- packet output ------------------------------------------------------------------ */

static int send_packet(quic_ctx_t *c, const uint8_t *data, size_t len) {
    ssize_t n = send(c->fd, data, len, MSG_NOSIGNAL);
    if (n < 0) {
        if (errno == EAGAIN || errno == EWOULDBLOCK || errno == EINTR) return 0;
        return -1;
    }
    return 0;
}

static void flush_edge_streams(quic_ctx_t *c) {
    uint64_t ts = quic_now();
    for (qstream_t *s = c->streams; s; s = s->next) {
        if (s->reset) {
            ngtcp2_conn_shutdown_stream(c->conn, 0, s->id, 0);
            continue;
        }
        /* Compact consumed bytes before appending more: writev_stream may
         * retain vec.base until the data is acked, so the buffer must not be
         * reset or realloc'd while a prefix is still in flight. Compacting
         * here (between writev calls, before new appends) is safe only when
         * nothing is in flight; otherwise leave the prefix in place. */
        while (s->out_sent < s->out_len || (s->out_fin && !s->fin_sent)) {
            ngtcp2_vec vec;
            vec.base = s->out + s->out_sent;
            vec.len = s->out_len - s->out_sent;
            uint32_t flags = NGTCP2_WRITE_STREAM_FLAG_NONE;
            if (s->out_fin && s->out_sent == s->out_len) flags |= NGTCP2_WRITE_STREAM_FLAG_FIN;
            ngtcp2_ssize pdatalen = 0;
            ngtcp2_ssize n = ngtcp2_conn_writev_stream(c->conn, &c->ps.path, NULL, c->txbuf,
                                                       sizeof(c->txbuf), &pdatalen, flags,
                                                       s->id, &vec, vec.len ? 1 : 0, ts);
            if (n == NGTCP2_ERR_STREAM_DATA_BLOCKED || n == NGTCP2_ERR_STREAM_SHUT_WR) break;
            if (n < 0) {
                LOG_ERROR("conn=%u writev_stream failed: %s", c->index, ngtcp2_strerror((int)n));
                c->stopping = 1;
                return;
            }
            if (n > 0) {
                if (send_packet(c, c->txbuf, (size_t)n) != 0) { c->stopping = 1; return; }
            }
            if (pdatalen > 0) s->out_sent += (size_t)pdatalen;
            if ((flags & NGTCP2_WRITE_STREAM_FLAG_FIN) && pdatalen == (ngtcp2_ssize)vec.len)
                s->fin_sent = 1;
            if (n == 0) break;
            if (pdatalen == 0 && !(flags & NGTCP2_WRITE_STREAM_FLAG_FIN)) break;
        }
        /* Do NOT reset out_len/out_sent here: ngtcp2 keeps vec.base until the
         * stream data is acknowledged and retransmits from it on loss. The
         * buffer is reclaimed in cb_acked_stream_data_offset instead. */
    }
}

static void write_packets(quic_ctx_t *c) {
    uint64_t ts = quic_now();
    for (;;) {
        ngtcp2_ssize n = ngtcp2_conn_write_pkt(c->conn, &c->ps.path, NULL, c->txbuf,
                                               sizeof(c->txbuf), ts);
        if (n < 0) {
            LOG_ERROR("conn=%u write_pkt failed: %s", c->index, ngtcp2_strerror((int)n));
            c->stopping = 1;
            return;
        }
        if (n == 0) break;
        if (send_packet(c, c->txbuf, (size_t)n) != 0) { c->stopping = 1; return; }
    }
}

/* --- connection setup -------------------------------------------------------------- */

static SSL_CTX *quic_tls_context(const char *cacert) {
    SSL_CTX *ctx = SSL_CTX_new(TLS_client_method());
    if (!ctx) return NULL;
    SSL_CTX_set_min_proto_version(ctx, TLS1_3_VERSION);
    SSL_CTX_set_verify(ctx, SSL_VERIFY_PEER, NULL);
    X509_STORE *store = SSL_CTX_get_cert_store(ctx);
    if (cacert && *cacert) {
        if (X509_STORE_load_locations(store, cacert, NULL) != 1) {
            LOG_ERROR("failed to load --cacert %s", cacert);
            SSL_CTX_free(ctx);
            return NULL;
        }
    } else {
        if (SSL_CTX_set_default_verify_paths(ctx) != 1)
            LOG_INFO("system CA store unavailable; trusting embedded Cloudflare CAs only");
        BIO *bio = BIO_new_mem_buf(CLOUDFLARE_CA_PEM, -1);
        int added = 0;
        if (bio) {
            X509 *cert;
            while ((cert = PEM_read_bio_X509(bio, NULL, NULL, NULL)) != NULL) {
                if (X509_STORE_add_cert(store, cert) == 1) added++;
                X509_free(cert);
            }
            BIO_free(bio);
        }
        if (!added) {
            SSL_CTX_free(ctx);
            return NULL;
        }
    }
    return ctx;
}

static int quic_udp_socket(const edge_addr_t *addr, ngtcp2_addr *local, ngtcp2_addr *remote,
                           struct sockaddr_storage *local_ss, struct sockaddr_storage *remote_ss) {
    int family = addr->addr.ss_family;
    int fd = socket(family, SOCK_DGRAM, 0);
    if (fd < 0) return -1;
    struct sockaddr_storage bind_ss;
    memset(&bind_ss, 0, sizeof(bind_ss));
    bind_ss.ss_family = family;
    socklen_t bind_len = family == AF_INET ? sizeof(struct sockaddr_in) : sizeof(struct sockaddr_in6);
    if (bind(fd, (struct sockaddr *)&bind_ss, bind_len) != 0) { close(fd); return -1; }
    if (connect(fd, (const struct sockaddr *)&addr->addr, addr->len) != 0) { close(fd); return -1; }
    socklen_t sl = sizeof(*local_ss);
    if (getsockname(fd, (struct sockaddr *)local_ss, &sl) != 0) { close(fd); return -1; }
    memcpy(remote_ss, &addr->addr, addr->len);
    ngtcp2_addr_init(local, (struct sockaddr *)local_ss, sl);
    ngtcp2_addr_init(remote, (struct sockaddr *)remote_ss, addr->len);
    int flags = fcntl(fd, F_GETFL, 0);
    if (flags >= 0) fcntl(fd, F_SETFL, flags | O_NONBLOCK);
    return fd;
}

/* Returns 1 if the connection registered successfully during its lifetime. */
static int run_quic_once(quic_runtime_t *rt, unsigned index, unsigned attempt,
                         size_t addr_index) {
    quic_ctx_t c;
    memset(&c, 0, sizeof(c));
    c.rt = rt;
    c.index = index;
    c.attempt = attempt;
    c.control_id = -1;
    c.fd = -1;
    const edge_addr_t *addr = &rt->edges[addr_index];
    struct sockaddr_storage local_ss, remote_ss;
    ngtcp2_addr local, remote;
    c.fd = quic_udp_socket(addr, &local, &remote, &local_ss, &remote_ss);
    if (c.fd < 0) {
        LOG_ERROR("conn=%u quic udp socket failed: %s", index, strerror(errno));
        return 0;
    }
    int result = 0;
    ngtcp2_callbacks callbacks;
    memset(&callbacks, 0, sizeof(callbacks));
    callbacks.client_initial = ngtcp2_crypto_client_initial_cb;
    callbacks.recv_crypto_data = cb_recv_crypto_data;
    callbacks.handshake_completed = cb_handshake_completed;
    callbacks.recv_version_negotiation = cb_recv_version_negotiation;
    callbacks.recv_retry = ngtcp2_crypto_recv_retry_cb;
    callbacks.encrypt = ngtcp2_crypto_encrypt_cb;
    callbacks.decrypt = ngtcp2_crypto_decrypt_cb;
    callbacks.hp_mask = ngtcp2_crypto_hp_mask_cb;
    callbacks.recv_stream_data = cb_recv_stream_data;
    callbacks.acked_stream_data_offset = cb_acked_stream_data_offset;
    callbacks.stream_open = cb_stream_open;
    callbacks.stream_close2 = cb_stream_close;
    callbacks.stream_reset = cb_stream_reset;
    callbacks.stream_stop_sending = cb_stream_stop_sending;
    callbacks.extend_max_stream_data = cb_extend_max_stream_data;
    callbacks.extend_max_local_streams_bidi = cb_extend_max_local_streams_bidi;
    callbacks.rand = cb_rand;
    callbacks.get_new_connection_id2 = cb_get_new_connection_id2;
    callbacks.update_key = ngtcp2_crypto_update_key_cb;
    callbacks.path_validation = cb_path_validation;
    callbacks.select_preferred_addr = cb_select_preferred_addr;
    callbacks.recv_new_token = cb_recv_new_token;
    callbacks.delete_crypto_aead_ctx = ngtcp2_crypto_delete_crypto_aead_ctx_cb;
    callbacks.delete_crypto_cipher_ctx = ngtcp2_crypto_delete_crypto_cipher_ctx_cb;
    callbacks.version_negotiation = ngtcp2_crypto_version_negotiation_cb;
    callbacks.recv_rx_key = cb_recv_rx_key;
    callbacks.tls_early_data_rejected = cb_early_data_rejected;
    callbacks.get_path_challenge_data2 = ngtcp2_crypto_get_path_challenge_data2_cb;

    ngtcp2_settings settings;
    ngtcp2_settings_default(&settings);
    settings.initial_ts = quic_now();
    settings.max_tx_udp_payload_size = 1452;
    settings.cc_algo = NGTCP2_CC_ALGO_CUBIC;

    ngtcp2_transport_params params;
    ngtcp2_transport_params_default(&params);
    params.initial_max_data = QUIC_CONN_WINDOW;
    params.initial_max_stream_data_bidi_local = QUIC_STREAM_WINDOW;
    params.initial_max_stream_data_bidi_remote = QUIC_STREAM_WINDOW;
    params.initial_max_stream_data_uni = QUIC_STREAM_WINDOW;
    params.initial_max_streams_bidi = QUIC_MAX_STREAMS;
    params.initial_max_streams_uni = 16;
    params.max_idle_timeout = QUIC_IDLE_TIMEOUT_MS * NGTCP2_MILLISECONDS;
    params.active_connection_id_limit = 7;
    params.grease_quic_bit = 1;

    ngtcp2_cid scid, dcid;
    uint8_t cidbuf[18];
    cb_rand(cidbuf, 17, NULL);
    ngtcp2_cid_init(&scid, cidbuf, 17);
    cb_rand(cidbuf, 18, NULL);
    ngtcp2_cid_init(&dcid, cidbuf, 18);

    ngtcp2_path path = {.local = local, .remote = remote, .user_data = NULL};
    int rv = ngtcp2_conn_client_new(&c.conn, &dcid, &scid, &path, NGTCP2_PROTO_VER_V1,
                                    &callbacks, &settings, &params, NULL, &c);
    if (rv != 0) {
        LOG_ERROR("conn=%u ngtcp2_conn_client_new: %s", index, ngtcp2_strerror(rv));
        goto cleanup;
    }
    if (ngtcp2_crypto_ossl_ctx_new(&c.ossl_ctx, NULL) != 0) goto cleanup;
    c.ssl = SSL_new(rt->tls_ctx);
    if (!c.ssl) goto cleanup;
    ngtcp2_crypto_ossl_ctx_set_ssl(c.ossl_ctx, c.ssl);
    if (ngtcp2_crypto_ossl_configure_client_session(c.ssl) != 0) goto cleanup;
    c.conn_ref.get_conn = quic_get_conn;
    c.conn_ref.user_data = &c;
    SSL_set_app_data(c.ssl, &c.conn_ref);
    SSL_set_connect_state(c.ssl);
    {
        const unsigned char alpn[] = {10, 'a', 'r', 'g', 'o', 't', 'u', 'n', 'n', 'e', 'l'};
        SSL_set_alpn_protos(c.ssl, alpn, sizeof(alpn));
    }
    SSL_set_tlsext_host_name(c.ssl, QUIC_SNI);
    SSL_set1_host(c.ssl, QUIC_SNI);
    ngtcp2_conn_set_tls_native_handle(c.conn, c.ossl_ctx);
    ngtcp2_conn_set_keep_alive_timeout(c.conn, QUIC_KEEPALIVE_MS * NGTCP2_MILLISECONDS);
    ngtcp2_path_storage_zero(&c.ps);
    c.ps.path = path;

    if (resolver_init(&c.resolver) != 0) goto cleanup;
    c.register_deadline = monotonic_ms() + QUIC_REGISTER_TIMEOUT_MS;
    LOG_INFO("conn=%u quic dialing edge attempt=%u", index, attempt);

    unsigned generation = atomic_load(rt->network_generation);
    while (!c.stopping && !*rt->shutdown && !atomic_load(rt->fatal_error)) {
        if (*rt->shutdown && !c.drain_deadline) {
            int grace = rt->options->grace_period_ms > 0 ? rt->options->grace_period_ms : 30000;
            c.drain_deadline = monotonic_ms() + grace;
            LOG_INFO("conn=%u quic draining (grace %d ms)", index, grace);
        }
        if (c.drain_deadline) {
            int active = 0;
            for (qstream_t *s = c.streams; s; s = s->next) {
                if (s->kind == QS_CONTROL || s->kind == QS_RPC || s->kind == QS_REJECT ||
                    s->reset)
                    continue;
                if (s->origin_fd >= 0 || s->dial || s->out_len > s->out_sent ||
                    s->to_origin_len > s->to_origin_sent) { active = 1; break; }
            }
            if (!active || monotonic_ms() >= c.drain_deadline) break;
        }
        if (!c.registered && monotonic_ms() > c.register_deadline) {
            LOG_ERROR("conn=%u quic registration deadline", index);
            break;
        }
        uint64_t ts = quic_now();
        if (ngtcp2_conn_handle_expiry(c.conn, ts) != 0) {
            LOG_ERROR("conn=%u quic connection expired", index);
            break;
        }
        pump_origins_quic(&c);
        flush_edge_streams(&c);
        write_packets(&c);

        /* poll: udp + origins + dns + expiry */
        struct pollfd pfds[QUIC_MAX_POLL_FDS + MAX_DNS_FDS + 1];
        qstream_t *poll_streams[QUIC_MAX_POLL_FDS];
        int n_fds = 0;
        pfds[n_fds++] = (struct pollfd){.fd = c.fd, .events = POLLIN};
        for (qstream_t *s = c.streams; s && n_fds < QUIC_MAX_POLL_FDS; s = s->next) {
            int fd = s->origin_fd >= 0 ? s->origin_fd : net_dial_fd(s->dial);
            if (fd < 0) continue;
            short events = 0;
            if (s->dial || s->origin.tls_handshaking) events = POLLIN | POLLOUT;
            else {
                if (s->to_origin_len > s->to_origin_sent) events |= POLLOUT;
                if (s->out_len - s->out_sent < QUIC_EDGE_QUEUE_HIGH) events |= POLLIN;
            }
            if (!events) continue;
            pfds[n_fds] = (struct pollfd){.fd = fd, .events = events};
            poll_streams[n_fds] = s;
            n_fds++;
        }
        int dns_start = n_fds;
        int dns_count = resolver_pollfds(&c.resolver, pfds + n_fds);
        n_fds += dns_count;
        uint64_t expiry = ngtcp2_conn_get_expiry(c.conn);
        uint64_t now = quic_now();
        int timeout = expiry <= now ? 0 : (int)((expiry - now) / NGTCP2_MILLISECONDS);
        if (timeout > 100) timeout = 100;
        int pr = poll(pfds, (nfds_t)n_fds, timeout);
        if (pr < 0) {
            if (errno == EINTR) continue;
            break;
        }
        resolver_process(&c.resolver, pfds + dns_start, dns_count);
        unsigned next_generation = atomic_load(rt->network_generation);
        if (generation != next_generation) {
            generation = next_generation;
            ares_reinit(c.resolver.channel);
        }
        if (pfds[0].revents & POLLIN) {
            for (;;) {
                uint8_t pkt[1500];
                ssize_t n = recv(c.fd, pkt, sizeof(pkt), 0);
                if (n <= 0) break;
                ngtcp2_pkt_info pi;
                memset(&pi, 0, sizeof(pi));
                ngtcp2_path_storage rps;
                ngtcp2_path_storage_zero(&rps);
                rps.path.local = c.ps.path.local;
                rps.path.remote = c.ps.path.remote;
                int rv2 = ngtcp2_conn_read_pkt(c.conn, &rps.path, &pi, pkt, (size_t)n,
                                               quic_now());
                if (rv2 != 0) {
                    LOG_ERROR("conn=%u read_pkt failed: %s", index, ngtcp2_strerror(rv2));
                    c.stopping = 1;
                    break;
                }
            }
        }
        if (pfds[0].revents & (POLLHUP | POLLERR)) {
            LOG_ERROR("conn=%u quic socket error", index);
            break;
        }
    }
    result = c.registered;
    /* graceful unregister while the connection is still open */
    if (c.registered && c.control_id >= 0) {
        qstream_t *cs = qfind(&c, c.control_id);
        if (cs) {
            uint8_t msg[512];
            size_t msg_len = 0;
            if (control_stream_encode_unregister(msg, sizeof(msg), &msg_len) == 0) {
                qout_append(cs, msg, msg_len, 0);
                int64_t deadline = monotonic_ms() + 5000;
                while (!c.unregister_acked && monotonic_ms() < deadline) {
                    flush_edge_streams(&c);
                    write_packets(&c);
                    struct pollfd pfd = {.fd = c.fd, .events = POLLIN};
                    int pr = poll(&pfd, 1, 100);
                    if (pr > 0 && (pfd.revents & POLLIN)) {
                        uint8_t pkt[1500];
                        ssize_t n = recv(c.fd, pkt, sizeof(pkt), 0);
                        if (n > 0) {
                            ngtcp2_pkt_info pi;
                            memset(&pi, 0, sizeof(pi));
                            ngtcp2_conn_read_pkt(c.conn, &c.ps.path, &pi, pkt, (size_t)n,
                                                 quic_now());
                        }
                    }
                }
            }
        }
        ngtcp2_ccerr ccerr;
        ngtcp2_ccerr_set_application_error(&ccerr, 0, NULL, 0);
        ngtcp2_conn_write_connection_close(c.conn, &c.ps.path, NULL, c.txbuf,
                                           sizeof(c.txbuf), &ccerr, quic_now());
    }
cleanup:
    qclear(&c);
    resolver_destroy(&c.resolver);
    if (c.conn) ngtcp2_conn_del(c.conn);
    if (c.ssl) {
        SSL_set_app_data(c.ssl, NULL);
        SSL_free(c.ssl);
    }
    if (c.ossl_ctx) ngtcp2_crypto_ossl_ctx_del(c.ossl_ctx);
    if (c.fd >= 0) close(c.fd);
    return result;
}

/* --- worker ------------------------------------------------------------------------ */

typedef struct {
    quic_runtime_t *rt;
    unsigned index;
    atomic_int *quic_active;
} quic_worker_arg_t;

static void *quic_worker(void *arg) {
    quic_worker_arg_t *w = arg;
    quic_runtime_t *rt = w->rt;
    unsigned attempt = 0, backoff = 1;
    size_t address_index = w->index % rt->edge_count;
    unsigned generation = atomic_load(rt->network_generation);
    while (!*rt->shutdown && !atomic_load(rt->fatal_error)) {
        pthread_mutex_lock(rt->selector_lock);
        transport_kind_t kind = transport_current(rt->selector, monotonic_ms());
        pthread_mutex_unlock(rt->selector_lock);
        if (kind != TRANSPORT_QUIC) break; /* auto fell back to h2 */
        pthread_mutex_lock(rt->config_lock);
        if (!rt->options->edge && rt->edge_count >= rt->options->ha_connections) {
            for (size_t n = 0; n < rt->edge_count; n++) {
                size_t candidate = (address_index + n) % rt->edge_count;
                if (!rt->edge_in_use[candidate]) { address_index = candidate; break; }
            }
        }
        rt->edge_in_use[address_index]++;
        pthread_mutex_unlock(rt->config_lock);
        int registered = run_quic_once(rt, w->index, attempt, address_index);
        pthread_mutex_lock(rt->config_lock);
        rt->edge_in_use[address_index]--;
        pthread_mutex_unlock(rt->config_lock);
        if (*rt->shutdown || atomic_load(rt->fatal_error)) break;
        pthread_mutex_lock(rt->selector_lock);
        if (registered) {
            backoff = 1;
            attempt = 0;
        } else {
            attempt++;
            transport_note_trouble(rt->selector, monotonic_ms(), attempt == 1);
        }
        transport_kind_t now_kind = transport_current(rt->selector, monotonic_ms());
        pthread_mutex_unlock(rt->selector_lock);
        if (now_kind != TRANSPORT_QUIC) break;
        uint8_t random[16];
        uuid_v4(random);
        int delay = (int)backoff * 800 + random[0] * (int)backoff * 200 / 255;
        LOG_INFO("conn=%u quic reconnecting in %d ms", w->index, delay);
        int64_t deadline = monotonic_ms() + delay;
        while (!*rt->shutdown && !atomic_load(rt->fatal_error) && monotonic_ms() < deadline) {
            unsigned current = atomic_load(rt->network_generation);
            if (current != generation) { generation = current; break; }
            poll(NULL, 0, 100);
        }
        address_index = (address_index + 1) % rt->edge_count;
        if (backoff < 64) backoff *= 2;
        if (backoff > 64) backoff = 64;
    }
    if (atomic_fetch_sub(w->quic_active, 1) == 1 &&
        (!rt->options->protocol || !strcmp(rt->options->protocol, "auto"))) {
        /* last quic worker in auto mode: fallback engaged, hand over to h2 */
        atomic_store(rt->fatal_error, 2);
    }
    return NULL;
}

int run_edge_quic(const tunnel_token_t *token, const tunnel_options_t *options,
                  ingress_config_t *config, pthread_mutex_t *config_lock,
                  origin_runtime_t *origins, transport_selector_t *selector,
                  pthread_mutex_t *selector_lock, const edge_addr_t *edges,
                  unsigned *edge_in_use, size_t edge_count, const uint8_t client_id[16],
                  atomic_uint *network_generation, atomic_int *fatal_error,
                  volatile sig_atomic_t *shutdown, atomic_int *quic_active) {
    quic_runtime_t rt = {
        .token = token,
        .options = options,
        .config = config,
        .config_lock = config_lock,
        .origins = origins,
        .selector = selector,
        .selector_lock = selector_lock,
        .edges = edges,
        .edge_in_use = edge_in_use,
        .edge_count = edge_count,
        .network_generation = network_generation,
        .fatal_error = fatal_error,
        .shutdown = shutdown,
    };
    memcpy(rt.client_id, client_id, 16);
    rt.tls_ctx = quic_tls_context(options->cacert);
    if (!rt.tls_ctx) return 1;
    pthread_t threads[16];
    quic_worker_arg_t workers[16];
    unsigned started = 0;
    pthread_attr_t attr;
    pthread_attr_init(&attr);
    pthread_attr_setstacksize(&attr, 1024 * 1024);
    for (; started < options->ha_connections; started++) {
        workers[started] = (quic_worker_arg_t){.rt = &rt, .index = started,
                                               .quic_active = quic_active};
        atomic_fetch_add(quic_active, 1);
        if (pthread_create(&threads[started], &attr, quic_worker, &workers[started]) != 0) {
            atomic_fetch_sub(quic_active, 1);
            break;
        }
    }
    pthread_attr_destroy(&attr);
    for (unsigned i = 0; i < started; i++) pthread_join(threads[i], NULL);
    SSL_CTX_free(rt.tls_ctx);
    return 0;
}
