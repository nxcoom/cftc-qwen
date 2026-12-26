#include "edge_h2.h"
#include "cloudflare_ca_pem.h"
#include "net.h"
#include "fair.h"
#include "log.h"
#include <stdatomic.h>
#include <arpa/inet.h>
#include <linux/tcp.h>
#include "capnp_minimal.h"
#include "config.h"
#include "control_stream.h"
#include "edge_quic.h"
#include "origin.h"
#include "route.h"
#include "transport.h"
#include "util.h"
#include "vless.h"

#include <errno.h>
#include <ctype.h>
#include <nghttp2/nghttp2.h>
#include <openssl/err.h>
#include <openssl/evp.h>
#include <openssl/ssl.h>
#include <openssl/x509v3.h>
#include <poll.h>
#include <signal.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <strings.h>
#include <sys/socket.h>
#include <sys/un.h>
#include <fcntl.h>
#include <pthread.h>
#include <time.h>
#include <unistd.h>

#define STREAM_QUEUE_HIGH (16 * 1024 * 1024)
#define STREAM_QUEUE_LOW (4 * 1024 * 1024)
#define STREAM_EDGE_QUEUE_HIGH (256 * 1024)
#define STREAM_QUEUE_GLOBAL_HIGH (8 * 1024 * 1024)
#define EDGE_QUEUE_DRAIN_LIMIT (16 * 1024)
#define TLS_QUEUE_HIGH (64 * 1024)
#define TLS_QUEUE_LOW (16 * 1024)
#define WS_BUFFER_SIZE (256 * 1024)
#define MAX_POLL_FDS 1025
#define RECONNECT_BACKOFF_MAX 5
#define PING_INTERVAL_MS 5000
#define PING_TIMEOUT_MS 10000
#define REGISTER_TIMEOUT_MS 15000
#define ORIGIN_BUFFER_LIMIT (64 * 1024)
#define CONTROL_BUFFER_LIMIT (64 * 1024)
#define CONFIG_BUFFER_LIMIT (128 * 1024)
#define MAX_STREAMS 1024

typedef enum {
    STREAM_NEW,
    STREAM_CONTROL,
    STREAM_CONFIG_UPDATE,
    STREAM_HTTP,
    STREAM_WS,
    STREAM_VLESS,
    STREAM_TCP,      /* raw TCP: WARP ConnectRequest over h2 (proxy-src) */
    STREAM_STATUS,   /* http_status:NNN service */
    STREAM_HELLO,    /* hello_world service */
    STREAM_REJECT
} stream_kind_t;

static const char *const DEFAULT_FEATURES[] = {"allow_remote_config"};

static volatile sig_atomic_t g_shutdown_requested = 0;
static volatile sig_atomic_t g_force_exit = 0;
static void handle_shutdown_signal(int signo) {
    (void)signo;
    /* Second signal: exit immediately, like cloudflared. */
    if (g_shutdown_requested) _exit(0);
    g_shutdown_requested = 1;
}

typedef struct stream stream_t;

typedef struct out_chunk {
    uint8_t *data;
    size_t len;
    size_t off;
    int eof;
    int32_t stream_id;
    struct out_chunk *next;
} out_chunk_t;

typedef struct q_chunk {
    uint8_t *data;
    size_t len;
    size_t off;
    int datagram;
    struct q_chunk *next;
} q_chunk_t;

typedef struct {
    q_chunk_t *head;
    q_chunk_t *tail;
    size_t bytes;
} byte_queue_t;

struct stream {
    int32_t id;
    stream_kind_t kind;
    h2_header_t *headers;
    size_t header_capacity;
    size_t header_count;
    int origin_fd;
    net_dial_t *dial;
    resolver_t *resolver;
    int client_eof;
    int origin_write_closed;
    int response_started;
    int eof_sent;
    int origin_headers_done;
    int edge_eof_pending;
    int edge_data_inflight;
    size_t edge_inflight_bytes;
    int reset_pending;
    int http_is_ws;
    int http_has_content_length;
    size_t http_content_length;
    size_t http_body_sent;
    int http_status;
    char status_text[8];
    size_t h2_unconsumed;
    /* origin connection (plain fd or TLS) and rule snapshot */
    origin_conn_t origin;
    route_t rule;
    int rule_set;
    int origin_adopted;
    int pooled;
    int resp_chunked;
    int resp_conn_close;
    size_t chunk_remaining;
    int chunk_state;      /* 0=size line 1=data 2=data CRLF 3=trailers */
    char chunk_line[128];
    size_t chunk_line_len;
    char req_host[256];
    uint8_t *ws_in;
    size_t ws_in_capacity;
    size_t ws_in_len;
    vless_stream_t vless;
    byte_queue_t to_origin;
    byte_queue_t to_edge;
    uint8_t *origin_in;
    size_t origin_in_capacity;
    size_t origin_in_len;
    uint8_t *ctrl_in;
    size_t ctrl_in_capacity;
    size_t ctrl_in_len;
    uint8_t *config_in;
    size_t config_in_capacity;
    size_t config_in_len;
    struct stream *next;
};

typedef struct {
    tunnel_token_t token;
    tunnel_options_t options;
    SSL_CTX *tls_context;
    origin_runtime_t *origins;
    edge_addr_t edges[MAX_EDGE_ADDRS];
    unsigned edge_in_use[MAX_EDGE_ADDRS];
    size_t edge_count;
    uint8_t client_id[16];
    pthread_mutex_t routes_lock;
    fair_group_t fair;
    ingress_config_t config;
    transport_selector_t selector;
    pthread_mutex_t selector_lock;
    atomic_int quic_active;
    atomic_uint network_generation;
    atomic_int fatal_error;   /* 1 = fatal, 2 = quic workers handed over to h2 */
} tunnel_runtime_t;

typedef struct {
    tunnel_runtime_t *runtime;
    unsigned index;
} worker_arg_t;

typedef struct {
    SSL *ssl;
    nghttp2_session *session;
    ingress_config_t config;
    const char *websockify_path;
    const char *vless_path;
    tunnel_token_t token;
    uint8_t client_id[16];
    stream_t *streams;
    byte_queue_t tls_out;
    int32_t control_stream_id;
    int registered;
    int unregister_acked;
    int stopping;
    int64_t drain_deadline;
    tunnel_runtime_t *runtime;
    unsigned conn_index;
    resolver_t resolver;
    out_chunk_t *pending_data;
    size_t stream_count;
    unsigned attempt;
    int64_t register_deadline;
    int64_t next_ping;
    int64_t ping_deadline;
    int64_t last_stats;
    uint8_t ping_data[8];
    int ping_pending;
    int draining;
    int32_t send_cursor;
    int32_t receive_cursor;
    int fair_wait[2];
    int ssl_read_pending;
    short ssl_read_want;
    short ssl_write_want;
} h2_ctx_t;

static void queue_clear(byte_queue_t *q) {
    q_chunk_t *c = q->head;
    while (c) {
        q_chunk_t *next = c->next;
        free(c->data);
        free(c);
        c = next;
    }
    memset(q, 0, sizeof(*q));
}

static int queue_append(byte_queue_t *q, const uint8_t *data, size_t len, int datagram) {
    if (!len) return 0;
    q_chunk_t *c = calloc(1, sizeof(*c));
    if (!c) return -1;
    c->data = malloc(len);
    if (!c->data) {
        free(c);
        return -1;
    }
    memcpy(c->data, data, len);
    c->len = len;
    c->datagram = datagram;
    if (q->tail) q->tail->next = c;
    else q->head = c;
    q->tail = c;
    q->bytes += len;
    return 0;
}

static size_t total_edge_queue_bytes(const h2_ctx_t *ctx) {
    size_t total = ctx->tls_out.bytes;
    for (const stream_t *s = ctx->streams; s; s = s->next) total += s->to_edge.bytes;
    for (const out_chunk_t *c = ctx->pending_data; c; c = c->next) total += c->len - c->off;
    return total;
}

static int edge_backpressure_active(const h2_ctx_t *ctx) {
    return ctx->tls_out.bytes >= TLS_QUEUE_LOW || (ctx->tls_out.head && ctx->ssl_write_want);
}

/* Reserve framing overhead before recv(), including VLESS UDP length bytes.
 * Queue fullness is backpressure, not an error on a healthy large transfer. */
static size_t origin_read_capacity(const h2_ctx_t *ctx, const stream_t *s, size_t global_room) {
    /* TLS congestion must not disable reads for every origin: a large flow
     * with a prefilled queue could otherwise refill TLS on each POLLOUT and
     * prevent new small responses from ever entering the fair scheduler.
     * Per-stream and aggregate limits already bound this read-ahead. */
    if (s->to_edge.bytes >= STREAM_EDGE_QUEUE_HIGH) return 0;
    size_t room = STREAM_EDGE_QUEUE_HIGH - s->to_edge.bytes;
    if (room > global_room) room = global_room;
    if (room <= 16) return 0;
    room -= 16;
    return room < BUF_SIZE ? room : BUF_SIZE;
}

static int send_ready(const h2_ctx_t *ctx, const stream_t *s) {
    if (s->reset_pending || s->edge_data_inflight || !s->to_edge.bytes) return 0;
    return nghttp2_session_get_remote_window_size(ctx->session) > 0 &&
           nghttp2_session_get_stream_remote_window_size(ctx->session, s->id) > 0;
}

static int receive_ready(const stream_t *s) {
    return !s->reset_pending && s->h2_unconsumed && s->to_origin.bytes < STREAM_QUEUE_LOW;
}

/* True while any business stream still has work in flight (origin I/O,
 * queued bytes, pending EOF). Control/config streams do not block drain. */
static int has_active_business_streams(const h2_ctx_t *ctx) {
    for (const stream_t *s = ctx->streams; s; s = s->next) {
        if (s->kind == STREAM_CONTROL || s->kind == STREAM_CONFIG_UPDATE ||
            s->kind == STREAM_REJECT || s->reset_pending)
            continue;
        if (s->origin_fd >= 0 || s->dial || s->to_origin.bytes || s->to_edge.bytes ||
            s->edge_data_inflight || (s->edge_eof_pending && !s->eof_sent))
            return 1;
    }
    return 0;
}

static int has_stream_edge_work(const h2_ctx_t *ctx) {
    for (const stream_t *s = ctx->streams; s; s = s->next) {
        if (!ctx->fair_wait[FAIR_SEND] && !edge_backpressure_active(ctx) && send_ready(ctx, s)) return 1;
        if (!ctx->fair_wait[FAIR_RECEIVE] && receive_ready(s)) return 1;
        if (!s->reset_pending && !s->edge_data_inflight && !s->to_edge.head &&
            s->edge_eof_pending && !s->eof_sent && !edge_backpressure_active(ctx)) return 1;
    }
    return 0;
}

static void queue_consume_head(byte_queue_t *q, size_t n) {
    q_chunk_t *c = q->head;
    if (!c || n == 0) return;
    c->off += n;
    q->bytes -= n;
    if (c->off >= c->len) {
        q->head = c->next;
        if (!q->head) q->tail = NULL;
        free(c->data);
        free(c);
    }
}

static int queue_flush_fd(byte_queue_t *q, int fd) {
    while (q->head) {
        q_chunk_t *c = q->head;
        size_t left = c->len - c->off;
        ssize_t n = send(fd, c->data + c->off, left, MSG_NOSIGNAL);
        if (n < 0) {
            if (errno == EAGAIN || errno == EWOULDBLOCK || errno == EINTR) return 0;
            return -1;
        }
        if (n == 0) return 0;
        if (c->datagram && (size_t)n != left) return -1;
        queue_consume_head(q, (size_t)n);
    }
    return 0;
}

static int queue_flush_origin(byte_queue_t *q, origin_conn_t *conn) {
    if (!conn->ssl) return queue_flush_fd(q, conn->fd);
    while (q->head) {
        q_chunk_t *c = q->head;
        size_t left = c->len - c->off;
        ssize_t n = origin_send(conn, c->data + c->off, left);
        if (n < 0) {
            if (errno == EAGAIN || errno == EWOULDBLOCK || errno == EINTR) return 0;
            return -1;
        }
        if (n == 0) return 0;
        if (c->datagram && (size_t)n != left) return -1;
        queue_consume_head(q, (size_t)n);
    }
    return 0;
}

/* Upstream-compatible response header serialization for the h2 transport:
 * user headers travel base64(name):base64(value) pairs joined by ';' inside
 * cf-cloudflared-response-headers (unpadded standard base64). */
static size_t b64_nopad_len(size_t n) { return (n * 8 + 5) / 6; }

static void b64_nopad(const char *in, size_t len, char *out) {
    static const char tbl[] = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    size_t o = 0;
    for (size_t i = 0; i < len; i += 3) {
        unsigned v = (unsigned char)in[i] << 16;
        if (i + 1 < len) v |= (unsigned char)in[i + 1] << 8;
        if (i + 2 < len) v |= (unsigned char)in[i + 2];
        out[o++] = tbl[(v >> 18) & 63];
        out[o++] = tbl[(v >> 12) & 63];
        if (i + 1 < len) out[o++] = tbl[(v >> 6) & 63];
        if (i + 2 < len) out[o++] = tbl[v & 63];
    }
    out[o] = 0;
}

static int is_control_response_header(const char *name) {
    return name[0] == ':' || !strncasecmp(name, "cf-int-", 7) ||
           !strncasecmp(name, "cf-cloudflared-", 15) || !strncasecmp(name, "cf-proxy-", 9);
}

static int is_websocket_client_header(const char *name) {
    return !strcasecmp(name, "sec-websocket-accept") || !strcasecmp(name, "connection") ||
           !strcasecmp(name, "upgrade");
}

static int is_hop_by_hop(const char *name) {
    return !strcasecmp(name, "connection") || !strcasecmp(name, "keep-alive") ||
           !strcasecmp(name, "proxy-authenticate") || !strcasecmp(name, "proxy-authorization") ||
           !strcasecmp(name, "proxy-connection") || !strcasecmp(name, "te") ||
           !strcasecmp(name, "trailer") || !strcasecmp(name, "transfer-encoding") ||
           !strcasecmp(name, "upgrade");
}

static nghttp2_nv nv_lit(const char *name, const char *value) {
    nghttp2_nv nv;
    nv.name = (uint8_t *)name;
    nv.value = (uint8_t *)value;
    nv.namelen = strlen(name);
    nv.valuelen = strlen(value);
    nv.flags = NGHTTP2_NV_FLAG_NONE;
    return nv;
}

static stream_t *find_stream(h2_ctx_t *ctx, int32_t id) {
    for (stream_t *s = ctx->streams; s; s = s->next)
        if (s->id == id) return s;
    return NULL;
}

static stream_t *add_stream(h2_ctx_t *ctx, int32_t id) {
    if (ctx->stream_count >= MAX_STREAMS) return NULL;
    stream_t *s = calloc(1, sizeof(*s));
    if (!s) return NULL;
    s->id = id;
    s->origin_fd = -1;
    s->origin.fd = -1;
    s->resolver = &ctx->resolver;
    s->next = ctx->streams;
    ctx->streams = s;
    ctx->stream_count++;
    return s;
}

static void free_pending_data(h2_ctx_t *ctx, int32_t stream_id) {
    out_chunk_t **pp = &ctx->pending_data;
    while (*pp) {
        out_chunk_t *c = *pp;
        if (stream_id == 0 || c->stream_id == stream_id) {
            *pp = c->next;
            free(c->data);
            free(c);
        } else pp = &c->next;
    }
}

static void destroy_stream(stream_t *s) {
    origin_conn_close(&s->origin);
    s->origin_fd = -1;
    net_dial_destroy(s->dial);
    queue_clear(&s->to_origin);
    queue_clear(&s->to_edge);
    free(s->headers);
    free(s->ws_in);
    free(s->origin_in);
    free(s->ctrl_in);
    free(s->config_in);
    free(s->vless.in);
    free(s);
}

static void remove_stream(h2_ctx_t *ctx, int32_t id) {
    stream_t **pp = &ctx->streams;
    while (*pp) {
        stream_t *s = *pp;
        if (s->id == id) {
            *pp = s->next;
            destroy_stream(s);
            ctx->stream_count--;
            return;
        }
        pp = &s->next;
    }
}

static void clear_streams(h2_ctx_t *ctx) {
    stream_t *s = ctx->streams;
    while (s) {
        stream_t *next = s->next;
        destroy_stream(s);
        s = next;
    }
    ctx->streams = NULL;
    ctx->stream_count = 0;
}

static ssize_t data_read_cb(nghttp2_session *session, int32_t stream_id, uint8_t *buf,
                            size_t length, uint32_t *data_flags, nghttp2_data_source *source,
                            void *user_data) {
    (void)session;
    h2_ctx_t *ctx = user_data;
    out_chunk_t *c = source->ptr;
    size_t left = c->len - c->off;
    if (left > length) left = length;
    if (left) memcpy(buf, c->data + c->off, left);
    c->off += left;
    if (c->off == c->len) {
        *data_flags |= NGHTTP2_DATA_FLAG_EOF;
        if (!c->eof) *data_flags |= NGHTTP2_DATA_FLAG_NO_END_STREAM;
        stream_t *owner = find_stream(ctx, stream_id);
        if (owner) owner->edge_inflight_bytes = 0;
        out_chunk_t **pp = &ctx->pending_data;
        while (*pp && *pp != c) pp = &(*pp)->next;
        if (*pp) *pp = c->next;
        free(c->data);
        free(c);
    }
    return (ssize_t)left;
}

/* nghttp2 still owns the DATA item when its provider reaches EOF. A new
 * provider may only be submitted after the frame-send callback. */
static int on_frame_send_cb(nghttp2_session *session, const nghttp2_frame *frame, void *arg) {
    (void)session;
    if (frame->hd.type == NGHTTP2_DATA) {
        stream_t *s = find_stream(arg, frame->hd.stream_id);
        if (s && !s->edge_inflight_bytes) s->edge_data_inflight = 0;
    }
    return 0;
}

static int submit_data_owned(h2_ctx_t *ctx, int32_t stream_id, const uint8_t *data, size_t len,
                             int eof, stream_t *owner) {
    out_chunk_t *c = calloc(1, sizeof(*c));
    if (!c) return -1;
    if (len) {
        c->data = malloc(len);
        if (!c->data) {
            free(c);
            return -1;
        }
        memcpy(c->data, data, len);
    }
    c->len = len;
    c->eof = eof;
    c->stream_id = stream_id;
    nghttp2_data_provider prd = {.source.ptr = c, .read_callback = data_read_cb};
    int rv = nghttp2_submit_data(ctx->session, eof ? NGHTTP2_FLAG_END_STREAM : NGHTTP2_FLAG_NONE,
                                stream_id, &prd);
    if (rv != 0) {
        free(c->data);
        free(c);
        return -1;
    }
    if (owner) { owner->edge_data_inflight = 1; owner->edge_inflight_bytes = len; }
    c->next = ctx->pending_data;
    ctx->pending_data = c;
    return 0;
}

static int submit_data(h2_ctx_t *ctx, int32_t stream_id, const uint8_t *data, size_t len, int eof) {
    return submit_data_owned(ctx, stream_id, data, len, eof, NULL);
}


static int send_response(h2_ctx_t *ctx, stream_t *s, int status, nghttp2_nv *extra, size_t extra_n,
                         int end_stream) {
    char st[8];
    snprintf(st, sizeof(st), "%d", status);
    nghttp2_nv nva[10];
    size_t n = 0;
    nva[n++] = nv_lit(":status", st);
    nva[n++] = nv_lit("cf-cloudflared-response-meta", "{\"src\":\"cloudflared\"}");
    for (size_t i = 0; i < extra_n && n < 10; i++) nva[n++] = extra[i];
    int rv = nghttp2_submit_headers(ctx->session, end_stream ? NGHTTP2_FLAG_END_STREAM : NGHTTP2_FLAG_NONE,
                                    s->id, NULL, nva, n, NULL);
    s->response_started = 1;
    s->eof_sent = end_stream;
    return rv == 0 ? 0 : -1;
}

static int maybe_consume_stream(h2_ctx_t *ctx, stream_t *s, int force) {
    if (!s->h2_unconsumed) return 0;
    /* Business receive credit is returned by the byte-fair scheduler. */
    if (!force) return 0;
    int rv = nghttp2_session_consume_stream(ctx->session, s->id, s->h2_unconsumed);
    if (rv != 0) return -1;
    s->h2_unconsumed = 0;
    return 0;
}

/* Build the h2 response HEADERS from an origin HTTP/1.1 head, following
 * cloudflared's http2RespWriter: user headers are serialized into
 * cf-cloudflared-response-headers, content-length is also a real h2 header,
 * the meta header says who answered, and 101 becomes 200 (h2 has no 101). */
static int build_h2_headers_from_http(stream_t *s, char *headers, int ws_mode, nghttp2_nv *nva,
                                      size_t *nva_len, char **serialized_out,
                                      char *content_length, size_t cl_cap) {
    char *line_end = strstr(headers, "\r\n");
    if (!line_end) return -1;
    *line_end = 0;
    int status = 502;
    sscanf(headers, "HTTP/%*s %d", &status);
    s->http_status = status;
    if (status == 101) status = 200;

    char *st = s->status_text;
    snprintf(st, sizeof(s->status_text), "%d", status);
    size_t n = 0;
    nva[n++] = nv_lit(":status", st);

    size_t ser_cap = 4096, ser_len = 0;
    char *serialized = malloc(ser_cap);
    if (!serialized) return -1;
    serialized[0] = 0;
    content_length[0] = 0;

    char *p = line_end + 2;
    while (*p && n < 62) {
        char *e = strstr(p, "\r\n");
        if (!e) break;
        if (e == p) break;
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
                    s->http_has_content_length = 1;
                    s->http_content_length = (size_t)v;
                    snprintf(content_length, cl_cap, "%s", value);
                }
            } else if (!strcasecmp(name, "connection")) {
                for (const char *v = value; *v; v++)
                    if (strncasecmp(v, "close", 5) == 0) { s->resp_conn_close = 1; break; }
            }
            int keep = !is_control_response_header(name) || is_websocket_client_header(name);
            if (keep) {
                size_t need = ser_len + b64_nopad_len(strlen(name)) +
                              b64_nopad_len(strlen(value)) + 4;
                if (need > ser_cap) {
                    while (ser_cap < need) ser_cap *= 2;
                    char *grown = realloc(serialized, ser_cap);
                    if (!grown) { free(serialized); return -1; }
                    serialized = grown;
                }
                if (ser_len) serialized[ser_len++] = ';';
                b64_nopad(name, strlen(name), serialized + ser_len);
                ser_len += strlen(serialized + ser_len);
                serialized[ser_len++] = ':';
                b64_nopad(value, strlen(value), serialized + ser_len);
                ser_len += strlen(serialized + ser_len);
                serialized[ser_len] = 0;
            }
        }
        p = e + 2;
    }
    if (content_length[0]) nva[n++] = nv_lit("content-length", content_length);
    nva[n++] = nv_lit("cf-cloudflared-response-headers", serialized);
    nva[n++] = nv_lit("cf-cloudflared-response-meta", "{\"src\":\"origin\"}");
    *serialized_out = serialized;
    *nva_len = n;
    (void)ws_mode;
    return 0;
}

static void scan_http_content_length(stream_t *s, const char *headers) {
    const char *p = strstr(headers, "\r\n");
    if (!p) return;
    p += 2;
    while (*p) {
        const char *e = strstr(p, "\r\n");
        if (!e || e == p) break;
        const char *colon = memchr(p, ':', (size_t)(e - p));
        if (colon && (size_t)(colon - p) == strlen("content-length") &&
            strncasecmp(p, "content-length", strlen("content-length")) == 0) {
            const char *value = colon + 1;
            while (*value == ' ' || *value == '\t') value++;
            char *endp = NULL;
            unsigned long long v = strtoull(value, &endp, 10);
            if (endp && endp != value) {
                s->http_has_content_length = 1;
                s->http_content_length = (size_t)v;
            }
            return;
        }
        p = e + 2;
    }
}

static int submit_h2_headers_from_http(h2_ctx_t *ctx, stream_t *s, char *headers, int ws_mode) {
    nghttp2_nv nva[64];
    size_t n = 0;
    char *serialized = NULL;
    char content_length[64];
    if (build_h2_headers_from_http(s, headers, ws_mode, nva, &n, &serialized,
                                   content_length, sizeof(content_length)) != 0) return -1;
    int rv = nghttp2_submit_headers(ctx->session, NGHTTP2_FLAG_NONE, s->id, NULL, nva, n, NULL);
    free(serialized);
    s->response_started = 1;
    return rv == 0 ? 0 : -1;
}

static int parse_http_status(stream_t *s, const char *headers) {
    int status = 502;
    sscanf(headers, "HTTP/%*s %d", &status);
    s->http_status = status;
    return status;
}

static int parse_websockify_path(const char *path, const char *prefix, char *host, size_t host_len,
                                 char *port, size_t port_len) {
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

static int path_matches_prefix(const char *path, const char *prefix) {
    if (!path || !prefix || !*prefix || *path != '/') return 0;
    path++;
    size_t prefix_len = strlen(prefix);
    if (strncmp(path, prefix, prefix_len) != 0) return 0;
    char next = path[prefix_len];
    return next == 0 || next == '/' || next == '?' || next == '#';
}

/* Apply an edge-pushed configuration. The parsed rules are shared with all
 * HA workers through runtime->config; the per-connection copy is refreshed at
 * the start of each stream. Rejection keeps the previous configuration. */
static int apply_remote_config(h2_ctx_t *ctx, const uint8_t *data, size_t len, int *version_out,
                               char *err, size_t err_len) {
    /* Heap-allocated: ingress_config_t is large and worker stacks are 1 MiB. */
    ingress_config_t *next = calloc(1, sizeof(*next));
    if (!next) {
        snprintf(err, err_len, "out of memory");
        return -1;
    }
    pthread_mutex_lock(&ctx->runtime->routes_lock);
    next->defaults = ctx->runtime->config.defaults;
    next->version = ctx->runtime->config.version;
    pthread_mutex_unlock(&ctx->runtime->routes_lock);
    int version = next->version;
    if (config_parse_remote((const char *)data, len, next, &version, err, err_len) != 0) {
        ingress_clear(next);
        free(next);
        if (version_out) *version_out = version;
        return -1;
    }
    pthread_mutex_lock(&ctx->runtime->routes_lock);
    if (version <= ctx->runtime->config.version) {
        version = ctx->runtime->config.version;
        /* Another worker already applied this (or a newer) config: keep it,
         * and sync this connection's copy instead of freeing an empty
         * replacement. */
        ingress_clear(next);
        *next = ctx->runtime->config;
        pthread_mutex_unlock(&ctx->runtime->routes_lock);
        ctx->config = *next;
        free(next);
        if (version_out) *version_out = version;
        return 0;
    }
    ingress_clear(&ctx->runtime->config);
    ctx->runtime->config = *next;
    pthread_mutex_unlock(&ctx->runtime->routes_lock);
    ctx->config = *next;
    free(next);
    if (version_out) *version_out = version;
    LOG_INFO("applied remote config version=%d routes=%zu\n", version, ctx->config.count);
    return 0;
}

static void append_origin_request_header(char *buf, size_t cap, size_t *pos, const char *name,
                                         const char *value) {
    if (!name || !value || !*name) return;
    if (name[0] == ':') return;
    if (strcasecmp(name, HEADER_UPGRADE) == 0 || strcasecmp(name, HEADER_TCP_SRC) == 0) return;
    if (is_hop_by_hop(name)) return;
    if (!strcasecmp(name, "host")) return; /* synthesized from httpHostHeader/authority */
    if (!strcasecmp(name, "cookie")) return; /* merged into one line below */
    int n = snprintf(buf + *pos, cap - *pos, "%s: %s\r\n", name, value);
    if (n > 0 && (size_t)n < cap - *pos) *pos += (size_t)n;
}

static int send_http_origin_request(stream_t *s, int ws_mode) {
    char *method = header_value(s->headers, s->header_count, ":method");
    char *path = header_value(s->headers, s->header_count, ":path");
    char *host = header_value(s->headers, s->header_count, ":authority");
    if (!method) method = "GET";
    if (!path) path = "/";
    if (!host) host = header_value(s->headers, s->header_count, "host");

    char req[BUF_SIZE];
    size_t pos = 0;
    int n = snprintf(req + pos, sizeof(req) - pos, "%s %s HTTP/1.1\r\n", method, path);
    if (n <= 0 || (size_t)n >= sizeof(req) - pos) return -1;
    pos += (size_t)n;
    const char *host_header = host;
    if (s->rule_set && s->rule.origin.http_host_header[0]) {
        host_header = s->rule.origin.http_host_header;
        if (host) {
            n = snprintf(req + pos, sizeof(req) - pos, "X-Forwarded-Host: %s\r\n", host);
            if (n <= 0 || (size_t)n >= sizeof(req) - pos) return -1;
            pos += (size_t)n;
        }
    }
    if (host_header) {
        n = snprintf(req + pos, sizeof(req) - pos, "Host: %s\r\n", host_header);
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
    /* Merge multiple Cookie headers into one line, like cloudflared. */
    char cookies[2048];
    size_t cookie_len = 0;
    cookies[0] = 0;
    for (size_t i = 0; i < s->header_count; i++) {
        if (strcasecmp(s->headers[i].name, "cookie") != 0) continue;
        int cn = snprintf(cookies + cookie_len, sizeof(cookies) - cookie_len, "%s%s",
                          cookie_len ? "; " : "", s->headers[i].value);
        if (cn > 0 && (size_t)cn < sizeof(cookies) - cookie_len) cookie_len += (size_t)cn;
    }
    if (cookie_len) {
        n = snprintf(req + pos, sizeof(req) - pos, "Cookie: %s\r\n", cookies);
        if (n <= 0 || (size_t)n >= sizeof(req) - pos) return -1;
        pos += (size_t)n;
    }
    for (size_t i = 0; i < s->header_count; i++) {
        append_origin_request_header(req, sizeof(req), &pos, s->headers[i].name, s->headers[i].value);
    }
    if (pos + 2 >= sizeof(req)) return -1;
    memcpy(req + pos, "\r\n", 2);
    pos += 2;
    return queue_append(&s->to_origin, (const uint8_t *)req, pos, 0);
}

static int encode_ws_binary(const uint8_t *data, size_t len, uint8_t **out, size_t *out_len) {
    size_t hdr = len < 126 ? 2 : (len <= 0xffff ? 4 : 10);
    uint8_t *b = malloc(hdr + len);
    if (!b) return -1;
    size_t p = 0;
    b[p++] = 0x82;
    if (len < 126) {
        b[p++] = (uint8_t)len;
    } else if (len <= 0xffff) {
        b[p++] = 126;
        b[p++] = (uint8_t)(len >> 8);
        b[p++] = (uint8_t)len;
    } else {
        b[p++] = 127;
        for (int i = 7; i >= 0; i--) b[p++] = (uint8_t)((uint64_t)len >> (i * 8));
    }
    memcpy(b + p, data, len);
    *out = b;
    *out_len = hdr + len;
    return 0;
}

static int send_ws_binary_h2(h2_ctx_t *ctx, stream_t *s, const uint8_t *data, size_t len) {
    if (s->to_edge.bytes + len + 10 > STREAM_QUEUE_HIGH) return -1;
    uint8_t *fr = NULL;
    size_t fr_len = 0;
    if (encode_ws_binary(data, len, &fr, &fr_len) != 0) return -1;
    int rv = queue_append(&s->to_edge, fr, fr_len, 0);
    free(fr);
    return rv;
}

typedef struct {
    h2_ctx_t *ctx;
    stream_t *stream;
} ws_send_ctx_t;

static int send_ws_binary_adapter(void *user_data, const uint8_t *data, size_t len) {
    ws_send_ctx_t *w = user_data;
    return send_ws_binary_h2(w->ctx, w->stream, data, len);
}

static int enqueue_origin_adapter(void *user_data, const uint8_t *data, size_t len, int datagram) {
    stream_t *s = user_data;
    if (s->to_origin.bytes + len > STREAM_QUEUE_HIGH) return -1;
    return queue_append(&s->to_origin, data, len, datagram);
}

static int connect_origin_adapter(void *user_data, const char *host, const char *port, int socktype) {
    stream_t *s = user_data;
    if (s->dial || s->origin_fd >= 0) return -1;
    s->dial = net_dial_start(s->resolver, host, port, socktype, 15000);
    return s->dial ? 0 : -1;
}

/* Synchronous AF_UNIX dial: local socket paths need no DNS. */
static int dial_unix(const char *path) {
    struct sockaddr_un addr;
    memset(&addr, 0, sizeof(addr));
    addr.sun_family = AF_UNIX;
    if (strlen(path) >= sizeof(addr.sun_path)) return -1;
    snprintf(addr.sun_path, sizeof(addr.sun_path), "%s", path);
    int fd = socket(AF_UNIX, SOCK_STREAM, 0);
    if (fd < 0) return -1;
    if (connect(fd, (struct sockaddr *)&addr, sizeof(addr)) != 0) {
        close(fd);
        return -1;
    }
    set_nonblock(fd, true);
    return fd;
}

/* Attach a connected fd to the stream's origin connection, starting the TLS
 * handshake for https/wss/unix+tls services. */
static int stream_adopt_origin(h2_ctx_t *ctx, stream_t *s, int fd) {
    if (origin_conn_adopt(ctx->runtime->origins, &s->origin, fd, &s->rule, s->req_host) != 0) {
        close(fd);
        return -1;
    }
    s->origin_fd = fd;
    s->origin_adopted = 1;
    if (!s->origin.ssl) net_tcp_keepalive(fd);
    return 0;
}

static void fail_stream(h2_ctx_t *ctx, stream_t *s) {
    if (s->reset_pending) return;
    s->reset_pending = 1;
    origin_conn_close(&s->origin);
    s->origin_fd = -1;
    net_dial_destroy(s->dial);
    s->dial = NULL;
    queue_clear(&s->to_origin);
    queue_clear(&s->to_edge);
    maybe_consume_stream(ctx, s, 1);
    nghttp2_submit_rst_stream(ctx->session, NGHTTP2_FLAG_NONE, s->id, NGHTTP2_CONNECT_ERROR);
}

static void enforce_edge_budget(h2_ctx_t *ctx) {
    size_t origin_bytes = 0;
    for (stream_t *s = ctx->streams; s; s = s->next) origin_bytes += s->to_origin.bytes;
    while (origin_bytes >= STREAM_QUEUE_GLOBAL_HIGH - BUF_SIZE) {
        stream_t *largest = NULL;
        for (stream_t *s = ctx->streams; s; s = s->next)
            if (!s->reset_pending && s->to_origin.bytes &&
                (!largest || s->to_origin.bytes > largest->to_origin.bytes)) largest = s;
        if (!largest) break;
        LOG_INFO("conn=%u stream=%d reset under aggregate origin queue pressure queued=%zu",
                 ctx->conn_index, largest->id, largest->to_origin.bytes);
        origin_bytes -= largest->to_origin.bytes;
        fail_stream(ctx, largest);
    }
    /* Keep memory bounded without globally suspending every healthy origin.
     * Only under aggregate overload, shed the largest queued flow. Prefer
     * flows whose peer has stopped granting a stream receive window. */
    while (total_edge_queue_bytes(ctx) >= STREAM_QUEUE_GLOBAL_HIGH - BUF_SIZE - 16) {
        stream_t *largest = NULL;
        int largest_blocked = 0;
        for (stream_t *s = ctx->streams; s; s = s->next) {
            size_t weight = s->to_edge.bytes + s->edge_inflight_bytes;
            if (!weight || s->reset_pending || s->kind == STREAM_CONTROL || s->kind == STREAM_CONFIG_UPDATE) continue;
            int blocked = nghttp2_session_get_stream_remote_window_size(ctx->session, s->id) <= 0;
            if (!largest || blocked > largest_blocked ||
                (blocked == largest_blocked && weight > largest->to_edge.bytes + largest->edge_inflight_bytes)) {
                largest = s;
                largest_blocked = blocked;
            }
        }
        if (!largest) break;
        LOG_INFO("conn=%u stream=%d reset under aggregate queue pressure queued=%zu",
                 ctx->conn_index, largest->id, largest->to_edge.bytes);
        fail_stream(ctx, largest);
    }
}

static int start_stream(h2_ctx_t *ctx, stream_t *s) {
    /* During graceful drain, refuse new business streams; the control stream
     * must still complete its unregister exchange. */
    if (ctx->drain_deadline) {
        char *up = header_value(s->headers, s->header_count, HEADER_UPGRADE);
        if (!up || strcasecmp(up, "control-stream") != 0) {
            s->kind = STREAM_REJECT;
            nghttp2_submit_rst_stream(ctx->session, NGHTTP2_FLAG_NONE, s->id,
                                      NGHTTP2_REFUSED_STREAM);
            return 0;
        }
    }
    pthread_mutex_lock(&ctx->runtime->routes_lock);
    ctx->config = ctx->runtime->config;
    pthread_mutex_unlock(&ctx->runtime->routes_lock);
    char *internal = header_value(s->headers, s->header_count, HEADER_UPGRADE);
    char *host = header_value(s->headers, s->header_count, ":authority");
    if (!host) host = header_value(s->headers, s->header_count, "host");
    char *path = header_value(s->headers, s->header_count, ":path");

    /* cloudflared's h2 request classification order: update-configuration,
     * websocket, TCP (cf-cloudflared-proxy-src), control-stream, plain HTTP. */
    if (internal && strcasecmp(internal, "update-configuration") == 0) {
        s->kind = STREAM_CONFIG_UPDATE;
        LOG_DEBUG("configuration update stream %d opened\n", s->id);
        return send_response(ctx, s, 200, NULL, 0, 0);
    }

    int ws_mode = internal && strcasecmp(internal, "websocket") == 0;
    char *tcp_src = header_value(s->headers, s->header_count, HEADER_TCP_SRC);

    if (!ws_mode && tcp_src &&
        !(internal && strcasecmp(internal, "control-stream") == 0)) {
        /* WARP-style raw TCP connect: the request head carries the origin
         * destination as "host:port" in the path/authority. */
        const route_t *tr = route_match(&ctx->config, host ? host : "", path ? path : "/");
        if (!tr || (tr->service != SERVICE_TCP && tr->service != SERVICE_TCP_WS)) {
            s->kind = STREAM_REJECT;
            return send_response(ctx, s, 502, NULL, 0, 1);
        }
        s->rule = *tr;
        s->rule_set = 1;
        if (host) snprintf(s->req_host, sizeof(s->req_host), "%s", host);
        s->kind = STREAM_TCP;
        if (connect_origin_adapter(s, tr->host, tr->port, SOCK_STREAM) != 0) {
            s->kind = STREAM_REJECT;
            return send_response(ctx, s, 502, NULL, 0, 1);
        }
        LOG_DEBUG("tcp stream %d: %s -> %s:%s\n", s->id, tr->domain, tr->host, tr->port);
        return send_response(ctx, s, 200, NULL, 0, 0);
    }

    if (internal && strcasecmp(internal, "control-stream") == 0) {
        s->kind = STREAM_CONTROL;
        ctx->control_stream_id = s->id;
        if (send_response(ctx, s, 200, NULL, 0, 0) != 0) return -1;
        tunnel_auth_t auth = {.account_tag = ctx->token.account_tag,
                              .tunnel_secret = ctx->token.tunnel_secret,
                              .tunnel_secret_len = ctx->token.tunnel_secret_len};
        conn_options_t opts = {.client_id = ctx->client_id,
                               .version = MINI_VERSION,
                               .arch = "linux",
                               .features = DEFAULT_FEATURES,
                               .feature_count = sizeof(DEFAULT_FEATURES) / sizeof(DEFAULT_FEATURES[0]),
                               .compression_quality = 0,
                               .replace_existing = false,
                               .num_previous_attempts = (uint8_t)(ctx->attempt > 255 ? 255 : ctx->attempt)};
        uint8_t reg[8192];
        size_t reg_len = 0;
        if (control_stream_encode_register(&auth, ctx->token.tunnel_id, 16, (uint8_t)ctx->conn_index, &opts, reg,
                                           sizeof(reg), &reg_len) != 0) {
            LOG_ERROR("failed to encode registration RPC\n");
            return -1;
        }
        LOG_INFO("control stream: sending registration (%zu bytes)\n", reg_len);
        return submit_data(ctx, s->id, reg, reg_len, 0);
    }

    const route_t *hr = route_match(&ctx->config, host ? host : "", path ? path : "/");
    if (hr) {
        if (path_matches_prefix(path, ctx->vless_path)) {
            if (!ws_mode) {
                s->kind = STREAM_REJECT;
                return send_response(ctx, s, 404, NULL, 0, 1);
            }
            char *key = header_value(s->headers, s->header_count, "sec-websocket-key");
            if (!key) {
                s->kind = STREAM_REJECT;
                return send_response(ctx, s, 404, NULL, 0, 1);
            }
            char accept[128];
            websocket_accept(key, accept, sizeof(accept));
            nghttp2_nv extra[] = {nv_lit("connection", "Upgrade"),
                                  nv_lit("upgrade", "websocket"),
                                  nv_lit("sec-websocket-accept", accept)};
            s->kind = STREAM_VLESS;
            LOG_DEBUG("vless path stream %d: /%s\n", s->id, ctx->vless_path);
            return send_response(ctx, s, 200, extra, 3, 0);
        }

        char ws_host[256], ws_port[16];
        int ws_path = parse_websockify_path(path, ctx->websockify_path, ws_host, sizeof(ws_host),
                                            ws_port, sizeof(ws_port));
        if (ws_path != 0) {
            if (ws_path < 0 || !ws_mode) {
                s->kind = STREAM_REJECT;
                return send_response(ctx, s, 404, NULL, 0, 1);
            }
            char *key = header_value(s->headers, s->header_count, "sec-websocket-key");
            if (!key) {
                s->kind = STREAM_REJECT;
                return send_response(ctx, s, 404, NULL, 0, 1);
            }
            if (connect_origin_adapter(s, ws_host, ws_port, SOCK_STREAM) != 0) {
                s->kind = STREAM_REJECT;
                return send_response(ctx, s, 502, NULL, 0, 1);
            }
            char accept[128];
            websocket_accept(key, accept, sizeof(accept));
            nghttp2_nv extra[] = {nv_lit("connection", "Upgrade"),
                                  nv_lit("upgrade", "websocket"),
                                  nv_lit("sec-websocket-accept", accept)};
            s->kind = STREAM_WS;
            LOG_DEBUG("websockify path stream %d: /%s -> %s:%s\n", s->id,
                    ctx->websockify_path, ws_host, ws_port);
            return send_response(ctx, s, 200, extra, 3, 0);
        }

        s->rule = *hr;
        s->rule_set = 1;
        if (host) snprintf(s->req_host, sizeof(s->req_host), "%s", host);

        if (hr->service == SERVICE_STATUS) {
            s->kind = STREAM_STATUS;
            nghttp2_nv extra[] = {nv_lit("content-length", "0")};
            return send_response(ctx, s, hr->status_code, extra, 1, 1);
        }
        if (hr->service == SERVICE_HELLO) {
            s->kind = STREAM_HELLO;
            nghttp2_nv extra[] = {nv_lit("content-type", "text/plain; charset=utf-8"),
                                  nv_lit("content-length", "11")};
            if (send_response(ctx, s, 200, extra, 2, 0) != 0) return -1;
            return submit_data(ctx, s->id, (const uint8_t *)"hello world", 11, 1);
        }
        if (hr->service == SERVICE_TCP || hr->service == SERVICE_TCP_WS) {
            /* ssh/rdp/smb/tcp eyeballs arrive as WebSocket upgrades; the
             * origin receives decoded bytes and replies are re-framed. */
            if (!ws_mode) {
                s->kind = STREAM_REJECT;
                return send_response(ctx, s, 502, NULL, 0, 1);
            }
            char *key = header_value(s->headers, s->header_count, "sec-websocket-key");
            if (!key) {
                s->kind = STREAM_REJECT;
                return send_response(ctx, s, 404, NULL, 0, 1);
            }
            if (connect_origin_adapter(s, hr->host, hr->port, SOCK_STREAM) != 0) {
                s->kind = STREAM_REJECT;
                return send_response(ctx, s, 502, NULL, 0, 1);
            }
            char accept[128];
            websocket_accept(key, accept, sizeof(accept));
            nghttp2_nv extra[] = {nv_lit("connection", "Upgrade"),
                                  nv_lit("upgrade", "websocket"),
                                  nv_lit("sec-websocket-accept", accept)};
            s->kind = STREAM_WS;
            LOG_DEBUG("tcp-over-ws stream %d: %s -> %s:%s\n", s->id, hr->domain, hr->host, hr->port);
            return send_response(ctx, s, 200, extra, 3, 0);
        }
        if (hr->service == SERVICE_UNIX || hr->service == SERVICE_UNIX_TLS) {
            int fd = dial_unix(hr->host);
            if (fd < 0 || stream_adopt_origin(ctx, s, fd) != 0) {
                s->kind = STREAM_REJECT;
                return send_response(ctx, s, 502, NULL, 0, 1);
            }
        } else {
            /* Plain HTTP origins may reuse a pooled keep-alive connection. */
            int pooled_fd = -1;
            if (hr->service == SERVICE_HTTP && !ws_mode)
                pooled_fd = origin_pool_take(ctx->runtime->origins, hr->host, hr->port,
                                             hr->origin.keepalive_timeout_ms);
            if (pooled_fd >= 0) {
                if (stream_adopt_origin(ctx, s, pooled_fd) != 0) {
                    s->kind = STREAM_REJECT;
                    return send_response(ctx, s, 502, NULL, 0, 1);
                }
                s->pooled = 1;
            } else {
                int timeout = hr->origin.connect_timeout_ms >= 0 ? hr->origin.connect_timeout_ms : 30000;
                s->dial = net_dial_start(s->resolver, hr->host, hr->port, SOCK_STREAM, timeout);
                if (!s->dial) {
                    s->kind = STREAM_REJECT;
                    return send_response(ctx, s, 502, NULL, 0, 1);
                }
            }
        }
        s->kind = STREAM_HTTP;
        s->http_is_ws = ws_mode;
        LOG_DEBUG("http stream %d%s: %s -> %s:%s\n", s->id, ws_mode ? " websocket" : "",
                hr->domain, hr->host, hr->port);
        if (send_http_origin_request(s, ws_mode) != 0) {
            s->kind = STREAM_REJECT;
            return send_response(ctx, s, 502, NULL, 0, 1);
        }
        return 0;
    }

    if (ws_mode) {
        s->kind = STREAM_REJECT;
        return send_response(ctx, s, 403, NULL, 0, 1);
    }

    s->kind = STREAM_REJECT;
    return send_response(ctx, s, 404, NULL, 0, 1);
}

static int on_begin_headers_cb(nghttp2_session *session, const nghttp2_frame *frame,
                               void *user_data) {
    (void)session;
    h2_ctx_t *ctx = user_data;
    if (frame->hd.type == NGHTTP2_HEADERS && frame->headers.cat == NGHTTP2_HCAT_REQUEST) {
        if (!find_stream(ctx, frame->hd.stream_id) && !add_stream(ctx, frame->hd.stream_id))
            nghttp2_submit_rst_stream(session, NGHTTP2_FLAG_NONE, frame->hd.stream_id, NGHTTP2_REFUSED_STREAM);
    }
    return 0;
}

static int on_header_cb(nghttp2_session *session, const nghttp2_frame *frame, const uint8_t *name,
                        size_t namelen, const uint8_t *value, size_t valuelen, uint8_t flags,
                        void *user_data) {
    (void)session;
    (void)flags;
    h2_ctx_t *ctx = user_data;
    stream_t *s = find_stream(ctx, frame->hd.stream_id);
    if (!s) return 0;
    if (s->header_count >= MAX_HEADERS || namelen >= sizeof(((h2_header_t *)0)->name) ||
        valuelen >= sizeof(((h2_header_t *)0)->value)) return NGHTTP2_ERR_TEMPORAL_CALLBACK_FAILURE;
    if (s->header_count == s->header_capacity) {
        size_t capacity = s->header_capacity ? s->header_capacity * 2 : 8;
        h2_header_t *headers = realloc(s->headers, capacity * sizeof(*headers));
        if (!headers) return NGHTTP2_ERR_TEMPORAL_CALLBACK_FAILURE;
        s->headers = headers;
        s->header_capacity = capacity;
    }
    snprintf(s->headers[s->header_count].name, sizeof(s->headers[s->header_count].name), "%.*s",
             (int)namelen, name);
    snprintf(s->headers[s->header_count].value, sizeof(s->headers[s->header_count].value), "%.*s",
             (int)valuelen, value);
    s->header_count++;
    return 0;
}

static int on_frame_recv_cb(nghttp2_session *session, const nghttp2_frame *frame, void *user_data) {
    (void)session;
    h2_ctx_t *ctx = user_data;
    if (frame->hd.type == NGHTTP2_HEADERS && frame->headers.cat == NGHTTP2_HCAT_REQUEST) {
        stream_t *s = find_stream(ctx, frame->hd.stream_id);
        if (s) {
            if (start_stream(ctx, s) != 0) fail_stream(ctx, s);
            free(s->headers);
            s->headers = NULL;
            s->header_count = s->header_capacity = 0;
        }
    }
    if ((frame->hd.type == NGHTTP2_HEADERS || frame->hd.type == NGHTTP2_DATA) &&
        (frame->hd.flags & NGHTTP2_FLAG_END_STREAM)) {
        stream_t *s = find_stream(ctx, frame->hd.stream_id);
        if (s) s->client_eof = 1;
        if (s && s->kind == STREAM_CONTROL && !ctx->unregister_acked) ctx->stopping = 1;
    }
    if (frame->hd.type == NGHTTP2_GOAWAY) {
        LOG_INFO("conn=%u received GOAWAY error=%u", ctx->conn_index, frame->goaway.error_code);
        ctx->stopping = 1;
    }
    if (frame->hd.type == NGHTTP2_PING && (frame->hd.flags & NGHTTP2_FLAG_ACK) &&
        ctx->ping_pending && !memcmp(ctx->ping_data, frame->ping.opaque_data, 8)) {
        LOG_DEBUG("conn=%u ping ACK rtt_ms=%lld", ctx->conn_index,
                  (long long)(monotonic_ms() - (ctx->ping_deadline - PING_TIMEOUT_MS)));
        ctx->ping_pending = 0;
        ctx->next_ping = monotonic_ms() + PING_INTERVAL_MS;
    }
    return 0;
}

static int on_stream_close_cb(nghttp2_session *session, int32_t stream_id, uint32_t error_code,
                              void *user_data) {
    (void)session;
    h2_ctx_t *ctx = user_data;
    stream_t *s = find_stream(ctx, stream_id);
    if (s && s->kind != STREAM_CONFIG_UPDATE) {
        LOG_DEBUG("stream %d closed by edge error=%u kind=%d to_origin=%zu to_edge=%zu inflight=%d\n",
                stream_id, error_code, s->kind, s->to_origin.bytes, s->to_edge.bytes,
                s->edge_data_inflight);
    }
    if (stream_id == ctx->control_stream_id && !ctx->unregister_acked) ctx->stopping = 1;
    free_pending_data(ctx, stream_id);
    remove_stream(ctx, stream_id);
    return 0;
}

static int on_data_chunk_recv_cb(nghttp2_session *session, uint8_t flags, int32_t stream_id,
                                 const uint8_t *data, size_t len, void *user_data) {
    (void)session;
    (void)flags;
    h2_ctx_t *ctx = user_data;
    /* Returning connection credit must not depend on one origin draining its
     * queue. Only that stream's WINDOW_UPDATE is withheld by backpressure. */
    if (nghttp2_session_consume_connection(session, len) != 0) return NGHTTP2_ERR_CALLBACK_FAILURE;
    stream_t *s = find_stream(ctx, stream_id);
    if (!s) return 0;
    if (s->reset_pending) {
        nghttp2_session_consume_stream(session, stream_id, len);
        return 0;
    }
    if (s->kind == STREAM_CONTROL) {
        if (buffer_append(&s->ctrl_in, &s->ctrl_in_len, &s->ctrl_in_capacity, CONTROL_BUFFER_LIMIT, data, len) != 0) {
            s->ctrl_in_len = 0;
            nghttp2_session_consume_stream(ctx->session, stream_id, len);
            return 0;
        }
        nghttp2_session_consume_stream(ctx->session, stream_id, len);
        for (;;) {
            size_t msg = capnp_wire_message_size(s->ctrl_in, s->ctrl_in_len);
            if (!msg) break;
            registration_result_t rr;
            if (control_stream_decode_response(s->ctrl_in, msg, &rr) == 0) {
                if (rr.is_bootstrap) {
                    LOG_INFO("control stream: bootstrap acknowledged\n");
                } else if (rr.success) {
                    if (rr.unregister_ack) {
                        ctx->unregister_acked = 1;
                        LOG_INFO("unregistered tunnel connection\n");
                    } else {
                        ctx->registered = 1;
                        LOG_INFO("conn=%u registered location=%s", ctx->conn_index, rr.location);
                        LOG_INFO("registered: uuid=%s location=%s remote=%d\n", rr.uuid,
                                rr.location, rr.tunnel_is_remote);
                    }
                } else {
                    LOG_ERROR("conn=%u registration error: %s retry=%d", ctx->conn_index, rr.error, rr.should_retry);
                    ctx->stopping = 1;
                    if (!rr.should_retry && !strstr(rr.error, "EDUPCONN") &&
                        !strstr(rr.error, "Duplicate") && !strstr(rr.error, "duplicate"))
                        atomic_store(&ctx->runtime->fatal_error, 1);
                }
            }
            memmove(s->ctrl_in, s->ctrl_in + msg, s->ctrl_in_len - msg);
            s->ctrl_in_len -= msg;
        }
    } else if ((s->kind == STREAM_HTTP || s->kind == STREAM_TCP) &&
               (s->origin_fd >= 0 || s->dial)) {
        s->h2_unconsumed += len;
        if (s->to_origin.bytes + len > STREAM_QUEUE_HIGH) {
            LOG_DEBUG("stream %d origin queue overflow: queued=%zu incoming=%zu\n", s->id,
                    s->to_origin.bytes, len);
            fail_stream(ctx, s);
        } else {
            if (queue_append(&s->to_origin, data, len, 0) != 0) {
                fail_stream(ctx, s);
                return 0;
            }
            maybe_consume_stream(ctx, s, 0);
        }
    } else if (s->kind == STREAM_CONFIG_UPDATE) {
        if (buffer_append(&s->config_in, &s->config_in_len, &s->config_in_capacity, CONFIG_BUFFER_LIMIT, data, len) != 0) {
            LOG_INFO("configuration update too large; dropping buffer\n");
            s->config_in_len = 0;
            nghttp2_session_consume_stream(ctx->session, stream_id, len);
            return 0;
        }
        nghttp2_session_consume_stream(ctx->session, stream_id, len);
        if (flags & NGHTTP2_FLAG_END_STREAM) {
            int version = 0;
            char err[256] = {0};
            int ok = apply_remote_config(ctx, s->config_in, s->config_in_len, &version, err,
                                         sizeof(err)) == 0;
            char resp[384];
            if (ok) {
                snprintf(resp, sizeof(resp), "{\"latestAppliedVersion\":%d,\"err\":\"\"}\n",
                         version);
            } else {
                snprintf(resp, sizeof(resp), "{\"latestAppliedVersion\":%d,\"err\":\"%s\"}\n",
                         ctx->config.version, err);
            }
            submit_data(ctx, s->id, (const uint8_t *)resp, strlen(resp), 1);
        }
    } else if (s->kind == STREAM_WS || s->kind == STREAM_VLESS) {
        s->h2_unconsumed += len;
        if ((s->kind == STREAM_WS || s->vless.header_done) && s->origin_fd < 0 && !s->dial) {
            maybe_consume_stream(ctx, s, 1);
            return 0;
        }
        if (buffer_append(&s->ws_in, &s->ws_in_len, &s->ws_in_capacity, WS_BUFFER_SIZE, data, len) != 0) {
            LOG_DEBUG("stream %d websocket frame buffer overflow: buffered=%zu incoming=%zu\n",
                    s->id, s->ws_in_len, len);
            s->ws_in_len = 0;
            origin_conn_close(&s->origin);
            s->origin_fd = -1;
            fail_stream(ctx, s);
            return 0;
        }
        for (;;) {
            uint8_t *plain = malloc(WS_BUFFER_SIZE);
            if (!plain) { fail_stream(ctx, s); return 0; }
            size_t used = 0;
            int opcode = 0;
            ssize_t n = ws_read_frame(s->ws_in, s->ws_in_len, &used, plain, WS_BUFFER_SIZE, &opcode);
            if (n == 0 && used == 0) {
                free(plain);
                break;
            }
            if (n < 0 || opcode == 0x8) {
                if (n < 0) fail_stream(ctx, s);
                else {
                    origin_conn_close(&s->origin);
                    s->origin_fd = -1;
                    net_dial_destroy(s->dial); s->dial = NULL;
                    queue_clear(&s->to_origin);
                    const uint8_t close_frame[] = {0x88, 0};
                    if (queue_append(&s->to_edge, close_frame, sizeof(close_frame), 0) != 0) fail_stream(ctx, s);
                    s->edge_eof_pending = 1;
                }
                s->ws_in_len = 0;
                free(plain);
                break;
            }
            if (opcode == 0x9) {
                uint8_t *pong = NULL;
                size_t pong_len;
                if (n > 125 || encode_ws_binary(plain, (size_t)n, &pong, &pong_len) != 0) {
                    free(plain); fail_stream(ctx, s); break;
                }
                pong[0] = 0x8a;
                if (queue_append(&s->to_edge, pong, pong_len, 0) != 0) fail_stream(ctx, s);
                free(pong);
            }
            if (opcode == 0x2 || opcode == 0x1 || opcode == 0x0) {
                if (s->kind == STREAM_WS && (s->origin_fd >= 0 || s->dial)) {
                    if (s->to_origin.bytes + (size_t)n > STREAM_QUEUE_HIGH ||
                        queue_append(&s->to_origin, plain, (size_t)n, 0) != 0) {
                        LOG_DEBUG("stream %d websocket origin queue overflow: queued=%zu incoming=%zd\n",
                                s->id, s->to_origin.bytes, n);
                        fail_stream(ctx, s);
                        s->ws_in_len = 0;
                        free(plain);
                        break;
                    }
                } else if (s->kind == STREAM_VLESS) {
                    ws_send_ctx_t ws_ctx = {.ctx = ctx, .stream = s};
                    if (vless_handle_client_data(&s->vless, s->id, plain, (size_t)n,
                                                 connect_origin_adapter, enqueue_origin_adapter, s,
                                                 send_ws_binary_adapter, &ws_ctx) != 0) {
                        fail_stream(ctx, s);
                        s->ws_in_len = 0;
                        free(plain);
                        break;
                    }
                }
            }
            memmove(s->ws_in, s->ws_in + used, s->ws_in_len - used);
            s->ws_in_len -= used;
            free(plain);
        }
        maybe_consume_stream(ctx, s, 0);
    } else {
        nghttp2_session_consume_stream(ctx->session, stream_id, len);
    }
    return 0;
}

static int flush_tls_out(h2_ctx_t *ctx) {
    while (ctx->tls_out.head) {
        q_chunk_t *c = ctx->tls_out.head;
        size_t left = c->len - c->off;
        int n = SSL_write(ctx->ssl, c->data + c->off, (int)left);
        if (n <= 0) {
            int e = SSL_get_error(ctx->ssl, n);
            if (e == SSL_ERROR_WANT_READ || e == SSL_ERROR_WANT_WRITE) {
                ctx->ssl_write_want = e == SSL_ERROR_WANT_READ ? POLLIN : POLLOUT;
                return 0;
            }
            return -1;
        }
        ctx->ssl_write_want = 0;
        queue_consume_head(&ctx->tls_out, (size_t)n);
    }
    return 0;
}

static int send_pending(h2_ctx_t *ctx) {
    const uint8_t *data;
    if (ctx->tls_out.bytes) {
        if (flush_tls_out(ctx) != 0) return -1;
        if (ctx->tls_out.bytes >= TLS_QUEUE_LOW) return 0;
    }
    for (;;) {
        if (ctx->tls_out.bytes >= TLS_QUEUE_LOW) break;
        if (ctx->tls_out.bytes + (BUF_SIZE * 2) > TLS_QUEUE_HIGH) {
            if (flush_tls_out(ctx) != 0) return -1;
            if (ctx->tls_out.bytes + (BUF_SIZE * 2) > TLS_QUEUE_HIGH) break;
        }
        ssize_t len = nghttp2_session_mem_send(ctx->session, &data);
        if (len < 0) return -1;
        if (len == 0) break;
        if (ctx->tls_out.bytes + (size_t)len > TLS_QUEUE_HIGH) {
            LOG_ERROR("TLS output backpressure: queued=%zu pending=%zd\n",
                    ctx->tls_out.bytes, len);
            return -1;
        }
        if (queue_append(&ctx->tls_out, data, (size_t)len, 0) != 0) return -1;
        if (ctx->tls_out.bytes >= TLS_QUEUE_LOW) {
            if (flush_tls_out(ctx) != 0) return -1;
            if (ctx->tls_out.bytes >= TLS_QUEUE_LOW) break;
        }
    }
    return flush_tls_out(ctx);
}

/* Cursors are IDs, never pointers: asynchronous resets can destroy streams. */
static stream_t *next_fair_stream(h2_ctx_t *ctx, int direction) {
    int32_t cursor = direction == FAIR_SEND ? ctx->send_cursor : ctx->receive_cursor;
    stream_t *after = NULL, *first = NULL;
    for (stream_t *s = ctx->streams; s; s = s->next) {
        if (!(direction == FAIR_SEND ? send_ready(ctx, s) : receive_ready(s))) continue;
        if (!first || s->id < first->id) first = s;
        if (s->id > cursor && (!after || s->id < after->id)) after = s;
    }
    return after ? after : first;
}

static void publish_fair_work(h2_ctx_t *ctx, int direction) {
    if (!ctx->runtime) return;
    unsigned count = 0;
    if (direction != FAIR_SEND || !edge_backpressure_active(ctx))
        for (stream_t *s = ctx->streams; s; s = s->next)
            count += direction == FAIR_SEND ? send_ready(ctx, s) : receive_ready(s);
    fair_group_update(&ctx->runtime->fair, direction, ctx->conn_index, count);
}

static int take_fair_credit(h2_ctx_t *ctx, int direction, size_t bytes) {
    if (!ctx->runtime) return 1;
    int ok = fair_group_take(&ctx->runtime->fair, direction, ctx->conn_index, bytes);
    ctx->fair_wait[direction] = !ok;
    return ok;
}

static int drain_receive_credit(h2_ctx_t *ctx) {
    publish_fair_work(ctx, FAIR_RECEIVE);
    for (size_t issued = 0; issued < EDGE_QUEUE_DRAIN_LIMIT;) {
        stream_t *s = next_fair_stream(ctx, FAIR_RECEIVE);
        if (!s) break;
        size_t n = s->h2_unconsumed < FAIR_QUANTUM ? s->h2_unconsumed : FAIR_QUANTUM;
        if (!take_fair_credit(ctx, FAIR_RECEIVE, n)) break;
        if (nghttp2_session_consume_stream(ctx->session, s->id, n) != 0) return -1;
        s->h2_unconsumed -= n;
        ctx->receive_cursor = s->id;
        issued += n;
        publish_fair_work(ctx, FAIR_RECEIVE);
    }
    return 0;
}

static int drain_edge_queues(h2_ctx_t *ctx) {
    /* Flush control frames before granting business DATA. Only a bounded
     * quantum is submitted at a time, independent of peer priority hints. */
    if (send_pending(ctx) != 0) return -1;
    publish_fair_work(ctx, FAIR_SEND);
    for (size_t submitted = 0; submitted < EDGE_QUEUE_DRAIN_LIMIT && !edge_backpressure_active(ctx);) {
        stream_t *s = next_fair_stream(ctx, FAIR_SEND);
        if (!s) break;
        size_t n = s->to_edge.bytes < FAIR_QUANTUM ? s->to_edge.bytes : FAIR_QUANTUM;
        int32_t window = nghttp2_session_get_stream_remote_window_size(ctx->session, s->id);
        int32_t conn_window = nghttp2_session_get_remote_window_size(ctx->session);
        if (window > conn_window) window = conn_window;
        if (n > (size_t)window) n = (size_t)window;
        if (!take_fair_credit(ctx, FAIR_SEND, n)) break;
        uint8_t data[FAIR_QUANTUM];
        size_t copied = 0;
        /* Coalesce short reads: fairness counts bytes, not queue fragments. */
        for (q_chunk_t *c = s->to_edge.head; copied < n; c = c->next) {
            size_t part = c->len - c->off;
            if (part > n - copied) part = n - copied;
            memcpy(data + copied, c->data + c->off, part);
            copied += part;
        }
        if (submit_data_owned(ctx, s->id, data, n, 0, s) != 0) return -1;
        for (size_t left = n; left;) {
            size_t part = s->to_edge.head->len - s->to_edge.head->off;
            if (part > left) part = left;
            queue_consume_head(&s->to_edge, part);
            left -= part;
        }
        ctx->send_cursor = s->id;
        submitted += n;
        if (send_pending(ctx) != 0) return -1;
        publish_fair_work(ctx, FAIR_SEND);
    }
    /* Empty END_STREAM does not consume flow-control credit. */
    for (stream_t *s = ctx->streams; s; s = s->next) {
        if (!s->reset_pending && !s->edge_data_inflight && !s->to_edge.head &&
            s->edge_eof_pending && !s->eof_sent) {
            if (submit_data_owned(ctx, s->id, NULL, 0, 1, s) != 0) return -1;
            s->eof_sent = 1;
            s->edge_eof_pending = 0;
        }
    }
    publish_fair_work(ctx, FAIR_SEND);
    return 0;
}

static void recv_edge_once(h2_ctx_t *ctx, SSL *ssl) {
    uint8_t buf[BUF_SIZE];
    int n = SSL_read(ssl, buf, sizeof(buf));
    if (n > 0) {
        ssize_t rv = nghttp2_session_mem_recv(ctx->session, buf, (size_t)n);
        if (rv < 0) {
            LOG_ERROR("nghttp2 recv error during shutdown: %s\n", nghttp2_strerror((int)rv));
            ctx->stopping = 1;
        }
    }
}

static void graceful_shutdown_control(h2_ctx_t *ctx, int edge_fd) {
    if (!ctx->registered || ctx->control_stream_id <= 0) return;

    uint8_t msg[512];
    size_t msg_len = 0;
    if (control_stream_encode_unregister(msg, sizeof(msg), &msg_len) != 0) {
        LOG_ERROR("failed to encode unregister RPC\n");
        return;
    }

    LOG_INFO("control stream: sending unregister (%zu bytes)\n", msg_len);
    if (submit_data(ctx, ctx->control_stream_id, msg, msg_len, 0) != 0 || send_pending(ctx) != 0) {
        LOG_ERROR("failed to send unregister RPC\n");
        return;
    }

    for (int waited_ms = 0; waited_ms < 5000 && !ctx->unregister_acked; waited_ms += 100) {
        struct pollfd pfd;
        pfd.fd = edge_fd;
        pfd.events = POLLIN;
        pfd.revents = 0;
        int pr = poll(&pfd, 1, 100);
        if (pr < 0) {
            if (errno == EINTR) continue;
            break;
        }
        if (pr > 0 && (pfd.revents & (POLLIN | POLLHUP | POLLERR))) recv_edge_once(ctx, ctx->ssl);
        if (send_pending(ctx) != 0) break;
    }

    if (!ctx->unregister_acked) LOG_INFO("unregister sent; closing edge connection\n");

    submit_data(ctx, ctx->control_stream_id, NULL, 0, 1);
    nghttp2_submit_goaway(ctx->session, NGHTTP2_FLAG_NONE, 0, NGHTTP2_NO_ERROR, NULL, 0);
    send_pending(ctx);
}

static int edge_wait(tunnel_runtime_t *runtime, int fd, short events, int64_t deadline,
                     unsigned generation) {
    while (!g_shutdown_requested && atomic_load(&runtime->fatal_error) != 1) {
        if (atomic_load(&runtime->network_generation) != generation) { errno = ENETRESET; return -1; }
        int64_t remaining = deadline - monotonic_ms();
        if (remaining <= 0) { errno = ETIMEDOUT; return -1; }
        struct pollfd pfd = {.fd = fd, .events = events};
        int n = poll(&pfd, 1, remaining < 100 ? (int)remaining : 100);
        if (n > 0) return 0;
        if (n < 0 && errno != EINTR) return -1;
    }
    errno = EINTR;
    return -1;
}

static int tls_connect_edge(tunnel_runtime_t *runtime, const edge_addr_t *addr,
                            unsigned index, SSL **out_ssl) {
    unsigned generation = atomic_load(&runtime->network_generation);
    int fd = net_connect_addr(addr);
    if (fd < 0) return -1;
    /* TCP dialing and TLS handshake each get their own 15-second deadline. */
    if (edge_wait(runtime, fd, POLLOUT, monotonic_ms() + 15000, generation) != 0 ||
        net_connect_ready(fd) != 0) {
        LOG_ERROR("conn=%u TCP dial failed: %s", index, strerror(errno));
        close(fd); return -1;
    }
    net_edge_send_buffer(fd);
    SSL *ssl = SSL_new(runtime->tls_context);
    if (!ssl) { close(fd); return -1; }
    if (SSL_set_fd(ssl, fd) != 1 || SSL_set_tlsext_host_name(ssl, EDGE_SNI) != 1 ||
        SSL_set1_host(ssl, EDGE_SNI) != 1) goto fail;
    SSL_set_mode(ssl, SSL_MODE_ENABLE_PARTIAL_WRITE);
    int64_t deadline = monotonic_ms() + 15000;
    for (;;) {
        int n = SSL_connect(ssl);
        if (n == 1) break;
        int error = SSL_get_error(ssl, n);
        if (error != SSL_ERROR_WANT_READ && error != SSL_ERROR_WANT_WRITE) {
            LOG_ERROR("conn=%u TLS handshake failed ssl_error=%d verify=%ld", index, error,
                      SSL_get_verify_result(ssl));
            goto fail;
        }
        if (edge_wait(runtime, fd, error == SSL_ERROR_WANT_READ ? POLLIN : POLLOUT,
                      deadline, generation) != 0) {
            LOG_ERROR("conn=%u TLS handshake deadline/interruption: %s", index, strerror(errno));
            goto fail;
        }
    }
    *out_ssl = ssl;
    return fd;
fail:
    SSL_free(ssl);
    close(fd);
    return -1;
}

static int init_h2(h2_ctx_t *ctx) {
    nghttp2_session_callbacks *cb;
    if (nghttp2_session_callbacks_new(&cb) != 0) return -1;
    nghttp2_session_callbacks_set_on_begin_headers_callback(cb, on_begin_headers_cb);
    nghttp2_session_callbacks_set_on_header_callback(cb, on_header_cb);
    nghttp2_session_callbacks_set_on_frame_recv_callback(cb, on_frame_recv_cb);
    nghttp2_session_callbacks_set_on_frame_send_callback(cb, on_frame_send_cb);
    nghttp2_session_callbacks_set_on_stream_close_callback(cb, on_stream_close_cb);
    nghttp2_session_callbacks_set_on_data_chunk_recv_callback(cb, on_data_chunk_recv_cb);
    nghttp2_option *option = NULL;
    if (nghttp2_option_new(&option) != 0) {
        nghttp2_session_callbacks_del(cb);
        return -1;
    }
    nghttp2_option_set_no_auto_window_update(option, 1);
    int rv = nghttp2_session_server_new2(&ctx->session, cb, ctx, option);
    nghttp2_option_del(option);
    nghttp2_session_callbacks_del(cb);
    if (rv != 0) return -1;
    nghttp2_settings_entry iv[] = {{NGHTTP2_SETTINGS_MAX_CONCURRENT_STREAMS, 1024},
                                   {NGHTTP2_SETTINGS_INITIAL_WINDOW_SIZE, 32 * 1024}};
    return nghttp2_submit_settings(ctx->session, NGHTTP2_FLAG_NONE, iv, 2);
}

/* Consume decoded response body bytes into the edge queue. Returns 0 ok,
 * -1 queue full. *done is set when the response body is complete. */
static int http_body_emit(h2_ctx_t *ctx, stream_t *s, const uint8_t *data, size_t len, int *done) {
    (void)ctx;
    *done = 0;
    if (s->http_has_content_length) {
        size_t remaining = s->http_content_length - s->http_body_sent;
        if (len > remaining) len = remaining;
        s->http_body_sent += len;
        *done = s->http_body_sent >= s->http_content_length;
    }
    if (len && queue_append(&s->to_edge, data, len, 0) != 0) return -1;
    if (*done) s->edge_eof_pending = 1;
    return 0;
}

/* Incremental chunked-transfer decoding. Returns 0 ok, -1 malformed/full. */
static int chunked_emit(h2_ctx_t *ctx, stream_t *s, const uint8_t *data, size_t len, int *done) {
    *done = 0;
    size_t i = 0;
    while (i < len) {
        if (s->chunk_state == 0 || s->chunk_state == 3) {
            /* size line (or trailer line): accumulate until CRLF */
            while (i < len && data[i] != '\n') {
                if (s->chunk_line_len + 1 >= sizeof(s->chunk_line)) return -1;
                s->chunk_line[s->chunk_line_len++] = (char)data[i++];
            }
            if (i >= len) return 0;
            i++; /* '\n' */
            size_t ll = s->chunk_line_len;
            if (ll && s->chunk_line[ll - 1] == '\r') ll--;
            s->chunk_line[ll] = 0;
            s->chunk_line_len = 0;
            if (s->chunk_state == 3) {
                if (ll == 0) { *done = 1; s->edge_eof_pending = 1; return 0; }
                continue; /* trailer header line: drop */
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
            if (take && queue_append(&s->to_edge, data + i, take, 0) != 0) return -1;
            i += take;
            s->chunk_remaining -= take;
            if (!s->chunk_remaining) s->chunk_state = 2;
        } else { /* state 2: CRLF after chunk data */
            if (data[i] == '\r') { i++; continue; }
            if (data[i] == '\n') { i++; s->chunk_state = 0; continue; }
            return -1;
        }
    }
    return 0;
}

/* Finish a completed HTTP response: reuse the origin socket when the rule
 * allows keep-alive and the response was fully framed, else close it. */
static void http_response_complete(h2_ctx_t *ctx, stream_t *s) {
    int reuse = s->rule_set && s->rule.service == SERVICE_HTTP && !s->http_is_ws &&
                !s->origin.ssl && s->origin_fd >= 0 && !s->resp_conn_close &&
                s->rule.origin.keepalive_connections > 0 &&
                s->rule.origin.keepalive_timeout_ms > 0 &&
                (s->http_has_content_length || s->resp_chunked);
    if (reuse) {
        int fd = s->origin_fd;
        s->origin_fd = -1;
        s->origin.fd = -1;
        origin_pool_put(ctx->runtime->origins, s->rule.host, s->rule.port, fd,
                        s->rule.origin.keepalive_timeout_ms, s->rule.origin.keepalive_connections);
    } else {
        origin_conn_close(&s->origin);
        s->origin_fd = -1;
    }
}

static void scan_http_response_head(stream_t *s, const char *headers) {
    scan_http_content_length(s, headers);
    const char *p = strstr(headers, "\r\n");
    if (!p) return;
    p += 2;
    while (*p) {
        const char *e = strstr(p, "\r\n");
        if (!e || e == p) break;
        const char *colon = memchr(p, ':', (size_t)(e - p));
        if (colon && (size_t)(colon - p) == strlen("transfer-encoding") &&
            strncasecmp(p, "transfer-encoding", strlen("transfer-encoding")) == 0) {
            const char *value = colon + 1;
            while (*value == ' ' || *value == '\t') value++;
            if (strncasecmp(value, "chunked", 7) == 0) {
                s->resp_chunked = 1;
                s->http_has_content_length = 0; /* chunked beats content-length */
            }
        }
        p = e + 2;
    }
}

static void pump_origins(h2_ctx_t *ctx, struct pollfd *pfds, stream_t **poll_streams, int base,
                         int nfds) {
    size_t queued = total_edge_queue_bytes(ctx);
    size_t global_room = queued < STREAM_QUEUE_GLOBAL_HIGH ? STREAM_QUEUE_GLOBAL_HIGH - queued : 0;
    for (int idx = base; idx < nfds; idx++) {
        stream_t *s = poll_streams[idx];
        if (!s || s->origin_fd < 0 || s->origin_fd != pfds[idx].fd) continue;
        if (s->origin.tls_handshaking) continue;

        if ((pfds[idx].revents & POLLOUT) && s->to_origin.head) {
            if (queue_flush_origin(&s->to_origin, &s->origin) != 0) {
                fail_stream(ctx, s);
                continue;
            }
            maybe_consume_stream(ctx, s, 0);
        }

        if (pfds[idx].revents & (POLLIN | POLLHUP | POLLERR)) {
            uint8_t buf[BUF_SIZE];
            size_t capacity = origin_read_capacity(ctx, s, global_room);
            if (!capacity) continue;
            size_t before = s->to_edge.bytes;
            ssize_t n = origin_recv(&s->origin, buf, capacity);
            if (n > 0) {
                if (s->kind == STREAM_WS) {
                    if (send_ws_binary_h2(ctx, s, buf, (size_t)n) != 0) {
                        LOG_DEBUG("stream %d websocket edge queue full: incoming=%zd\n",
                                s->id, n);
                        fail_stream(ctx, s);
                    }
                } else if (s->kind == STREAM_VLESS) {
                    ws_send_ctx_t ws_ctx = {.ctx = ctx, .stream = s};
                    if (vless_send_origin_data(&s->vless, buf, (size_t)n, send_ws_binary_adapter,
                                               &ws_ctx) != 0) {
                        LOG_DEBUG("stream %d vless edge queue full: incoming=%zd\n",
                                s->id, n);
                        fail_stream(ctx, s);
                    }
                } else if (s->kind == STREAM_HTTP && !s->origin_headers_done) {
                    if (buffer_append(&s->origin_in, &s->origin_in_len, &s->origin_in_capacity, ORIGIN_BUFFER_LIMIT, buf, (size_t)n) != 0) {
                        send_response(ctx, s, 502, NULL, 0, 1);
                        s->eof_sent = 1;
                        origin_conn_close(&s->origin);
                        s->origin_fd = -1;
                        continue;
                    }
                    uint8_t *end = NULL;
                    for (size_t j = 3; j < s->origin_in_len; j++) {
                        if (s->origin_in[j - 3] == '\r' && s->origin_in[j - 2] == '\n' &&
                            s->origin_in[j - 1] == '\r' && s->origin_in[j] == '\n') {
                            end = s->origin_in + j + 1;
                            break;
                        }
                    }
                    if (end) {
                        size_t header_len = (size_t)(end - s->origin_in);
                        char hdrbuf[ORIGIN_BUFFER_LIMIT + 1];
                        memcpy(hdrbuf, s->origin_in, header_len);
                        hdrbuf[header_len] = 0;
                        scan_http_response_head(s, hdrbuf);
                        size_t body_len = s->origin_in_len - header_len;
                        const uint8_t *body = s->origin_in + header_len;
                        if (s->http_is_ws) {
                            if (submit_h2_headers_from_http(ctx, s, hdrbuf, 1) != 0 ||
                                (body_len && queue_append(&s->to_edge, body, body_len, 0) != 0)) {
                                fail_stream(ctx, s); continue;
                            }
                        } else {
                            parse_http_status(s, hdrbuf);
                            int done = 0;
                            if (submit_h2_headers_from_http(ctx, s, hdrbuf, 0) != 0) {
                                fail_stream(ctx, s); continue;
                            }
                            if (s->resp_chunked) {
                                if (chunked_emit(ctx, s, body, body_len, &done) != 0) {
                                    fail_stream(ctx, s); continue;
                                }
                            } else if (http_body_emit(ctx, s, body, body_len, &done) != 0) {
                                LOG_DEBUG("stream %d http edge queue full\n", s->id);
                                fail_stream(ctx, s);
                                continue;
                            }
                            if (!done && s->http_has_content_length && s->http_content_length == 0) {
                                done = 1;
                                s->edge_eof_pending = 1;
                            }
                            if (done) http_response_complete(ctx, s);
                        }
                        s->origin_headers_done = 1;
                        s->origin_in_len = 0;
                    }
                } else if (s->kind == STREAM_HTTP && !s->http_is_ws && s->resp_chunked) {
                    int done = 0;
                    if (chunked_emit(ctx, s, buf, (size_t)n, &done) != 0) {
                        fail_stream(ctx, s);
                        continue;
                    }
                    if (done) http_response_complete(ctx, s);
                } else if (s->kind == STREAM_HTTP && !s->http_is_ws &&
                           s->http_has_content_length) {
                    int done = 0;
                    if (http_body_emit(ctx, s, buf, (size_t)n, &done) != 0) {
                        LOG_DEBUG("stream %d http edge queue full\n", s->id);
                        fail_stream(ctx, s);
                        continue;
                    }
                    if (done) http_response_complete(ctx, s);
                } else if (queue_append(&s->to_edge, buf, (size_t)n, 0) != 0) {
                    LOG_DEBUG("stream %d edge queue append failed: incoming=%zd\n", s->id, n);
                    fail_stream(ctx, s);
                }
                if (s->to_edge.bytes > before) {
                    size_t added = s->to_edge.bytes - before;
                    global_room = added < global_room ? global_room - added : 0;
                }
            } else if (n < 0 && (errno == EAGAIN || errno == EWOULDBLOCK || errno == EINTR)) {
                continue;
            } else {
                if (n < 0) {
                    LOG_DEBUG("stream %d origin recv failed: errno=%d %s\n", s->id, errno,
                            strerror(errno));
                } else {
                    LOG_DEBUG("stream %d origin EOF\n", s->id);
                }
                origin_conn_close(&s->origin);
                s->origin_fd = -1;
                /* A pooled socket the origin had already closed: retry once
                 * on a fresh connection, but only when nothing was relayed. */
                if (s->pooled && s->kind == STREAM_HTTP && !s->response_started &&
                    !s->origin_headers_done && s->origin_in_len == 0 && !s->reset_pending) {
                    s->pooled = 0;
                    s->client_eof = 0;
                    s->origin_write_closed = 0;
                    queue_clear(&s->to_origin);
                    if (connect_origin_adapter(s, s->rule.host, s->rule.port, SOCK_STREAM) == 0 &&
                        send_http_origin_request(s, s->http_is_ws) == 0) {
                        LOG_DEBUG("stream %d stale pooled socket; retrying fresh", s->id);
                        continue;
                    }
                }
                if (!s->eof_sent) s->edge_eof_pending = 1;
            }
        }
    }
}

static int pump_dials(h2_ctx_t *ctx) {
    for (stream_t *s = ctx->streams; s; s = s->next) {
        if (s->dial) {
            int fd = -1;
            int n = net_dial_step(s->dial, &fd);
            if (n == 0) continue;
            net_dial_destroy(s->dial); s->dial = NULL;
            if (n < 0) {
                LOG_DEBUG("conn=%u stream=%d origin dial failed", ctx->conn_index, s->id);
                if ((s->kind == STREAM_HTTP || s->kind == STREAM_TCP) && !s->response_started) {
                    queue_clear(&s->to_origin);
                    maybe_consume_stream(ctx, s, 1);
                    send_response(ctx, s, 502, NULL, 0, 1);
                } else fail_stream(ctx, s);
                continue;
            }
            if (s->rule_set) {
                if (stream_adopt_origin(ctx, s, fd) != 0) {
                    if (s->kind == STREAM_HTTP && !s->response_started) {
                        queue_clear(&s->to_origin);
                        maybe_consume_stream(ctx, s, 1);
                        send_response(ctx, s, 502, NULL, 0, 1);
                    } else fail_stream(ctx, s);
                    continue;
                }
            } else {
                /* websockify/VLESS: plain TCP origins */
                s->origin_fd = fd;
                s->origin.fd = fd;
                net_tcp_keepalive(fd);
            }
        }
        if (s->origin.ssl && s->origin.tls_handshaking) {
            int n = origin_tls_step(&s->origin);
            if (n < 0) {
                if (s->kind == STREAM_HTTP && !s->response_started) {
                    origin_conn_close(&s->origin);
                    s->origin_fd = -1;
                    queue_clear(&s->to_origin);
                    maybe_consume_stream(ctx, s, 1);
                    send_response(ctx, s, 502, NULL, 0, 1);
                } else fail_stream(ctx, s);
                continue;
            }
        }
        if (s->client_eof && !s->origin_write_closed && s->origin_fd >= 0 && !s->to_origin.head &&
            !s->origin.tls_handshaking && s->kind != STREAM_HTTP &&
            !(s->kind == STREAM_VLESS && vless_is_udp(&s->vless))) {
            /* HTTP requests carry their own framing (Content-Length / no body);
             * half-closing here races the request flush when the edge's
             * END_STREAM arrives in the same poll cycle as dial completion. */
            shutdown(s->origin_fd, SHUT_WR);
            s->origin_write_closed = 1;
        }
    }
    return 0;
}

static int tick_health(h2_ctx_t *ctx) {
    int64_t now = monotonic_ms();
    if (!ctx->registered && now >= ctx->register_deadline) {
        LOG_ERROR("conn=%u tunnel registration deadline exceeded", ctx->conn_index);
        return -1;
    }
    if (ctx->ping_pending && now >= ctx->ping_deadline) {
        LOG_ERROR("conn=%u HTTP/2 PING timeout after %d ms tls_queued=%zu", ctx->conn_index,
                  PING_TIMEOUT_MS, ctx->tls_out.bytes);
        return -1;
    }
    if (!ctx->ping_pending && now >= ctx->next_ping) {
        uint64_t nonce = (uint64_t)now;
        for (unsigned i = 0; i < 8; i++) ctx->ping_data[i] = (uint8_t)(nonce >> (8 * i));
        if (nghttp2_submit_ping(ctx->session, NGHTTP2_FLAG_NONE, ctx->ping_data) != 0) return -1;
        ctx->ping_pending = 1;
        /* Includes time in the bounded TLS output queue: a locally stuck write
         * must not leave a PING without a deadline either. */
        ctx->ping_deadline = now + PING_TIMEOUT_MS;
    }
    if (now - ctx->last_stats >= 10000) {
        size_t origins = 0, dials = 0, providers = 0, origin_queued = 0;
        for (stream_t *s = ctx->streams; s; s = s->next) {
            origins += s->origin_fd >= 0;
            dials += s->dial != NULL;
            origin_queued += s->to_origin.bytes;
        }
        for (out_chunk_t *c = ctx->pending_data; c; c = c->next) providers++;
        LOG_DEBUG("conn=%u resources streams=%zu origins=%zu dials=%zu providers=%zu edge_queued=%zu origin_queued=%zu",
                  ctx->conn_index, ctx->stream_count, origins, dials, providers,
                  total_edge_queue_bytes(ctx), origin_queued);
        struct tcp_info info = {0};
        socklen_t info_len = sizeof(info);
        if (getsockopt(SSL_get_fd(ctx->ssl), IPPROTO_TCP, TCP_INFO, &info, &info_len) == 0)
            LOG_DEBUG("conn=%u transport remote_window=%d rtt_us=%u unacked=%u lost=%u retransmits=%u cwnd=%u",
                      ctx->conn_index, nghttp2_session_get_remote_window_size(ctx->session),
                      info.tcpi_rtt, info.tcpi_unacked, info.tcpi_lost, info.tcpi_total_retrans, info.tcpi_snd_cwnd);
        for (stream_t *s = ctx->streams; s; s = s->next)
            if (s->to_edge.bytes >= 32 * 1024)
                LOG_DEBUG("conn=%u stream=%d queued=%zu remote_window=%d", ctx->conn_index,
                          s->id, s->to_edge.bytes, nghttp2_session_get_stream_remote_window_size(ctx->session, s->id));
        ctx->last_stats = now;
    }
    return 0;
}

static int run_edge_h2_once(tunnel_runtime_t *runtime, unsigned index, unsigned attempt,
                            size_t address_index) {
    SSL *ssl = NULL;
    const edge_addr_t *addr = &runtime->edges[address_index];
    char address[INET6_ADDRSTRLEN] = "?";
    if (addr->addr.ss_family == AF_INET)
        inet_ntop(AF_INET, &((const struct sockaddr_in *)&addr->addr)->sin_addr, address, sizeof(address));
    else inet_ntop(AF_INET6, &((const struct sockaddr_in6 *)&addr->addr)->sin6_addr, address, sizeof(address));
    LOG_INFO("conn=%u dialing edge=%s attempt=%u", index, address, attempt);
    int edge_fd = tls_connect_edge(runtime, addr, index, &ssl);
    if (edge_fd < 0) return 0;
    LOG_INFO("conn=%u connected edge=%s using h2", index, address);

    h2_ctx_t ctx;
    memset(&ctx, 0, sizeof(ctx));
    ctx.ssl = ssl;
    ctx.runtime = runtime;
    ctx.conn_index = index;
    ctx.attempt = attempt;
    pthread_mutex_lock(&runtime->routes_lock);
    ctx.config = runtime->config;
    pthread_mutex_unlock(&runtime->routes_lock);
    ctx.token = runtime->token;
    memcpy(ctx.client_id, runtime->client_id, 16);
    ctx.websockify_path = runtime->options.websockify_path;
    ctx.vless_path = runtime->options.vless_path;
    ctx.control_stream_id = -1;
    ctx.register_deadline = monotonic_ms() + REGISTER_TIMEOUT_MS;
    ctx.next_ping = monotonic_ms() + PING_INTERVAL_MS;
    ctx.last_stats = monotonic_ms();
    ctx.ssl_read_want = POLLIN;
    if (resolver_init(&ctx.resolver) != 0 || init_h2(&ctx) != 0) goto cleanup;
    if (send_pending(&ctx) != 0) goto cleanup;

    unsigned generation = atomic_load(&runtime->network_generation);
    while (!ctx.stopping && atomic_load(&runtime->fatal_error) != 1) {
        if (g_shutdown_requested && !ctx.drain_deadline) {
            int grace = runtime->options.grace_period_ms > 0 ? runtime->options.grace_period_ms : 30000;
            ctx.drain_deadline = monotonic_ms() + grace;
            LOG_INFO("conn=%u draining in-flight requests (grace %d ms)", index, grace);
        }
        if (ctx.drain_deadline &&
            (monotonic_ms() >= ctx.drain_deadline || !has_active_business_streams(&ctx))) {
            if (monotonic_ms() >= ctx.drain_deadline && has_active_business_streams(&ctx))
                LOG_INFO("conn=%u grace period expired; closing with requests outstanding", index);
            break;
        }
        unsigned next_generation = atomic_load(&runtime->network_generation);
        if (generation != next_generation) {
            generation = next_generation;
            if (!ctx.ping_pending) ctx.next_ping = monotonic_ms();
            ares_reinit(ctx.resolver.channel);
        }
        if (tick_health(&ctx) != 0) break;
        enforce_edge_budget(&ctx);
        pump_dials(&ctx);
        struct pollfd pfds[MAX_POLL_FDS + MAX_DNS_FDS + 1];
        stream_t *poll_streams[MAX_POLL_FDS + MAX_DNS_FDS + 1];
        memset(poll_streams, 0, sizeof(poll_streams));
        pfds[0] = (struct pollfd){.fd = edge_fd, .events = POLLIN | ctx.ssl_read_want |
            (ctx.tls_out.head && ctx.ssl_write_want != POLLIN ? POLLOUT : 0)};
        int i = 1;
        size_t queued = total_edge_queue_bytes(&ctx);
        size_t global_room = queued < STREAM_QUEUE_GLOBAL_HIGH ? STREAM_QUEUE_GLOBAL_HIGH - queued : 0;
        for (stream_t *s = ctx.streams; s && i < MAX_POLL_FDS; s = s->next) {
            int fd = s->origin_fd >= 0 ? s->origin_fd : net_dial_fd(s->dial);
            if (fd < 0) continue;
            pfds[i] = (struct pollfd){.fd = fd,
                .events = (s->dial || s->origin.tls_handshaking) ? POLLIN | POLLOUT :
                    ((origin_read_capacity(&ctx, s, global_room) ? POLLIN : 0) |
                     (s->to_origin.head ? POLLOUT : 0))};
            /* poll reports HUP even with events=0. Suppress these descriptors
             * until there is room to drain their final bytes. */
            if (!pfds[i].events) pfds[i].fd = -1;
            poll_streams[i++] = s;
        }
        int origin_end = i;
        int wake_index = i++;
        pfds[wake_index] = (struct pollfd){.fd = runtime->fair.wake_fd[index], .events = POLLIN};
        int dns_start = i;
        int dns_count = resolver_pollfds(&ctx.resolver, pfds + i);
        i += dns_count;
        int timeout = has_stream_edge_work(&ctx) || SSL_pending(ssl) || ctx.ssl_read_pending ? 0 : 100;
        int pr = poll(pfds, (nfds_t)i, timeout);
        if (pr < 0) {
            if (errno == EINTR) continue;
            LOG_ERROR("conn=%u poll failed: %s", index, strerror(errno));
            break;
        }
        resolver_process(&ctx.resolver, pfds + dns_start, dns_count);
        if (pfds[wake_index].revents & POLLIN) {
            fair_group_drain_wake(&runtime->fair, index);
            ctx.fair_wait[0] = ctx.fair_wait[1] = 0;
        }
        if (ctx.resolver.failed) { LOG_ERROR("DNS socket limit exceeded"); break; }
        if (ctx.tls_out.head && (pfds[0].revents & (POLLIN | POLLOUT)) && flush_tls_out(&ctx) != 0) break;
        pump_origins(&ctx, pfds, poll_streams, 1, origin_end);
        if (ctx.ssl_read_pending || SSL_pending(ssl) || (pfds[0].revents & (POLLIN | POLLOUT | POLLHUP | POLLERR | POLLNVAL))) {
            ctx.ssl_read_pending = 0;
            for (unsigned reads = 0; reads < 64; reads++) {
                uint8_t buf[BUF_SIZE];
                int n = SSL_read(ssl, buf, sizeof(buf));
                if (n > 0) {
                    ctx.ssl_read_want = POLLIN;
                    ssize_t rv = nghttp2_session_mem_recv(ctx.session, buf, (size_t)n);
                    if (rv < 0) {
                        LOG_ERROR("conn=%u nghttp2 recv error: %s", index, nghttp2_strerror((int)rv));
                        ctx.stopping = 1;
                        break;
                    }
                    /* Drain until WANT_READ, including additional TLS records
                     * already buffered below SSL_pending(). A fixed budget
                     * keeps origins and control timers responsive. */
                    if (reads == 63) ctx.ssl_read_pending = 1;
                } else {
                    int error = SSL_get_error(ssl, n);
                    if (error == SSL_ERROR_WANT_READ || error == SSL_ERROR_WANT_WRITE)
                        ctx.ssl_read_want = error == SSL_ERROR_WANT_READ ? POLLIN : POLLOUT;
                    else {
                        LOG_INFO("conn=%u edge closed ssl_error=%d errno=%d", index, error, errno);
                        ctx.stopping = 1;
                    }
                    break;
                }
            }
        }
        if (drain_receive_credit(&ctx) != 0 || drain_edge_queues(&ctx) != 0 || send_pending(&ctx) != 0) break;
    }
    if (g_shutdown_requested) graceful_shutdown_control(&ctx, edge_fd);
cleanup:
    fair_group_update(&runtime->fair, FAIR_SEND, index, 0);
    fair_group_update(&runtime->fair, FAIR_RECEIVE, index, 0);
    /* Destroy nghttp2 before releasing providers; it retains their source.ptr.
     * Streams cancel their pending dial references before resolver destruction,
     * which completes any abandoned DNS callbacks. */
    if (ctx.session) nghttp2_session_del(ctx.session);
    free_pending_data(&ctx, 0);
    queue_clear(&ctx.tls_out);
    clear_streams(&ctx);
    resolver_destroy(&ctx.resolver);
    SSL_shutdown(ssl); /* Nonblocking, best effort; never wait on a broken edge. */
    SSL_free(ssl);
    close(edge_fd); /* SSL_set_fd uses BIO_NOCLOSE. */
    return ctx.registered;
}

static void *connection_worker(void *arg) {
    worker_arg_t *worker = arg;
    tunnel_runtime_t *runtime = worker->runtime;
    unsigned attempt = 0, backoff = 1;
    unsigned generation = atomic_load(&runtime->network_generation);
    size_t address_index = worker->index % runtime->edge_count;
    int quic_phase = !runtime->options.protocol ||
                     !strcmp(runtime->options.protocol, "auto") ||
                     !strcmp(runtime->options.protocol, "quic");
    while (!g_shutdown_requested && atomic_load(&runtime->fatal_error) != 1) {
        if (quic_phase && atomic_load(&runtime->quic_active) > 0) {
            /* QUIC workers still running (auto mode before fallback). */
            poll(NULL, 0, 100);
            continue;
        }
        quic_phase = 0;
        /* An IPv6 failure must not rotate onto an address already occupied by
         * another HA connection. The edge rejects those with EDUPCONN. */
        pthread_mutex_lock(&runtime->routes_lock);
        if (!runtime->options.edge && runtime->edge_count >= runtime->options.ha_connections) {
            for (size_t n = 0; n < runtime->edge_count; n++) {
                size_t candidate = (address_index + n) % runtime->edge_count;
                if (!runtime->edge_in_use[candidate]) { address_index = candidate; break; }
            }
        }
        runtime->edge_in_use[address_index]++;
        pthread_mutex_unlock(&runtime->routes_lock);
        int registered = run_edge_h2_once(runtime, worker->index, attempt, address_index);
        pthread_mutex_lock(&runtime->routes_lock);
        runtime->edge_in_use[address_index]--;
        pthread_mutex_unlock(&runtime->routes_lock);
        if (g_shutdown_requested || atomic_load(&runtime->fatal_error) == 1) break;
        if (registered) { backoff = 1; attempt = 0; }
        else attempt++;
        /* Positive jitter keeps a hard upper bound while avoiding retry bursts. */
        uint8_t random[16]; uuid_v4(random);
        int delay = (int)backoff * 800 + random[0] * (int)backoff * 200 / 255;
        LOG_INFO("conn=%u reconnecting in %d ms", worker->index, delay);
        int64_t deadline = monotonic_ms() + delay;
        while (!g_shutdown_requested && atomic_load(&runtime->fatal_error) != 1 &&
               monotonic_ms() < deadline) {
            unsigned current = atomic_load(&runtime->network_generation);
            if (current != generation) { generation = current; break; }
            poll(NULL, 0, 100);
        }
        address_index = (address_index + 1) % runtime->edge_count;
        if (backoff < RECONNECT_BACKOFF_MAX) {
            backoff *= 2;
            if (backoff > RECONNECT_BACKOFF_MAX) backoff = RECONNECT_BACKOFF_MAX;
        }
    }
    return NULL;
}

/* Edge trust mirrors cloudflared's CreateTunnelConfig: --cacert replaces the
 * pool entirely; otherwise system roots plus the embedded Cloudflare CAs.
 * Verification (chain + hostname) is enforced by SSL_VERIFY_PEER and
 * SSL_set1_host; the handshake fails closed. */
static SSL_CTX *edge_tls_context(const char *cacert) {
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
        if (added == 0) {
            LOG_ERROR("failed to load embedded Cloudflare CAs");
            SSL_CTX_free(ctx);
            return NULL;
        }
    }
    return ctx;
}

static void *quic_launcher(void *arg) {
    tunnel_runtime_t *rt = arg;
    run_edge_quic(&rt->token, &rt->options, &rt->config, &rt->routes_lock, rt->origins,
                  &rt->selector, &rt->selector_lock, rt->edges, rt->edge_in_use,
                  rt->edge_count, rt->client_id, &rt->network_generation, &rt->fatal_error,
                  &g_shutdown_requested, &rt->quic_active);
    return NULL;
}

int run_edge_h2(const tunnel_token_t *token, const tunnel_options_t *options,
                const ingress_config_t *initial_config) {
    g_shutdown_requested = 0;
    struct sigaction action;
    memset(&action, 0, sizeof(action));
    action.sa_handler = handle_shutdown_signal;
    sigemptyset(&action.sa_mask);
    sigaction(SIGINT, &action, NULL);
    sigaction(SIGTERM, &action, NULL);
    signal(SIGPIPE, SIG_IGN);
    if (ares_library_init(ARES_LIB_INIT_ALL) != ARES_SUCCESS) return 1;
    tunnel_runtime_t runtime;
    memset(&runtime, 0, sizeof(runtime));
    runtime.token = *token;
    runtime.options = *options;
    runtime.config.version = -1;
    origin_request_defaults(&runtime.config.defaults);
    if (initial_config) {
        runtime.config = *initial_config;
        runtime.config.version = -1; /* a remote v0 push must still win */
    } else {
        ingress_default_503(&runtime.config);
    }
    atomic_init(&runtime.network_generation, 0);
    atomic_init(&runtime.fatal_error, 0);
    atomic_init(&runtime.quic_active, 0);
    pthread_mutex_init(&runtime.routes_lock, NULL);
    pthread_mutex_init(&runtime.selector_lock, NULL);
    transport_selector_init(&runtime.selector, options->protocol);
    uuid_v4(runtime.client_id);
    int result = 1;
    int fair_ready = fair_group_init(&runtime.fair, options->ha_connections) == 0;
    if (!fair_ready) { LOG_ERROR("fair scheduler initialization failed"); goto done; }
    if (discover_edges(options->edge, runtime.edges, &runtime.edge_count) != 0) {
        LOG_ERROR("initial edge DNS discovery failed; exiting for the service manager to retry");
        goto done;
    }
    runtime.tls_context = edge_tls_context(options->cacert);
    if (!runtime.tls_context) goto done;
    runtime.origins = origin_runtime_new();
    if (!runtime.origins) goto done;
    int watch = network_watch_open();
    if (watch < 0) LOG_INFO("network notifications unavailable; using timed reconnects");

    int quic_mode = !options->protocol || !strcmp(options->protocol, "auto") ||
                    !strcmp(options->protocol, "quic");
    pthread_t quic_thread;
    int quic_thread_started = 0;
    if (quic_mode) {
        if (pthread_create(&quic_thread, NULL, quic_launcher, &runtime) == 0)
            quic_thread_started = 1;
        else
            LOG_ERROR("failed to start quic transport; using http2");
        if (options->protocol && !strcmp(options->protocol, "quic")) {
            /* fixed quic: no h2 workers; main loop just watches netlink */
            while (!g_shutdown_requested && atomic_load(&runtime.fatal_error) != 1 &&
                   atomic_load(&runtime.quic_active) > 0) {
                struct pollfd pfd = {.fd = watch, .events = POLLIN};
                int n = poll(&pfd, 1, 100);
                if (n > 0 && watch >= 0 && network_watch_changed(watch))
                    atomic_fetch_add(&runtime.network_generation, 1);
            }
            if (quic_thread_started) pthread_join(quic_thread, NULL);
            if (watch >= 0) close(watch);
            result = atomic_load(&runtime.fatal_error) == 1 ? 1 : 0;
            goto done;
        }
    }

    pthread_t threads[16];
    worker_arg_t workers[16];
    unsigned started = 0;
    pthread_attr_t attr;
    pthread_attr_init(&attr);
    pthread_attr_setstacksize(&attr, 1024 * 1024);
    for (; started < options->ha_connections; started++) {
        workers[started] = (worker_arg_t){.runtime = &runtime, .index = started};
        if (pthread_create(&threads[started], &attr, connection_worker, &workers[started]) != 0) {
            atomic_store(&runtime.fatal_error, 1);
            break;
        }
    }
    pthread_attr_destroy(&attr);
    while (!g_shutdown_requested && atomic_load(&runtime.fatal_error) != 1) {
        struct pollfd pfd = {.fd = watch, .events = POLLIN};
        int n = poll(&pfd, 1, 100);
        if (n > 0 && watch >= 0 && network_watch_changed(watch)) {
            LOG_INFO("network address/link/route changed; waking connection retries");
            atomic_fetch_add(&runtime.network_generation, 1);
        }
        if (atomic_load(&runtime.fatal_error) == 2) {
            /* quic workers handed over after auto fallback: reset and let the
             * h2 workers take over. */
            atomic_store(&runtime.fatal_error, 0);
        }
    }
    for (unsigned i = 0; i < started; i++) pthread_join(threads[i], NULL);
    if (quic_thread_started) pthread_join(quic_thread, NULL);
    if (watch >= 0) close(watch);
    result = atomic_load(&runtime.fatal_error) == 1 ? 1 : 0;
done:
    if (fair_ready) fair_group_destroy(&runtime.fair);
    if (runtime.tls_context) SSL_CTX_free(runtime.tls_context);
    origin_runtime_free(runtime.origins);
    ingress_clear(&runtime.config);
    pthread_mutex_destroy(&runtime.routes_lock);
    pthread_mutex_destroy(&runtime.selector_lock);
    ares_library_cleanup();
    return result;
}
