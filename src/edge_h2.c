#include "edge_h2.h"
#include "net.h"
#include "fair.h"
#include "log.h"
#include <stdatomic.h>
#include <arpa/inet.h>
#include <linux/tcp.h>
#include "capnp_minimal.h"
#include "control_stream.h"
#include "json_helper.h"
#include "util.h"
#include "vless.h"

#include <errno.h>
#include <ctype.h>
#include <nghttp2/nghttp2.h>
#include <openssl/err.h>
#include <openssl/ssl.h>
#include <poll.h>
#include <signal.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <strings.h>
#include <sys/socket.h>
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
    STREAM_REJECT
} stream_kind_t;

static const char *const DEFAULT_FEATURES[] = {"allow_remote_config"};

static volatile sig_atomic_t g_shutdown_requested = 0;
static void handle_shutdown_signal(int signo) {
    (void)signo;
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
    edge_addr_t edges[MAX_EDGE_ADDRS];
    unsigned edge_in_use[MAX_EDGE_ADDRS];
    size_t edge_count;
    uint8_t client_id[16];
    pthread_mutex_t routes_lock;
    fair_group_t fair;
    route_t routes[MAX_ROUTES];
    size_t route_count;
    int config_version;
    atomic_uint network_generation;
    atomic_int fatal_error;
} tunnel_runtime_t;

typedef struct {
    tunnel_runtime_t *runtime;
    unsigned index;
} worker_arg_t;

typedef struct {
    SSL *ssl;
    nghttp2_session *session;
    route_t *routes;
    size_t route_count;
    size_t route_capacity;
    int32_t config_version;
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
    if (s->origin_fd >= 0) close(s->origin_fd);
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

static int submit_status_response_data(h2_ctx_t *ctx, stream_t *s, int status, const uint8_t *data,
                                       size_t len, int eof) {
    char *st = s->status_text;
    snprintf(st, sizeof(s->status_text), "%d", status);
    nghttp2_nv nva[] = {nv_lit(":status", st)};
    if (!s->response_started) {
        int end_stream = eof && len == 0;
        int rv = nghttp2_submit_headers(ctx->session,
                                        end_stream ? NGHTTP2_FLAG_END_STREAM : NGHTTP2_FLAG_NONE,
                                        s->id, NULL, nva, 1, NULL);
        if (rv != 0) return -1;
        s->response_started = 1;
        if (end_stream) {
            s->eof_sent = 1;
            return 0;
        }
    }

    if (len && queue_append(&s->to_edge, data, len, 0) != 0) return -1;
    if (eof) s->edge_eof_pending = 1;
    return 0;
}

static int send_response(h2_ctx_t *ctx, stream_t *s, int status, nghttp2_nv *extra, size_t extra_n,
                         int end_stream) {
    char st[8];
    snprintf(st, sizeof(st), "%d", status);
    nghttp2_nv nva[8];
    size_t n = 0;
    nva[n++] = nv_lit(":status", st);
    for (size_t i = 0; i < extra_n && n < 8; i++) nva[n++] = extra[i];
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

static int build_h2_headers_from_http(stream_t *s, char *headers, int ws_mode, nghttp2_nv *nva,
                                      size_t *nva_len) {
    char *line_end = strstr(headers, "\r\n");
    if (!line_end) return -1;
    *line_end = 0;
    int status = 502;
    sscanf(headers, "HTTP/%*s %d", &status);
    if (ws_mode && status == 101) status = 200;

    char *st = s->status_text;
    snprintf(st, sizeof(s->status_text), "%d", status);
    size_t n = 0;
    nva[n++] = nv_lit(":status", st);

    char *p = line_end + 2;
    while (*p && n < 64) {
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
            if (strcasecmp(name, "content-length") == 0) {
                char *endp = NULL;
                unsigned long long v = strtoull(value, &endp, 10);
                if (endp && endp != value) {
                    s->http_has_content_length = 1;
                    s->http_content_length = (size_t)v;
                }
            }
            if (strcasecmp(name, "connection") != 0 && strcasecmp(name, "transfer-encoding") != 0 &&
                strcasecmp(name, "content-length") != 0) {
                for (char *c = name; *c; c++) *c = (char)tolower((unsigned char)*c);
                nva[n++] = nv_lit(name, value);
            }
        }
        p = e + 2;
    }
    *nva_len = n;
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
    if (build_h2_headers_from_http(s, headers, ws_mode, nva, &n) != 0) return -1;
    int rv = nghttp2_submit_headers(ctx->session, NGHTTP2_FLAG_NONE, s->id, NULL, nva, n, NULL);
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

static const char *skip_ws(const char *p, const char *end) {
    while (p < end && (*p == ' ' || *p == '\t' || *p == '\r' || *p == '\n')) p++;
    return p;
}

static int parse_service_url(const char *service, route_t *r) {
    const char *scheme_end = strstr(service, "://");
    if (!scheme_end) return -1;
    size_t scheme_len = (size_t)(scheme_end - service);
    if (scheme_len == 4 && strncasecmp(service, "http", 4) == 0) {
        r->method = ROUTE_HTTP;
    } else {
        return -1;
    }

    const char *hp = scheme_end + 3;
    const char *path = strchr(hp, '/');
    size_t hp_len = path ? (size_t)(path - hp) : strlen(hp);
    if (hp_len == 0 || hp_len >= 300) return -1;

    const char *colon = NULL;
    for (const char *p = hp; p < hp + hp_len; p++) {
        if (*p == ':') colon = p;
    }
    size_t host_len = colon ? (size_t)(colon - hp) : hp_len;
    if (host_len == 0 || host_len >= sizeof(r->host)) return -1;
    memcpy(r->host, hp, host_len);
    r->host[host_len] = 0;

    const char *port = NULL;
    char default_port[4];
    if (colon && colon + 1 < hp + hp_len) {
        port = colon + 1;
        size_t port_len = (size_t)(hp + hp_len - port);
        if (port_len == 0 || port_len >= sizeof(r->port)) return -1;
        memcpy(r->port, port, port_len);
        r->port[port_len] = 0;
    } else {
        snprintf(default_port, sizeof(default_port), "%d", 80);
        snprintf(r->port, sizeof(r->port), "%s", default_port);
    }
    return 0;
}

static int apply_remote_config(h2_ctx_t *ctx, const uint8_t *data, size_t len, int *version_out,
                               char *err, size_t err_len) {
    const char *json = (const char *)data;
    const char *end = json + len;
    int version = 0;
    json_int_in_range(json, end, "version", &version);
    if (version_out) *version_out = version;

    const char *ing = find_json_key(json, end, "ingress");
    if (!ing) {
        snprintf(err, err_len, "missing ingress");
        return -1;
    }
    ing = memchr(ing, '[', (size_t)(end - ing));
    if (!ing) {
        snprintf(err, err_len, "missing ingress array");
        return -1;
    }
    const char *arr_end = json_matching(ing, end, '[', ']');
    if (!arr_end) {
        snprintf(err, err_len, "unterminated ingress array");
        return -1;
    }

    route_t next[MAX_ROUTES];
    size_t next_count = 0;
    const char *p = ing + 1;
    while (p < arr_end) {
        p = skip_ws(p, arr_end);
        if (p >= arr_end || *p == ']') break;
        if (*p != '{') {
            p++;
            continue;
        }
        const char *obj_end = json_matching(p, arr_end, '{', '}');
        if (!obj_end) break;

        char hostname[256] = {0};
        char service[512] = {0};
        if (json_string_in_range(p, obj_end, "service", service, sizeof(service)) == 0 &&
            json_string_in_range(p, obj_end, "hostname", hostname, sizeof(hostname)) == 0) {
            route_t r;
            memset(&r, 0, sizeof(r));
            snprintf(r.domain, sizeof(r.domain), "%s", hostname);
            if (parse_service_url(service, &r) == 0) {
                if (next_count < ctx->route_capacity) {
                    next[next_count++] = r;
                    LOG_INFO("remote route: %s -> http://%s:%s\n", r.domain, r.host,
                            r.port);
                }
            }
        }
        p = obj_end;
    }

    pthread_mutex_lock(&ctx->runtime->routes_lock);
    if (version < ctx->runtime->config_version) {
        if (version_out) *version_out = ctx->runtime->config_version;
        pthread_mutex_unlock(&ctx->runtime->routes_lock);
        return 0;
    }
    memcpy(ctx->runtime->routes, next, next_count * sizeof(next[0]));
    ctx->runtime->route_count = next_count;
    ctx->runtime->config_version = version;
    pthread_mutex_unlock(&ctx->runtime->routes_lock);
    memcpy(ctx->routes, next, next_count * sizeof(next[0]));
    ctx->route_count = next_count;
    ctx->config_version = version;
    LOG_INFO("applied remote config version=%d routes=%zu\n", version, next_count);
    return 0;
}

static void append_origin_request_header(char *buf, size_t cap, size_t *pos, const char *name,
                                         const char *value) {
    if (!name || !value || !*name) return;
    if (name[0] == ':') return;
    if (strcasecmp(name, HEADER_UPGRADE) == 0 || strcasecmp(name, HEADER_TCP_SRC) == 0) return;
    if (strcasecmp(name, "connection") == 0 || strcasecmp(name, "keep-alive") == 0 ||
        strcasecmp(name, "proxy-connection") == 0 || strcasecmp(name, "transfer-encoding") == 0)
        return;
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
    if (host) {
        n = snprintf(req + pos, sizeof(req) - pos, "Host: %s\r\n", host);
        if (n <= 0 || (size_t)n >= sizeof(req) - pos) return -1;
        pos += (size_t)n;
    }
    if (ws_mode) {
        n = snprintf(req + pos, sizeof(req) - pos, "Connection: Upgrade\r\nUpgrade: websocket\r\n");
        if (n <= 0 || (size_t)n >= sizeof(req) - pos) return -1;
        pos += (size_t)n;
    } else {
        n = snprintf(req + pos, sizeof(req) - pos, "Connection: close\r\n");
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

static void fail_stream(h2_ctx_t *ctx, stream_t *s) {
    if (s->reset_pending) return;
    s->reset_pending = 1;
    if (s->origin_fd >= 0) close(s->origin_fd);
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
    pthread_mutex_lock(&ctx->runtime->routes_lock);
    ctx->route_count = ctx->runtime->route_count;
    ctx->config_version = ctx->runtime->config_version;
    memcpy(ctx->routes, ctx->runtime->routes, ctx->route_count * sizeof(route_t));
    pthread_mutex_unlock(&ctx->runtime->routes_lock);
    char *internal = header_value(s->headers, s->header_count, HEADER_UPGRADE);
    char *host = header_value(s->headers, s->header_count, ":authority");
    if (!host) host = header_value(s->headers, s->header_count, "host");
    char *path = header_value(s->headers, s->header_count, ":path");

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

    if (internal && strcasecmp(internal, "update-configuration") == 0) {
        s->kind = STREAM_CONFIG_UPDATE;
        LOG_DEBUG("configuration update stream %d opened\n", s->id);
        return send_response(ctx, s, 200, NULL, 0, 0);
    }

    int ws_mode = internal && strcasecmp(internal, "websocket") == 0;
    const route_t *hr = find_route(ctx->routes, ctx->route_count, host, ROUTE_HTTP);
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

        if (connect_origin_adapter(s, hr->host, hr->port, SOCK_STREAM) != 0) {
            s->kind = STREAM_REJECT;
            return send_response(ctx, s, 502, NULL, 0, 1);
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
    } else if (s->kind == STREAM_HTTP && (s->origin_fd >= 0 || s->dial)) {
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
                         ctx->config_version, err);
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
            if (s->origin_fd >= 0) {
                close(s->origin_fd);
                s->origin_fd = -1;
            }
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
                    if (s->origin_fd >= 0) close(s->origin_fd);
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
    while (!g_shutdown_requested && !atomic_load(&runtime->fatal_error)) {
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
    const unsigned char alpn[] = {2, 'h', '2'};
    if (SSL_set_fd(ssl, fd) != 1 || SSL_set_tlsext_host_name(ssl, EDGE_SNI) != 1 ||
        SSL_set_alpn_protos(ssl, alpn, sizeof(alpn)) != 0) goto fail;
    SSL_set_mode(ssl, SSL_MODE_ENABLE_PARTIAL_WRITE);
    int64_t deadline = monotonic_ms() + 15000;
    for (;;) {
        int n = SSL_connect(ssl);
        if (n == 1) break;
        int error = SSL_get_error(ssl, n);
        if (error != SSL_ERROR_WANT_READ && error != SSL_ERROR_WANT_WRITE) {
            LOG_ERROR("conn=%u TLS handshake failed ssl_error=%d", index, error);
            goto fail;
        }
        if (edge_wait(runtime, fd, error == SSL_ERROR_WANT_READ ? POLLIN : POLLOUT,
                      deadline, generation) != 0) {
            LOG_ERROR("conn=%u TLS handshake deadline/interruption: %s", index, strerror(errno));
            goto fail;
        }
    }
    const unsigned char *proto = NULL;
    unsigned int proto_len = 0;
    SSL_get0_alpn_selected(ssl, &proto, &proto_len);
    if (proto_len && (proto_len != 2 || memcmp(proto, "h2", 2))) {
        LOG_ERROR("conn=%u edge did not negotiate ALPN h2", index);
        goto fail;
    }
    /* Some tunnel edge listeners omit ALPN. They still speak the reverse
     * HTTP/2 protocol, validated by nghttp2's client preface/settings parser. */
    if (!proto_len) LOG_DEBUG("conn=%u edge omitted ALPN; using tunnel HTTP/2 framing", index);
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

static void pump_origins(h2_ctx_t *ctx, struct pollfd *pfds, stream_t **poll_streams, int base,
                         int nfds) {
    size_t queued = total_edge_queue_bytes(ctx);
    size_t global_room = queued < STREAM_QUEUE_GLOBAL_HIGH ? STREAM_QUEUE_GLOBAL_HIGH - queued : 0;
    for (int idx = base; idx < nfds; idx++) {
        stream_t *s = poll_streams[idx];
        if (!s || s->origin_fd < 0 || s->origin_fd != pfds[idx].fd) continue;

        if ((pfds[idx].revents & POLLOUT) && s->to_origin.head) {
            if (queue_flush_fd(&s->to_origin, s->origin_fd) != 0) {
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
            ssize_t n = recv(s->origin_fd, buf, capacity, 0);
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
                        close(s->origin_fd);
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
                        scan_http_content_length(s, hdrbuf);
                        size_t body_len = s->origin_in_len - header_len;
                        if (!s->http_is_ws && s->http_has_content_length &&
                            body_len > s->http_content_length) {
                            body_len = s->http_content_length;
                        }
                        if (s->http_is_ws) {
                            if (submit_h2_headers_from_http(ctx, s, hdrbuf, 1) != 0 ||
                                (body_len && queue_append(&s->to_edge, s->origin_in + header_len, body_len, 0) != 0)) {
                                fail_stream(ctx, s); continue;
                            }
                        } else {
                            parse_http_status(s, hdrbuf);
                            int done =
                                s->http_has_content_length && body_len >= s->http_content_length;
                            if (body_len) {
                                if (submit_status_response_data(ctx, s, s->http_status,
                                                                s->origin_in + header_len, body_len,
                                                                done) != 0) {
                                    LOG_DEBUG("stream %d http edge queue full\n", s->id);
                                    fail_stream(ctx, s);
                                    continue;
                                }
                                s->http_body_sent += body_len;
                            } else if (s->http_has_content_length && s->http_content_length == 0) {
                                if (submit_status_response_data(ctx, s, s->http_status, NULL, 0, 1) != 0) {
                                    fail_stream(ctx, s);
                                    continue;
                                }
                                done = 1;
                            } else if (submit_status_response_data(ctx, s, s->http_status, NULL, 0, 0) != 0) {
                                fail_stream(ctx, s); continue;
                            }
                            if (done) {
                                close(s->origin_fd);
                                s->origin_fd = -1;
                            }
                        }
                        s->origin_headers_done = 1;
                        s->origin_in_len = 0;
                    }
                } else if (s->kind == STREAM_HTTP && !s->http_is_ws &&
                           s->http_has_content_length) {
                    size_t remaining = s->http_content_length - s->http_body_sent;
                    size_t send_len = (size_t)n < remaining ? (size_t)n : remaining;
                    s->http_body_sent += send_len;
                    int done = s->http_body_sent >= s->http_content_length;
                    if (submit_status_response_data(ctx, s, s->http_status ? s->http_status : 200, buf,
                                                    send_len, done) != 0) {
                        LOG_DEBUG("stream %d http edge queue full\n", s->id);
                        fail_stream(ctx, s);
                        continue;
                    }
                    if (done) {
                        close(s->origin_fd);
                        s->origin_fd = -1;
                    }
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
                if (!s->eof_sent) s->edge_eof_pending = 1;
                close(s->origin_fd);
                s->origin_fd = -1;
            }
        }
    }
}

static int pump_dials(h2_ctx_t *ctx) {
    for (stream_t *s = ctx->streams; s; s = s->next) {
        if (s->dial) {
            int n = net_dial_step(s->dial, &s->origin_fd);
            if (n == 0) continue;
            net_dial_destroy(s->dial); s->dial = NULL;
            if (n < 0) {
                LOG_DEBUG("conn=%u stream=%d origin dial failed", ctx->conn_index, s->id);
                if (s->kind == STREAM_HTTP && !s->response_started) {
                    queue_clear(&s->to_origin);
                    maybe_consume_stream(ctx, s, 1);
                    send_response(ctx, s, 502, NULL, 0, 1);
                } else fail_stream(ctx, s);
            }
        }
        if (s->client_eof && !s->origin_write_closed && s->origin_fd >= 0 && !s->to_origin.head &&
            !(s->kind == STREAM_VLESS && vless_is_udp(&s->vless))) {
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
    route_t routes[MAX_ROUTES];
    ctx.ssl = ssl;
    ctx.runtime = runtime;
    ctx.conn_index = index;
    ctx.attempt = attempt;
    ctx.routes = routes;
    ctx.route_capacity = MAX_ROUTES;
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
    while (!ctx.stopping && !g_shutdown_requested && !atomic_load(&runtime->fatal_error)) {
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
                .events = s->dial ? POLLOUT :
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
    while (!g_shutdown_requested && !atomic_load(&runtime->fatal_error)) {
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
        if (g_shutdown_requested || atomic_load(&runtime->fatal_error)) break;
        if (registered) { backoff = 1; attempt = 0; }
        else attempt++;
        /* Positive jitter keeps a hard upper bound while avoiding retry bursts. */
        uint8_t random[16]; uuid_v4(random);
        int delay = (int)backoff * 800 + random[0] * (int)backoff * 200 / 255;
        LOG_INFO("conn=%u reconnecting in %d ms", worker->index, delay);
        int64_t deadline = monotonic_ms() + delay;
        while (!g_shutdown_requested && !atomic_load(&runtime->fatal_error) && monotonic_ms() < deadline) {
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

int run_edge_h2(const tunnel_token_t *token, const tunnel_options_t *options) {
    g_shutdown_requested = 0;
    struct sigaction action;
    memset(&action, 0, sizeof(action));
    action.sa_handler = handle_shutdown_signal;
    sigemptyset(&action.sa_mask);
    sigaction(SIGINT, &action, NULL);
    sigaction(SIGTERM, &action, NULL);
    signal(SIGPIPE, SIG_IGN);
    if (ares_library_init(ARES_LIB_INIT_ALL) != ARES_SUCCESS) return 1;
    SSL_library_init();
    SSL_load_error_strings();
    tunnel_runtime_t runtime;
    memset(&runtime, 0, sizeof(runtime));
    runtime.token = *token;
    runtime.options = *options;
    atomic_init(&runtime.network_generation, 0);
    atomic_init(&runtime.fatal_error, 0);
    pthread_mutex_init(&runtime.routes_lock, NULL);
    uuid_v4(runtime.client_id);
    int result = 1;
    int fair_ready = fair_group_init(&runtime.fair, options->ha_connections) == 0;
    if (!fair_ready) { LOG_ERROR("fair scheduler initialization failed"); goto done; }
    if (discover_edges(options->edge, runtime.edges, &runtime.edge_count) != 0) {
        LOG_ERROR("initial edge DNS discovery failed; exiting for the service manager to retry");
        goto done;
    }
    runtime.tls_context = SSL_CTX_new(TLS_client_method());
    if (!runtime.tls_context) goto done;
    /* Retain the existing mini-client certificate policy. */
    SSL_CTX_set_verify(runtime.tls_context, SSL_VERIFY_NONE, NULL);
    int watch = network_watch_open();
    if (watch < 0) LOG_INFO("network notifications unavailable; using timed reconnects");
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
    while (!g_shutdown_requested && !atomic_load(&runtime.fatal_error)) {
        struct pollfd pfd = {.fd = watch, .events = POLLIN};
        int n = poll(&pfd, 1, 100);
        if (n > 0 && network_watch_changed(watch)) {
            LOG_INFO("network address/link/route changed; waking connection retries");
            atomic_fetch_add(&runtime.network_generation, 1);
        }
    }
    for (unsigned i = 0; i < started; i++) pthread_join(threads[i], NULL);
    if (watch >= 0) close(watch);
    result = atomic_load(&runtime.fatal_error) ? 1 : 0;
done:
    if (fair_ready) fair_group_destroy(&runtime.fair);
    if (runtime.tls_context) SSL_CTX_free(runtime.tls_context);
    pthread_mutex_destroy(&runtime.routes_lock);
    ares_library_cleanup();
    return result;
}
