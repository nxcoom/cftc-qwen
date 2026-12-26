#pragma once

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#define MINI_VERSION "cloudflared-mini-c/0.1"
#define EDGE_SNI "h2.cftunnel.com"
#define EDGE_HOST "region1.v2.argotunnel.com"
#define EDGE_PORT "7844"

#define HEADER_UPGRADE "cf-cloudflared-proxy-connection-upgrade"
#define HEADER_TCP_SRC "cf-cloudflared-proxy-src"

#define MAX_ROUTES 128
#define MAX_HEADERS 128
#define BUF_SIZE 16384

typedef enum {
    SERVICE_HTTP = 1,   /* http:// ws:// */
    SERVICE_HTTPS,      /* https:// wss:// */
    SERVICE_UNIX,       /* unix:/path */
    SERVICE_UNIX_TLS,   /* unix+tls:/path */
    SERVICE_TCP,        /* tcp://host:port (raw for WARP, framed for WS eyeballs) */
    SERVICE_TCP_WS,     /* ssh:// rdp:// smb:// (always TCP over WebSocket) */
    SERVICE_STATUS,     /* http_status:NNN */
    SERVICE_HELLO,      /* hello_world */
} service_type_t;

/* Per-rule origin configuration, merged over file/global defaults. Durations
 * are milliseconds; -1 means "inherit". Defaults follow cloudflared:
 * connect 30s, TLS 10s, keepalive 30s (0 disables), pool 100 x 90s. */
typedef struct {
    int connect_timeout_ms;
    int tls_timeout_ms;
    int tcp_keepalive_ms;
    int keepalive_timeout_ms;
    int keepalive_connections;
    int no_tls_verify;
    int match_sni_to_host;
    int disable_chunked_encoding;
    char http_host_header[256];
    char origin_server_name[256];
    char ca_pool[512];
} origin_request_t;

typedef struct {
    service_type_t service;
    char domain[256];       /* hostname pattern; "" or "*" = catch-all */
    char host[256];         /* origin host, or unix socket path */
    char port[16];
    int status_code;        /* SERVICE_STATUS */
    char path_pattern[256]; /* unanchored regex source, "" = any path */
    void *path_regex;       /* compiled regex_t*, owned by the config */
    origin_request_t origin;
} route_t;

typedef struct {
    route_t rules[MAX_ROUTES];
    size_t count;
    origin_request_t defaults;
    int version;            /* remote config version; -1 = none applied */
} ingress_config_t;

typedef struct {
    char account_tag[128];
    uint8_t tunnel_id[16];
    uint8_t tunnel_secret[128];
    size_t tunnel_secret_len;
} tunnel_token_t;

typedef struct {
    const char *account_tag;
    const uint8_t *tunnel_secret;
    size_t tunnel_secret_len;
} tunnel_auth_t;

typedef struct {
    const uint8_t *client_id;
    const char *version;
    const char *arch;
    const char *const *features;
    size_t feature_count;
    bool replace_existing;
    uint8_t compression_quality;
    uint8_t num_previous_attempts;
} conn_options_t;

typedef struct {
    bool success;
    bool is_bootstrap;
    bool unregister_ack;
    bool tunnel_is_remote;
    bool should_retry;
    uint32_t answer_id;
    int64_t retry_after_ns;
    char uuid[64];
    char location[32];
    char error[256];
} registration_result_t;

typedef struct {
    char name[128];
    char value[1024];
} h2_header_t;

typedef struct {
    uint8_t *buf;
    size_t cap;
    size_t pos;
} capnp_builder_t;

typedef struct {
    const uint8_t *seg;
    size_t seg_len;
} capnp_reader_t;

static inline void log_info(const char *msg) {
    (void)msg;
}
