#pragma once

#include "common.h"

#include <stddef.h>

/* Credentials: dashboard token (base64 JSON), token file, or the credentials
 * file written by `tunnel create`. Short keys a/s/t and long keys
 * AccountTag/TunnelSecret/TunnelID are both accepted. */
int credentials_parse_token(const char *token, tunnel_token_t *out);
int credentials_parse_json(const char *json, tunnel_token_t *out);
int credentials_load_file(const char *path, tunnel_token_t *out);

/* Go-style duration: "10s", "1m30s", "500ms"; a bare JSON number is whole
 * seconds. Negative totals clamp to zero. Returns milliseconds or -1. */
int parse_go_duration(const char *text, long long *out_ms);

/* Parse an originRequest object (cJSON). Unset fields stay -1/"" so a merge
 * over defaults leaves them alone. Unknown keys are collected into
 * `unsupported` (comma-separated) for a load-time warning. */
struct cJSON;
void origin_request_parse_json(const struct cJSON *obj, origin_request_t *out,
                               char *unsupported, size_t unsupported_len);

/* Remote (edge-pushed) configuration: {"version":N,"config":{"ingress":[...],
 * "originRequest":{...}}}. The inner object may also arrive bare. On success
 * *version_out carries the applied version (old version on rejection). */
int config_parse_remote(const char *json, size_t len, ingress_config_t *cfg,
                        int *version_out, char *err, size_t err_len);

/* Local config.yml. Only the keys cloudflared understands are read; file
 * values are defaults that CLI flags and env vars override. */
typedef struct {
    char tunnel[80];
    char credentials_file[512];
    char protocol[16];
    char edge_ip_version[8];
    char region[32];
    char grace_period[32];
    char edges[1024];       /* comma-separated */
    int ha_connections;     /* 0 = unset */
    ingress_config_t ingress;
    int has_ingress;
} file_config_t;

int config_load_file(const char *path, file_config_t *out, char *err, size_t err_len);
/* First existing config.yml/config.yaml in the cloudflared search path.
 * Returns a malloc'd path or NULL. */
char *config_find_default(void);
void file_config_clear(file_config_t *cfg);