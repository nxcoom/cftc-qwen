/* Credentials, local config.yml (libyaml) and edge-pushed JSON (cJSON).
 * Semantics follow cloudflared and the cf-tunnel reference: short/long
 * credential keys, Go duration strings in YAML and whole seconds in JSON,
 * per-rule originRequest merged over file defaults over built-in defaults. */
#include "config.h"
#include "route.h"
#include "log.h"
#include "../third_party/cjson/cJSON.h"

#include <ctype.h>
#include <errno.h>
#include <limits.h>
#include <openssl/evp.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <strings.h>
#include <sys/stat.h>
#include <unistd.h>
#include <yaml.h>

static int b64_decode(const char *in, size_t in_len, uint8_t *out, size_t out_cap,
                      size_t *out_len) {
    if (in_len > 8192) return -1;
    size_t padded = in_len + ((4 - in_len % 4) % 4);
    char *tmp = calloc(1, padded + 1);
    if (!tmp) return -1;
    memcpy(tmp, in, in_len);
    for (size_t i = in_len; i < padded; i++) tmp[i] = '=';
    uint8_t *decoded = malloc(padded / 4 * 3 + 1);
    if (!decoded) { free(tmp); return -1; }
    int n = EVP_DecodeBlock(decoded, (const unsigned char *)tmp, (int)padded);
    if (n < 0) { free(tmp); free(decoded); return -1; }
    size_t pad = 0;
    while (padded && tmp[padded - 1] == '=') { pad++; padded--; }
    if ((size_t)n < pad || (size_t)n - pad > out_cap) { free(tmp); free(decoded); return -1; }
    *out_len = (size_t)n - pad;
    memcpy(out, decoded, *out_len);
    free(tmp);
    free(decoded);
    return 0;
}

static int uuid_parse(const char *s, uint8_t out[16]) {
    char hex[33];
    size_t n = 0;
    for (const char *p = s; *p; p++) {
        if (*p == '-') continue;
        if (!isxdigit((unsigned char)*p) || n >= 32) return -1;
        hex[n++] = *p;
    }
    if (n != 32) return -1;
    hex[32] = 0;
    for (int i = 0; i < 16; i++) {
        unsigned int v;
        if (sscanf(hex + i * 2, "%2x", &v) != 1) return -1;
        out[i] = (uint8_t)v;
    }
    return 0;
}

static const char *json_str(const cJSON *obj, const char *short_key, const char *long_key) {
    const cJSON *item = cJSON_GetObjectItemCaseSensitive(obj, short_key);
    if (!cJSON_IsString(item) && long_key)
        item = cJSON_GetObjectItemCaseSensitive(obj, long_key);
    return cJSON_IsString(item) ? item->valuestring : NULL;
}

int credentials_parse_json(const char *json, tunnel_token_t *out) {
    memset(out, 0, sizeof(*out));
    cJSON *root = cJSON_Parse(json);
    if (!root) return -1;
    int rc = -1;
    const char *account = json_str(root, "a", "AccountTag");
    const char *tid = json_str(root, "t", "TunnelID");
    const char *secret = json_str(root, "s", "TunnelSecret");
    if (!account || !*account || !tid || !secret) goto done;
    if (strlen(account) >= sizeof(out->account_tag)) goto done;
    snprintf(out->account_tag, sizeof(out->account_tag), "%s", account);
    if (uuid_parse(tid, out->tunnel_id) != 0) goto done;
    if (b64_decode(secret, strlen(secret), out->tunnel_secret, sizeof(out->tunnel_secret),
                   &out->tunnel_secret_len) != 0)
        goto done;
    /* cloudflared accepts >= 32 bytes; dashboard tunnels carry 64. */
    if (out->tunnel_secret_len < 32) goto done;
    rc = 0;
done:
    cJSON_Delete(root);
    return rc;
}

int credentials_parse_token(const char *token, tunnel_token_t *out) {
    while (isspace((unsigned char)*token)) token++;
    size_t len = strlen(token);
    while (len && isspace((unsigned char)token[len - 1])) len--;
    uint8_t decoded[4096];
    size_t decoded_len = 0;
    if (b64_decode(token, len, decoded, sizeof(decoded) - 1, &decoded_len) != 0) return -1;
    decoded[decoded_len] = 0;
    return credentials_parse_json((char *)decoded, out);
}

static char *read_file(const char *path, size_t *len) {
    FILE *f = fopen(path, "rb");
    if (!f) return NULL;
    if (fseek(f, 0, SEEK_END) != 0) { fclose(f); return NULL; }
    long size = ftell(f);
    if (size < 0 || size > 8 * 1024 * 1024) { fclose(f); return NULL; }
    rewind(f);
    char *buf = malloc((size_t)size + 1);
    if (!buf) { fclose(f); return NULL; }
    size_t n = fread(buf, 1, (size_t)size, f);
    fclose(f);
    buf[n] = 0;
    if (len) *len = n;
    return buf;
}

int credentials_load_file(const char *path, tunnel_token_t *out) {
    char *json = read_file(path, NULL);
    if (!json) return -1;
    int rc = credentials_parse_json(json, out);
    free(json);
    return rc;
}

int parse_go_duration(const char *text, long long *out_ms) {
    if (!text || !*text) return -1;
    const char *p = text;
    int neg = 0;
    if (*p == '-' || *p == '+') { neg = *p == '-'; p++; }
    if (!strcmp(p, "0")) { *out_ms = 0; return 0; }
    long long total_ns = 0;
    int any = 0;
    while (*p) {
        if (!isdigit((unsigned char)*p) && *p != '.') return -1;
        char *end;
        double value = strtod(p, &end);
        if (end == p) return -1;
        p = end;
        long long unit;
        if (!strncmp(p, "ns", 2)) { unit = 1; p += 2; }
        else if (!strncmp(p, "us", 2)) { unit = 1000; p += 2; }
        else if (!strncmp(p, "\xc2\xb5s", 3)) { unit = 1000; p += 3; } /* µs */
        else if (!strncmp(p, "ms", 2)) { unit = 1000000; p += 2; }
        else if (*p == 's') { unit = 1000000000LL; p += 1; }
        else if (*p == 'm') { unit = 60000000000LL; p += 1; }
        else if (*p == 'h') { unit = 3600000000000LL; p += 1; }
        else return -1;
        total_ns += (long long)(value * (double)unit);
        any = 1;
    }
    if (!any) return -1;
    if (neg || total_ns < 0) total_ns = 0;
    *out_ms = total_ns / 1000000;
    return 0;
}

/* --- originRequest from JSON ---------------------------------------------- */

static void json_duration(const cJSON *obj, const char *key, int *out_ms) {
    const cJSON *item = cJSON_GetObjectItemCaseSensitive(obj, key);
    if (!item) return;
    long long ms;
    if (cJSON_IsNumber(item)) {
        double secs = item->valuedouble;
        if (secs < 0) secs = 0;
        *out_ms = (int)(secs * 1000);
        return;
    }
    if (cJSON_IsString(item) && parse_go_duration(item->valuestring, &ms) == 0)
        *out_ms = (int)ms;
}

static void json_bool(const cJSON *obj, const char *key, int *out) {
    const cJSON *item = cJSON_GetObjectItemCaseSensitive(obj, key);
    if (cJSON_IsBool(item)) *out = cJSON_IsTrue(item) ? 1 : 0;
}

static void json_string(const cJSON *obj, const char *key, char *out, size_t cap) {
    const cJSON *item = cJSON_GetObjectItemCaseSensitive(obj, key);
    if (cJSON_IsString(item) && item->valuestring[0])
        snprintf(out, cap, "%s", item->valuestring);
}

static const char *const ORIGIN_REQUEST_KEYS[] = {
    "connectTimeout", "tlsTimeout", "tcpKeepAlive", "keepAliveTimeout",
    "keepAliveConnections", "httpHostHeader", "originServerName", "matchSNItoHost",
    "caPool", "noTLSVerify", "disableChunkedEncoding",
};

void origin_request_parse_json(const cJSON *obj, origin_request_t *out,
                               char *unsupported, size_t unsupported_len) {
    if (!cJSON_IsObject(obj)) return;
    json_duration(obj, "connectTimeout", &out->connect_timeout_ms);
    json_duration(obj, "tlsTimeout", &out->tls_timeout_ms);
    json_duration(obj, "tcpKeepAlive", &out->tcp_keepalive_ms);
    json_duration(obj, "keepAliveTimeout", &out->keepalive_timeout_ms);
    const cJSON *pool = cJSON_GetObjectItemCaseSensitive(obj, "keepAliveConnections");
    if (cJSON_IsNumber(pool) && pool->valueint >= 0) out->keepalive_connections = pool->valueint;
    json_bool(obj, "noTLSVerify", &out->no_tls_verify);
    json_bool(obj, "matchSNItoHost", &out->match_sni_to_host);
    json_bool(obj, "disableChunkedEncoding", &out->disable_chunked_encoding);
    json_string(obj, "httpHostHeader", out->http_host_header, sizeof(out->http_host_header));
    json_string(obj, "originServerName", out->origin_server_name, sizeof(out->origin_server_name));
    json_string(obj, "caPool", out->ca_pool, sizeof(out->ca_pool));
    if (unsupported && unsupported_len) {
        unsupported[0] = 0;
        size_t used = 0;
        const cJSON *item;
        cJSON_ArrayForEach(item, obj) {
            int known = 0;
            for (size_t i = 0; i < sizeof(ORIGIN_REQUEST_KEYS) / sizeof(ORIGIN_REQUEST_KEYS[0]); i++)
                if (!strcmp(item->string, ORIGIN_REQUEST_KEYS[i])) { known = 1; break; }
            if (known) continue;
            int n = snprintf(unsupported + used, unsupported_len - used, "%s%s",
                             used ? "," : "", item->string);
            if (n < 0 || (size_t)n >= unsupported_len - used) break;
            used += (size_t)n;
        }
    }
}

/* --- remote config push ---------------------------------------------------- */

static int parse_ingress_json(const cJSON *arr, const origin_request_t *defaults,
                              ingress_config_t *cfg, char *err, size_t err_len) {
    if (!cJSON_IsArray(arr)) {
        snprintf(err, err_len, "ingress must be an array");
        return -1;
    }
    size_t count = (size_t)cJSON_GetArraySize(arr);
    if (count > MAX_ROUTES) {
        snprintf(err, err_len, "too many ingress rules (%zu > %d)", count, MAX_ROUTES);
        return -1;
    }
    ingress_config_t *next = calloc(1, sizeof(*next));
    if (!next) {
        snprintf(err, err_len, "out of memory");
        return -1;
    }
    next->defaults = *defaults;
    next->version = cfg->version;
    const cJSON *item;
    size_t i = 0;
    cJSON_ArrayForEach(item, arr) {
        if (!cJSON_IsObject(item)) {
            snprintf(err, err_len, "ingress rule %zu must be an object", i + 1);
            goto fail;
        }
        const cJSON *hostname = cJSON_GetObjectItemCaseSensitive(item, "hostname");
        const cJSON *path = cJSON_GetObjectItemCaseSensitive(item, "path");
        const cJSON *service = cJSON_GetObjectItemCaseSensitive(item, "service");
        if (!cJSON_IsString(service)) {
            snprintf(err, err_len, "ingress rule %zu missing service", i + 1);
            goto fail;
        }
        route_t *r = &next->rules[i];
        if (route_parse(cJSON_IsString(hostname) ? hostname->valuestring : NULL,
                        cJSON_IsString(path) ? path->valuestring : NULL,
                        service->valuestring, r, err, err_len) != 0)
            goto fail;
        char unsupported[256] = {0};
        origin_request_parse_json(cJSON_GetObjectItemCaseSensitive(item, "originRequest"),
                                  &r->origin, unsupported, sizeof(unsupported));
        if (unsupported[0])
            LOG_INFO("ingress rule %zu: ignoring unsupported originRequest keys: %s",
                     i + 1, unsupported);
        /* rule-level values win; unset (-1/"") fields inherit the defaults */
        origin_request_t merged = *defaults;
        origin_request_merge(&merged, &r->origin);
        r->origin = merged;
        i++;
    }
    next->count = i;
    if (ingress_validate(next->rules, next->count, err, err_len) != 0) goto fail;
    ingress_clear(cfg);
    *cfg = *next;
    free(next);
    return 0;
fail:
    ingress_clear(next);
    free(next);
    return -1;
}

int config_parse_remote(const char *json, size_t len, ingress_config_t *cfg,
                        int *version_out, char *err, size_t err_len) {
    cJSON *root = cJSON_ParseWithLength(json, len);
    if (!root) {
        snprintf(err, err_len, "invalid config JSON");
        return -1;
    }
    int rc = -1;
    int version = cfg->version;
    const cJSON *ver = cJSON_GetObjectItemCaseSensitive(root, "version");
    if (cJSON_IsNumber(ver)) version = ver->valueint;
    /* The h2 push wraps the config in {"version":N,"config":{...}}; the QUIC
     * RPC carries version separately and the Data is the bare config. */
    const cJSON *config = cJSON_GetObjectItemCaseSensitive(root, "config");
    const cJSON *body = cJSON_IsObject(config) ? config : root;
    const cJSON *ingress = cJSON_GetObjectItemCaseSensitive(body, "ingress");
    if (version <= cfg->version) {
        /* Stale or duplicate push: ack the current version, keep serving. */
        if (version_out) *version_out = cfg->version;
        rc = 0;
        goto done;
    }
    origin_request_t defaults;
    origin_request_defaults(&defaults);
    origin_request_merge(&defaults, &cfg->defaults);
    char unsupported[256] = {0};
    origin_request_parse_json(cJSON_GetObjectItemCaseSensitive(body, "originRequest"),
                              &defaults, unsupported, sizeof(unsupported));
    if (unsupported[0])
        LOG_INFO("remote config: ignoring unsupported originRequest keys: %s", unsupported);
    if (!ingress || cJSON_IsNull(ingress) ||
        (cJSON_IsArray(ingress) && cJSON_GetArraySize(ingress) == 0)) {
        /* Absent ingress: keep serving, but with the 503 catch-all. */
        ingress_clear(cfg);
        cfg->defaults = defaults;
        ingress_default_503(cfg);
        cfg->version = version;
        if (version_out) *version_out = version;
        rc = 0;
        goto done;
    }
    {
        ingress_config_t *next = calloc(1, sizeof(*next));
        if (!next) {
            snprintf(err, err_len, "out of memory");
            goto done;
        }
        next->defaults = defaults;
        next->version = version;
        if (parse_ingress_json(ingress, &defaults, next, err, err_len) != 0) {
            ingress_clear(next);
            free(next);
            goto done;
        }
        ingress_clear(cfg);
        *cfg = *next;
        free(next);
        cfg->version = version;
        if (version_out) *version_out = version;
        rc = 0;
    }
done:
    if (rc != 0 && version_out) *version_out = cfg->version;
    cJSON_Delete(root);
    return rc;
}

/* --- local YAML config ------------------------------------------------------ */

static const char *scalar_value(yaml_document_t *doc, yaml_node_t *node) {
    if (node && node->type == YAML_SCALAR_NODE)
        return (const char *)node->data.scalar.value;
    return NULL;
}

static yaml_node_t *map_get(yaml_document_t *doc, yaml_node_t *map, const char *key) {
    if (!map || map->type != YAML_MAPPING_NODE) return NULL;
    for (yaml_node_pair_t *pair = map->data.mapping.pairs.start;
         pair < map->data.mapping.pairs.top; pair++) {
        yaml_node_t *k = yaml_document_get_node(doc, pair->key);
        const char *name = scalar_value(doc, k);
        if (name && !strcmp(name, key)) return yaml_document_get_node(doc, pair->value);
    }
    return NULL;
}

static void copy_scalar(yaml_document_t *doc, yaml_node_t *node, char *out, size_t cap) {
    const char *v = scalar_value(doc, node);
    if (v) snprintf(out, cap, "%s", v);
}

/* YAML originRequest values are Go duration strings or plain numbers. */
static void yaml_duration(yaml_document_t *doc, yaml_node_t *node, int *out_ms) {
    const char *v = scalar_value(doc, node);
    if (!v) return;
    long long ms;
    if (parse_go_duration(v, &ms) == 0) { *out_ms = (int)ms; return; }
    char *end;
    double secs = strtod(v, &end);
    if (end != v && !*end) *out_ms = (int)((secs < 0 ? 0 : secs) * 1000);
}

static void yaml_bool(yaml_document_t *doc, yaml_node_t *node, int *out) {
    const char *v = scalar_value(doc, node);
    if (!v) return;
    if (!strcasecmp(v, "true") || !strcasecmp(v, "yes") || !strcmp(v, "1")) *out = 1;
    else if (!strcasecmp(v, "false") || !strcasecmp(v, "no") || !strcmp(v, "0")) *out = 0;
}

static void yaml_origin_request(yaml_document_t *doc, yaml_node_t *map, origin_request_t *out) {
    if (!map || map->type != YAML_MAPPING_NODE) return;
    yaml_duration(doc, map_get(doc, map, "connectTimeout"), &out->connect_timeout_ms);
    yaml_duration(doc, map_get(doc, map, "tlsTimeout"), &out->tls_timeout_ms);
    yaml_duration(doc, map_get(doc, map, "tcpKeepAlive"), &out->tcp_keepalive_ms);
    yaml_duration(doc, map_get(doc, map, "keepAliveTimeout"), &out->keepalive_timeout_ms);
    const char *pool = scalar_value(doc, map_get(doc, map, "keepAliveConnections"));
    if (pool) {
        long v = strtol(pool, NULL, 10);
        if (v >= 0) out->keepalive_connections = (int)v;
    }
    yaml_bool(doc, map_get(doc, map, "noTLSVerify"), &out->no_tls_verify);
    yaml_bool(doc, map_get(doc, map, "matchSNItoHost"), &out->match_sni_to_host);
    yaml_bool(doc, map_get(doc, map, "disableChunkedEncoding"), &out->disable_chunked_encoding);
    copy_scalar(doc, map_get(doc, map, "httpHostHeader"), out->http_host_header,
                sizeof(out->http_host_header));
    copy_scalar(doc, map_get(doc, map, "originServerName"), out->origin_server_name,
                sizeof(out->origin_server_name));
    copy_scalar(doc, map_get(doc, map, "caPool"), out->ca_pool, sizeof(out->ca_pool));
    for (yaml_node_pair_t *pair = map->data.mapping.pairs.start;
         pair < map->data.mapping.pairs.top; pair++) {
        const char *name = scalar_value(doc, yaml_document_get_node(doc, pair->key));
        if (!name) continue;
        int known = 0;
        for (size_t i = 0; i < sizeof(ORIGIN_REQUEST_KEYS) / sizeof(ORIGIN_REQUEST_KEYS[0]); i++)
            if (!strcmp(name, ORIGIN_REQUEST_KEYS[i])) { known = 1; break; }
        if (!known) LOG_INFO("config: ignoring unsupported originRequest key: %s", name);
    }
}

int config_load_file(const char *path, file_config_t *out, char *err, size_t err_len) {
    memset(out, 0, sizeof(*out));
    origin_request_defaults(&out->ingress.defaults);
    FILE *f = fopen(path, "rb");
    if (!f) {
        snprintf(err, err_len, "cannot open %s: %s", path, strerror(errno));
        return -1;
    }
    yaml_parser_t parser;
    yaml_document_t doc;
    int rc = -1;
    if (!yaml_parser_initialize(&parser)) { fclose(f); return -1; }
    yaml_parser_set_input_file(&parser, f);
    if (!yaml_parser_load(&parser, &doc)) {
        snprintf(err, err_len, "YAML parse error in %s at line %lu: %s", path,
                 (unsigned long)parser.problem_mark.line + 1,
                 parser.problem ? parser.problem : "unknown");
        goto done;
    }
    yaml_node_t *root = yaml_document_get_root_node(&doc);
    if (!root || root->type != YAML_MAPPING_NODE) {
        snprintf(err, err_len, "%s: top level must be a mapping", path);
        goto delete_doc;
    }
    copy_scalar(&doc, map_get(&doc, root, "tunnel"), out->tunnel, sizeof(out->tunnel));
    copy_scalar(&doc, map_get(&doc, root, "credentials-file"), out->credentials_file,
                sizeof(out->credentials_file));
    copy_scalar(&doc, map_get(&doc, root, "protocol"), out->protocol, sizeof(out->protocol));
    copy_scalar(&doc, map_get(&doc, root, "edge-ip-version"), out->edge_ip_version,
                sizeof(out->edge_ip_version));
    copy_scalar(&doc, map_get(&doc, root, "region"), out->region, sizeof(out->region));
    copy_scalar(&doc, map_get(&doc, root, "grace-period"), out->grace_period,
                sizeof(out->grace_period));
    const char *ha = scalar_value(&doc, map_get(&doc, root, "ha-connections"));
    if (ha) out->ha_connections = atoi(ha);
    yaml_node_t *edge = map_get(&doc, root, "edge");
    if (edge && edge->type == YAML_SEQUENCE_NODE) {
        size_t used = 0;
        for (yaml_node_item_t *item = edge->data.sequence.items.start;
             item < edge->data.sequence.items.top; item++) {
            const char *v = scalar_value(&doc, yaml_document_get_node(&doc, *item));
            if (!v) continue;
            int n = snprintf(out->edges + used, sizeof(out->edges) - used, "%s%s",
                             used ? "," : "", v);
            if (n < 0 || (size_t)n >= sizeof(out->edges) - used) break;
            used += (size_t)n;
        }
    } else {
        copy_scalar(&doc, edge, out->edges, sizeof(out->edges));
    }
    yaml_origin_request(&doc, map_get(&doc, root, "originRequest"), &out->ingress.defaults);
    yaml_node_t *ingress = map_get(&doc, root, "ingress");
    if (ingress && ingress->type == YAML_SEQUENCE_NODE) {
        size_t count = (size_t)(ingress->data.sequence.items.top - ingress->data.sequence.items.start);
        if (count > MAX_ROUTES) {
            snprintf(err, err_len, "too many ingress rules (%zu > %d)", count, MAX_ROUTES);
            goto delete_doc;
        }
        size_t i = 0;
        for (yaml_node_item_t *item = ingress->data.sequence.items.start;
             item < ingress->data.sequence.items.top; item++, i++) {
            yaml_node_t *rule = yaml_document_get_node(&doc, *item);
            if (!rule || rule->type != YAML_MAPPING_NODE) {
                snprintf(err, err_len, "ingress rule %zu must be a mapping", i + 1);
                goto delete_doc;
            }
            const char *hostname = scalar_value(&doc, map_get(&doc, rule, "hostname"));
            const char *rpath = scalar_value(&doc, map_get(&doc, rule, "path"));
            const char *service = scalar_value(&doc, map_get(&doc, rule, "service"));
            if (!service) {
                snprintf(err, err_len, "ingress rule %zu missing service", i + 1);
                goto delete_doc;
            }
            route_t *r = &out->ingress.rules[i];
            if (route_parse(hostname, rpath, service, r, err, err_len) != 0) goto delete_doc;
            yaml_origin_request(&doc, map_get(&doc, rule, "originRequest"), &r->origin);
            origin_request_t merged = out->ingress.defaults;
            origin_request_merge(&merged, &r->origin);
            r->origin = merged;
        }
        out->ingress.count = i;
        if (ingress_validate(out->ingress.rules, out->ingress.count, err, err_len) != 0)
            goto delete_doc;
        out->has_ingress = 1;
    }
    rc = 0;
delete_doc:
    yaml_document_delete(&doc);
done:
    yaml_parser_delete(&parser);
    fclose(f);
    if (rc != 0) file_config_clear(out);
    return rc;
}

void file_config_clear(file_config_t *cfg) {
    ingress_clear(&cfg->ingress);
    cfg->has_ingress = 0;
}

static int file_exists(const char *path) {
    struct stat st;
    return stat(path, &st) == 0 && S_ISREG(st.st_mode);
}

char *config_find_default(void) {
    const char *home = getenv("HOME");
    char path[1024];
    const char *dirs[5];
    size_t ndirs = 0;
    char home_dirs[3][512];
    if (home && *home) {
        snprintf(home_dirs[0], sizeof(home_dirs[0]), "%s/.cloudflared", home);
        snprintf(home_dirs[1], sizeof(home_dirs[1]), "%s/.cloudflare-warp", home);
        snprintf(home_dirs[2], sizeof(home_dirs[2]), "%s/cloudflare-warp", home);
        for (size_t i = 0; i < 3; i++) dirs[ndirs++] = home_dirs[i];
    }
    dirs[ndirs++] = "/etc/cloudflared";
    dirs[ndirs++] = "/usr/local/etc/cloudflared";
    for (size_t i = 0; i < ndirs; i++) {
        for (int k = 0; k < 2; k++) {
            snprintf(path, sizeof(path), "%s/%s", dirs[i], k ? "config.yaml" : "config.yml");
            if (file_exists(path)) return strdup(path);
        }
    }
    return NULL;
}