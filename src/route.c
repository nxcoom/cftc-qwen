/* Ingress rules: service parsing, wildcard/path matching, validation.
 * Semantics follow cloudflared (ingress/ingress.go, ingress/rule.go) and the
 * cf-tunnel Rust reference: first match wins, "*.example.com" is a
 * case-insensitive ".example.com" suffix test (the apex does not match),
 * path patterns are unanchored regexes, the last rule must be a catch-all. */
#include "route.h"
#include "log.h"

#include <ctype.h>
#include <regex.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <strings.h>

void origin_request_defaults(origin_request_t *out) {
    memset(out, 0, sizeof(*out));
    out->connect_timeout_ms = 30000;
    out->tls_timeout_ms = 10000;
    out->tcp_keepalive_ms = 30000;
    out->keepalive_timeout_ms = 90000;
    out->keepalive_connections = 100;
    out->no_tls_verify = -1;
    out->match_sni_to_host = -1;
    out->disable_chunked_encoding = -1;
}

void origin_request_merge(origin_request_t *base, const origin_request_t *over) {
    if (over->connect_timeout_ms >= 0) base->connect_timeout_ms = over->connect_timeout_ms;
    if (over->tls_timeout_ms >= 0) base->tls_timeout_ms = over->tls_timeout_ms;
    if (over->tcp_keepalive_ms >= 0) base->tcp_keepalive_ms = over->tcp_keepalive_ms;
    if (over->keepalive_timeout_ms >= 0) base->keepalive_timeout_ms = over->keepalive_timeout_ms;
    if (over->keepalive_connections >= 0) base->keepalive_connections = over->keepalive_connections;
    if (over->no_tls_verify >= 0) base->no_tls_verify = over->no_tls_verify;
    if (over->match_sni_to_host >= 0) base->match_sni_to_host = over->match_sni_to_host;
    if (over->disable_chunked_encoding >= 0)
        base->disable_chunked_encoding = over->disable_chunked_encoding;
    if (over->http_host_header[0])
        snprintf(base->http_host_header, sizeof(base->http_host_header), "%s", over->http_host_header);
    if (over->origin_server_name[0])
        snprintf(base->origin_server_name, sizeof(base->origin_server_name), "%s",
                 over->origin_server_name);
    if (over->ca_pool[0]) snprintf(base->ca_pool, sizeof(base->ca_pool), "%s", over->ca_pool);
}

static void str_lower(char *s) {
    for (; *s; s++) *s = (char)tolower((unsigned char)*s);
}

/* Strip a trailing :port when the suffix is a valid u16 and the name is
 * non-empty. Bracketed IPv6 literals are returned unchanged. */
static void strip_port(const char *host, char *out, size_t cap) {
    snprintf(out, cap, "%s", host);
    if (out[0] == '[') return;
    char *colon = strrchr(out, ':');
    if (!colon || colon == out) return;
    const char *port = colon + 1;
    if (!*port) return;
    for (const char *p = port; *p; p++)
        if (!isdigit((unsigned char)*p)) return;
    long v = strtol(port, NULL, 10);
    if (v > 65535) return;
    *colon = 0;
}

int hostname_matches(const char *pattern, const char *host) {
    char p[256], h[256];
    snprintf(p, sizeof(p), "%s", pattern);
    snprintf(h, sizeof(h), "%s", host);
    str_lower(p);
    str_lower(h);
    size_t pl = strlen(p), hl = strlen(h);
    while (pl && p[pl - 1] == '.') pl--;
    while (hl && h[hl - 1] == '.') hl--;
    p[pl] = h[hl] = 0;
    if (!pl || !hl) return 0;
    if (p[0] == '*' && p[1] == '.') {
        const char *suffix = p + 1; /* ".example.com" */
        size_t sl = strlen(suffix);
        return hl > sl && strcmp(h + hl - sl, suffix) == 0;
    }
    if (strchr(p, '*')) return 0;
    return strcmp(p, h) == 0;
}

/* Translate the common Go/Rust regex escapes to POSIX ERE. Unsupported
 * constructs fail regcomp and the rule is rejected at load time. */
static int compile_path_regex(const char *pattern, regex_t **out) {
    char translated[1024];
    size_t n = 0;
    for (const char *p = pattern; *p && n + 16 < sizeof(translated);) {
        if (*p == '\\' && p[1]) {
            char c = p[1];
            const char *rep = NULL;
            switch (c) {
            case 'd': rep = "[0-9]"; break;
            case 'D': rep = "[^0-9]"; break;
            case 'w': rep = "[0-9A-Za-z_]"; break;
            case 'W': rep = "[^0-9A-Za-z_]"; break;
            case 's': rep = "[ \\t\\n\\r\\f\\v]"; break;
            case 'S': rep = "[^ \\t\\n\\r\\f\\v]"; break;
            default: break;
            }
            if (rep) {
                size_t rl = strlen(rep);
                memcpy(translated + n, rep, rl);
                n += rl;
                p += 2;
                continue;
            }
            if (c == '(' && p[2] == '?') {
                if (p[3] == ':') { /* (?:...) -> (...) */
                    translated[n++] = '(';
                    p += 4;
                    continue;
                }
                return -1; /* lookahead/lookbehind: not in Go regex either */
            }
            translated[n++] = *p++;
            translated[n++] = *p++;
            continue;
        }
        translated[n++] = *p++;
    }
    translated[n] = 0;
    regex_t *re = calloc(1, sizeof(*re));
    if (!re) return -1;
    if (regcomp(re, translated, REG_EXTENDED | REG_NOSUB) != 0) {
        free(re);
        return -1;
    }
    *out = re;
    return 0;
}

/* Split host[:port], bracketing bare IPv6 literals like Go's JoinHostPort. */
static int split_host_port(const char *hp, char *host, size_t host_cap, char *port,
                           size_t port_cap, int default_port) {
    if (hp[0] == '[') {
        const char *end = strchr(hp, ']');
        if (!end) return -1;
        size_t len = (size_t)(end - hp) + 1; /* keep brackets */
        if (len >= host_cap) return -1;
        memcpy(host, hp, len);
        host[len] = 0;
        if (end[1] == ':') {
            if (!end[2] || strlen(end + 2) >= port_cap) return -1;
            snprintf(port, port_cap, "%s", end + 2);
        } else if (end[1] == 0) {
            if (default_port > 0) snprintf(port, port_cap, "%d", default_port);
            else port[0] = 0;
        } else {
            return -1;
        }
        return 0;
    }
    const char *colon = strrchr(hp, ':');
    int multi_colon = strchr(hp, ':') != colon;
    if (multi_colon) {
        /* Bare IPv6 literal: bracket it, use the default port. */
        if (strlen(hp) + 3 >= host_cap) return -1;
        snprintf(host, host_cap, "[%s]", hp);
        if (default_port > 0) snprintf(port, port_cap, "%d", default_port);
        else port[0] = 0;
        return 0;
    }
    if (colon) {
        size_t len = (size_t)(colon - hp);
        if (!len || len >= host_cap || !colon[1] || strlen(colon + 1) >= port_cap) return -1;
        memcpy(host, hp, len);
        host[len] = 0;
        snprintf(port, port_cap, "%s", colon + 1);
        return 0;
    }
    if (strlen(hp) >= host_cap) return -1;
    snprintf(host, host_cap, "%s", hp);
    if (default_port > 0) snprintf(port, port_cap, "%d", default_port);
    else port[0] = 0;
    return 0;
}

static int valid_port(const char *port) {
    if (!*port) return 0;
    for (const char *p = port; *p; p++)
        if (!isdigit((unsigned char)*p)) return 0;
    long v = strtol(port, NULL, 10);
    return v >= 1 && v <= 65535;
}

/* http(s)/ws(s) origins: host[:port], no path/query/fragment. */
static int parse_http_service(const char *rest, route_t *r, int tls, char *err, size_t err_len) {
    char buf[512];
    snprintf(buf, sizeof(buf), "%s", rest);
    size_t len = strlen(buf);
    while (len && buf[len - 1] == '/') buf[--len] = 0;
    if (strpbrk(buf, "/?#")) {
        snprintf(err, err_len, "origin service cannot proxy to a different path");
        return -1;
    }
    if (!*buf) {
        snprintf(err, err_len, "missing origin host");
        return -1;
    }
    r->service = tls ? SERVICE_HTTPS : SERVICE_HTTP;
    if (split_host_port(buf, r->host, sizeof(r->host), r->port, sizeof(r->port),
                        tls ? 443 : 80) != 0 || !valid_port(r->port)) {
        snprintf(err, err_len, "invalid origin host:port");
        return -1;
    }
    return 0;
}

static int parse_tcp_service(const char *rest, route_t *r, service_type_t type,
                             int default_port, char *err, size_t err_len) {
    char buf[512];
    snprintf(buf, sizeof(buf), "%s", rest);
    size_t len = strlen(buf);
    while (len && buf[len - 1] == '/') buf[--len] = 0;
    if (strpbrk(buf, "/?#") || !*buf) {
        snprintf(err, err_len, "invalid TCP origin address");
        return -1;
    }
    r->service = type;
    if (split_host_port(buf, r->host, sizeof(r->host), r->port, sizeof(r->port),
                        default_port) != 0 || !valid_port(r->port)) {
        snprintf(err, err_len, "invalid TCP origin host:port");
        return -1;
    }
    return 0;
}

int route_parse(const char *hostname, const char *path, const char *service, route_t *out,
                char *err, size_t err_len) {
    memset(out, 0, sizeof(*out));
    origin_request_defaults(&out->origin);
    /* Mark unset flags so a later merge over defaults keeps them unset. */
    out->origin.no_tls_verify = -1;
    out->origin.match_sni_to_host = -1;
    out->origin.disable_chunked_encoding = -1;
    out->origin.connect_timeout_ms = -1;
    out->origin.tls_timeout_ms = -1;
    out->origin.tcp_keepalive_ms = -1;
    out->origin.keepalive_timeout_ms = -1;
    out->origin.keepalive_connections = -1;
    if (hostname) snprintf(out->domain, sizeof(out->domain), "%s", hostname);
    if (path && *path) {
        snprintf(out->path_pattern, sizeof(out->path_pattern), "%s", path);
        if (compile_path_regex(path, (regex_t **)&out->path_regex) != 0) {
            snprintf(err, err_len, "invalid path regex: %s", path);
            return -1;
        }
    }
    if (!service || !*service) {
        snprintf(err, err_len, "missing service");
        return -1;
    }
    char svc[512];
    snprintf(svc, sizeof(svc), "%s", service);
    /* trim */
    char *s = svc;
    while (isspace((unsigned char)*s)) s++;
    size_t sl = strlen(s);
    while (sl && isspace((unsigned char)s[sl - 1])) s[--sl] = 0;

    if (!strncmp(s, "http_status:", 12)) {
        const char *code = s + 12;
        if (!*code) { snprintf(err, err_len, "invalid HTTP status code"); return -1; }
        for (const char *p = code; *p; p++)
            if (!isdigit((unsigned char)*p)) {
                snprintf(err, err_len, "invalid HTTP status code");
                return -1;
            }
        long v = strtol(code, NULL, 10);
        if (v < 100 || v > 999) {
            snprintf(err, err_len, "invalid HTTP status code: %ld", v);
            return -1;
        }
        out->service = SERVICE_STATUS;
        out->status_code = (int)v;
        return 0;
    }
    if (!strcmp(s, "hello_world") || !strcmp(s, "hello-world")) {
        out->service = SERVICE_HELLO;
        return 0;
    }
    if (!strncmp(s, "unix+tls:", 9)) {
        if (!s[9]) { snprintf(err, err_len, "empty unix socket path"); return -1; }
        out->service = SERVICE_UNIX_TLS;
        snprintf(out->host, sizeof(out->host), "%s", s + 9);
        return 0;
    }
    if (!strncmp(s, "unix:", 5)) {
        if (!s[5]) { snprintf(err, err_len, "empty unix socket path"); return -1; }
        out->service = SERVICE_UNIX;
        snprintf(out->host, sizeof(out->host), "%s", s + 5);
        return 0;
    }
    if (!strncmp(s, "http://", 7)) return parse_http_service(s + 7, out, 0, err, err_len);
    if (!strncmp(s, "ws://", 5)) return parse_http_service(s + 5, out, 0, err, err_len);
    if (!strncmp(s, "https://", 8)) return parse_http_service(s + 8, out, 1, err, err_len);
    if (!strncmp(s, "wss://", 6)) return parse_http_service(s + 6, out, 1, err, err_len);
    if (!strncmp(s, "tcp://", 6))
        return parse_tcp_service(s + 6, out, SERVICE_TCP, 7864, err, err_len);
    if (!strncmp(s, "ssh://", 6))
        return parse_tcp_service(s + 6, out, SERVICE_TCP_WS, 22, err, err_len);
    if (!strncmp(s, "rdp://", 6))
        return parse_tcp_service(s + 6, out, SERVICE_TCP_WS, 3389, err, err_len);
    if (!strncmp(s, "smb://", 6))
        return parse_tcp_service(s + 6, out, SERVICE_TCP_WS, 445, err, err_len);
    if (!strstr(s, "://")) {
        /* bare host:port is a raw TCP service */
        if (strchr(s, ':') && !strchr(s, '/'))
            return parse_tcp_service(s, out, SERVICE_TCP, 0, err, err_len);
    }
    snprintf(err, err_len, "unsupported service: %s", s);
    return -1;
}

void route_clear(route_t *r) {
    if (r->path_regex) {
        regfree((regex_t *)r->path_regex);
        free(r->path_regex);
        r->path_regex = NULL;
    }
}

static int is_catch_all(const route_t *r) {
    return (!r->domain[0] || !strcmp(r->domain, "*")) && !r->path_pattern[0];
}

static int hostname_has_port(const char *hostname) {
    if (!*hostname || !strcmp(hostname, "*")) return 0;
    if (hostname[0] == '[') {
        const char *end = strchr(hostname, ']');
        return end && end[1] == ':';
    }
    const char *colon = strrchr(hostname, ':');
    if (!colon || colon == hostname) return 0;
    for (const char *p = colon + 1; *p; p++)
        if (!isdigit((unsigned char)*p)) return 0;
    return 1;
}

int ingress_validate(const route_t *rules, size_t count, char *err, size_t err_len) {
    if (!count) {
        snprintf(err, err_len, "no ingress rules");
        return -1;
    }
    for (size_t i = 0; i < count; i++) {
        const route_t *r = &rules[i];
        if (hostname_has_port(r->domain)) {
            snprintf(err, err_len, "rule %zu: hostname must not contain a port", i + 1);
            return -1;
        }
        const char *star = strrchr(r->domain, '*');
        if (star && star != r->domain) {
            snprintf(err, err_len, "rule %zu: wildcard only allowed as leading \"*.\"", i + 1);
            return -1;
        }
        if (star == r->domain && r->domain[1] != '.') {
            snprintf(err, err_len, "rule %zu: wildcard only allowed as leading \"*.\"", i + 1);
            return -1;
        }
        int last = i == count - 1;
        if (last && !is_catch_all(r)) {
            snprintf(err, err_len, "the last ingress rule must be a catch-all (hostname \"*\" or empty, no path)");
            return -1;
        }
        if (!last && is_catch_all(r)) {
            snprintf(err, err_len, "rule %zu: only the last rule may be a catch-all", i + 1);
            return -1;
        }
    }
    return 0;
}

void ingress_clear(ingress_config_t *cfg) {
    for (size_t i = 0; i < cfg->count; i++) route_clear(&cfg->rules[i]);
    cfg->count = 0;
}

void ingress_default_503(ingress_config_t *cfg) {
    ingress_clear(cfg);
    char err[128];
    if (route_parse(NULL, NULL, "http_status:503", &cfg->rules[0], err, sizeof(err)) == 0)
        cfg->count = 1;
}

const route_t *route_match(const ingress_config_t *cfg, const char *host, const char *path) {
    char stripped[256];
    strip_port(host ? host : "", stripped, sizeof(stripped));
    for (size_t i = 0; i < cfg->count; i++) {
        const route_t *r = &cfg->rules[i];
        int host_match = !r->domain[0] || !strcmp(r->domain, "*") ||
                         hostname_matches(r->domain, stripped);
        if (!host_match) continue;
        if (r->path_regex &&
            regexec((regex_t *)r->path_regex, path ? path : "/", 0, NULL, 0) != 0)
            continue;
        return r;
    }
    return NULL;
}