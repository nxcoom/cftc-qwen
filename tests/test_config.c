/* Credentials, durations, remote JSON config and local YAML config. */
#include "config.h"
#include "route.h"

#include <assert.h>
#include <fcntl.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>

static void test_credentials(void) {
    tunnel_token_t t;
    /* base64({"a":"acct","t":"01234567-89ab-cdef-0123-456789abcdef",
     *         "s":base64(32-byte secret)}) */
    const char *secret32 = "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=";
    char json[512];
    snprintf(json, sizeof(json),
             "{\"a\":\"acct\",\"t\":\"01234567-89ab-cdef-0123-456789abcdef\",\"s\":\"%s\"}",
             secret32);
    assert(credentials_parse_json(json, &t) == 0);
    assert(!strcmp(t.account_tag, "acct"));
    assert(t.tunnel_secret_len == 32);
    assert(t.tunnel_id[0] == 0x01 && t.tunnel_id[15] == 0xef);
    /* long keys (credentials file written by tunnel create) */
    snprintf(json, sizeof(json),
             "{\"AccountTag\":\"acct\",\"TunnelID\":\"01234567-89ab-cdef-0123-456789abcdef\","
             "\"TunnelSecret\":\"%s\"}", secret32);
    assert(credentials_parse_json(json, &t) == 0);
    /* short secret rejected */
    assert(credentials_parse_json(
        "{\"a\":\"acct\",\"t\":\"01234567-89ab-cdef-0123-456789abcdef\",\"s\":\"c2hvcnQ=\"}",
        &t) == -1);
    /* bad uuid */
    assert(credentials_parse_json(
        "{\"a\":\"acct\",\"t\":\"not-a-uuid\",\"s\":\"AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=\"}",
        &t) == -1);
    /* token round-trip: base64 of the JSON */
    const char *token =
        "eyJhIjoiYWNjdCIsInQiOiIwMTIzNDU2Ny04OWFiLWNkZWYtMDEyMy00NTY3ODlhYmNkZWYiLCJzIjoi"
        "UVVGQlFVRkJRVUZCUVVGQlFVRkJRVUZCUVVGQlFVRkJRVUZCUVVGQlFVRT0ifQ==";
    assert(credentials_parse_token(token, &t) == 0);
    assert(credentials_parse_token("====", &t) == -1);
    assert(credentials_parse_token("", &t) == -1);
}

static void test_durations(void) {
    long long ms;
    assert(parse_go_duration("10s", &ms) == 0 && ms == 10000);
    assert(parse_go_duration("1m30s", &ms) == 0 && ms == 90000);
    assert(parse_go_duration("500ms", &ms) == 0 && ms == 500);
    assert(parse_go_duration("1h", &ms) == 0 && ms == 3600000);
    assert(parse_go_duration("0", &ms) == 0 && ms == 0);
    assert(parse_go_duration("-5s", &ms) == 0 && ms == 0);
    assert(parse_go_duration("1.5s", &ms) == 0 && ms == 1500);
    assert(parse_go_duration("3", &ms) == -1);   /* bare number: invalid in YAML */
    assert(parse_go_duration("", &ms) == -1);
    assert(parse_go_duration("10x", &ms) == -1);
}

static void test_remote_config(void) {
    ingress_config_t cfg;
    memset(&cfg, 0, sizeof(cfg));
    origin_request_defaults(&cfg.defaults);
    cfg.version = -1;
    char err[256];
    int version = 0;
    const char *push =
        "{\"version\":1,\"config\":{\"ingress\":["
        "{\"hostname\":\"app.example.com\",\"service\":\"http://127.0.0.1:8080\","
        " \"originRequest\":{\"connectTimeout\":5,\"noTLSVerify\":true}},"
        "{\"hostname\":\"*.example.com\",\"path\":\"^/api\",\"service\":\"https://127.0.0.1:8443\"},"
        "{\"service\":\"http_status:404\"}]}}";
    assert(config_parse_remote(push, strlen(push), &cfg, &version, err, sizeof(err)) == 0);
    assert(version == 1 && cfg.count == 3);
    assert(cfg.rules[0].origin.connect_timeout_ms == 5000);
    assert(cfg.rules[0].origin.no_tls_verify == 1);
    assert(cfg.rules[0].origin.tls_timeout_ms == 10000); /* inherited default */
    assert(cfg.rules[1].service == SERVICE_HTTPS);
    assert(cfg.rules[2].service == SERVICE_STATUS && cfg.rules[2].status_code == 404);
    /* stale push keeps config */
    assert(config_parse_remote(push, strlen(push), &cfg, &version, err, sizeof(err)) == 0);
    assert(version == 1 && cfg.count == 3);
    /* invalid rule rejects the whole push */
    const char *bad =
        "{\"version\":2,\"config\":{\"ingress\":["
        "{\"hostname\":\"a.example.com\",\"service\":\"http://127.0.0.1:1\"}]}}";
    assert(config_parse_remote(bad, strlen(bad), &cfg, &version, err, sizeof(err)) == -1);
    assert(version == 1 && cfg.count == 3);
    /* empty ingress becomes 503 catch-all */
    const char *empty = "{\"version\":3,\"config\":{\"ingress\":[]}}";
    assert(config_parse_remote(empty, strlen(empty), &cfg, &version, err, sizeof(err)) == 0);
    assert(version == 3 && cfg.count == 1 && cfg.rules[0].status_code == 503);
    ingress_clear(&cfg);
}

static void test_yaml_config(void) {
    char path[] = "/tmp/cfd-test-config-XXXXXX";
    int fd = mkstemp(path);
    assert(fd >= 0);
    const char *yaml =
        "tunnel: 01234567-89ab-cdef-0123-456789abcdef\n"
        "protocol: http2\n"
        "grace-period: 10s\n"
        "ha-connections: 2\n"
        "originRequest:\n"
        "  connectTimeout: 15s\n"
        "  keepAliveConnections: 16\n"
        "ingress:\n"
        "  - hostname: app.example.com\n"
        "    service: http://127.0.0.1:8080\n"
        "    originRequest:\n"
        "      connectTimeout: 3s\n"
        "  - hostname: \"*.example.com\"\n"
        "    path: ^/api/v[0-9]+\n"
        "    service: https://127.0.0.1:8443\n"
        "  - service: http_status:404\n";
    assert(write(fd, yaml, strlen(yaml)) == (ssize_t)strlen(yaml));
    close(fd);
    file_config_t file;
    char err[512];
    assert(config_load_file(path, &file, err, sizeof(err)) == 0);
    assert(!strcmp(file.protocol, "http2"));
    assert(!strcmp(file.grace_period, "10s"));
    assert(file.ha_connections == 2);
    assert(file.has_ingress && file.ingress.count == 3);
    assert(file.ingress.defaults.connect_timeout_ms == 15000);
    assert(file.ingress.defaults.keepalive_connections == 16);
    assert(file.ingress.rules[0].origin.connect_timeout_ms == 3000);
    assert(file.ingress.rules[1].origin.connect_timeout_ms == 15000);
    assert(file.ingress.rules[1].path_regex != NULL);
    /* matching through the loaded config */
    const route_t *r = route_match(&file.ingress, "app.example.com", "/");
    assert(r && r == &file.ingress.rules[0]);
    r = route_match(&file.ingress, "x.y.example.com", "/api/v2/users");
    assert(r && r == &file.ingress.rules[1]);
    r = route_match(&file.ingress, "x.example.com", "/other");
    assert(r && r == &file.ingress.rules[2]); /* catch-all */
    r = route_match(&file.ingress, "example.com", "/");
    assert(r && r == &file.ingress.rules[2]); /* apex does not match wildcard */
    file_config_clear(&file);
    unlink(path);

    /* invalid: missing catch-all */
    fd = open(path, O_WRONLY | O_CREAT | O_TRUNC, 0600);
    assert(fd >= 0);
    const char *bad = "ingress:\n  - hostname: a.example.com\n    service: http://127.0.0.1:1\n";
    assert(write(fd, bad, strlen(bad)) == (ssize_t)strlen(bad));
    close(fd);
    assert(config_load_file(path, &file, err, sizeof(err)) == -1);
    unlink(path);
}

int main(void) {
    test_credentials();
    test_durations();
    test_remote_config();
    test_yaml_config();
    puts("credentials, durations, remote JSON, local YAML: PASS");
    return 0;
}