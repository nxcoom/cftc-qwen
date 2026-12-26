/* Service parsing, wildcard/path matching, ingress validation. */
#include "route.h"

#include <assert.h>
#include <stdio.h>
#include <string.h>

static void parse_ok(const char *hostname, const char *path, const char *service, route_t *r) {
    char err[256];
    if (route_parse(hostname, path, service, r, err, sizeof(err)) != 0) {
        fprintf(stderr, "parse failed: %s -> %s: %s\n", hostname ? hostname : "*", service, err);
        assert(0);
    }
}

static void test_services(void) {
    route_t r;
    char err[256];
    parse_ok("a.example.com", NULL, "http://127.0.0.1:8080", &r);
    assert(r.service == SERVICE_HTTP && !strcmp(r.host, "127.0.0.1") && !strcmp(r.port, "8080"));
    route_clear(&r);
    parse_ok(NULL, NULL, "http://localhost", &r);
    assert(!strcmp(r.port, "80"));
    route_clear(&r);
    parse_ok(NULL, NULL, "https://localhost", &r);
    assert(r.service == SERVICE_HTTPS && !strcmp(r.port, "443"));
    route_clear(&r);
    parse_ok(NULL, NULL, "wss://localhost:8443", &r);
    assert(r.service == SERVICE_HTTPS && !strcmp(r.port, "8443"));
    route_clear(&r);
    parse_ok(NULL, NULL, "unix:/run/app.sock", &r);
    assert(r.service == SERVICE_UNIX && !strcmp(r.host, "/run/app.sock"));
    route_clear(&r);
    parse_ok(NULL, NULL, "unix+tls:/run/app.sock", &r);
    assert(r.service == SERVICE_UNIX_TLS);
    route_clear(&r);
    parse_ok(NULL, NULL, "tcp://127.0.0.1", &r);
    assert(r.service == SERVICE_TCP && !strcmp(r.port, "7864"));
    route_clear(&r);
    parse_ok(NULL, NULL, "ssh://127.0.0.1", &r);
    assert(r.service == SERVICE_TCP_WS && !strcmp(r.port, "22"));
    route_clear(&r);
    parse_ok(NULL, NULL, "rdp://[2001:db8::5]", &r);
    assert(!strcmp(r.host, "[2001:db8::5]") && !strcmp(r.port, "3389"));
    route_clear(&r);
    parse_ok(NULL, NULL, "smb://192.168.0.1:4450", &r);
    assert(!strcmp(r.port, "4450"));
    route_clear(&r);
    parse_ok(NULL, NULL, "ssh://::1", &r);
    assert(!strcmp(r.host, "[::1]") && !strcmp(r.port, "22"));
    route_clear(&r);
    parse_ok(NULL, NULL, "127.0.0.1:9000", &r);
    assert(r.service == SERVICE_TCP && !strcmp(r.port, "9000"));
    route_clear(&r);
    parse_ok(NULL, NULL, "http_status:404", &r);
    assert(r.service == SERVICE_STATUS && r.status_code == 404);
    route_clear(&r);
    parse_ok(NULL, NULL, "hello_world", &r);
    assert(r.service == SERVICE_HELLO);
    route_clear(&r);
    /* rejections */
    assert(route_parse(NULL, NULL, "http_status:99", &r, err, sizeof(err)) == -1);
    assert(route_parse(NULL, NULL, "http_status:1000", &r, err, sizeof(err)) == -1);
    assert(route_parse(NULL, NULL, "http://host/path", &r, err, sizeof(err)) == -1);
    assert(route_parse(NULL, NULL, "ftp://host", &r, err, sizeof(err)) == -1);
    assert(route_parse(NULL, NULL, "unix:", &r, err, sizeof(err)) == -1);
    assert(route_parse(NULL, NULL, "", &r, err, sizeof(err)) == -1);
    assert(route_parse(NULL, "(?<=a)b", "http://h", &r, err, sizeof(err)) == -1);
}

static void test_matching(void) {
    assert(hostname_matches("*.example.com", "a.example.com"));
    assert(hostname_matches("*.example.com", "a.b.example.com"));
    assert(hostname_matches("*.example.com", "A.Example.COM"));
    assert(!hostname_matches("*.example.com", "example.com"));
    assert(!hostname_matches("*.example.com", "badexample.com"));
    assert(hostname_matches("app.example.com", "APP.example.com"));
    assert(!hostname_matches("app.example.com", "xapp.example.com"));
    assert(hostname_matches("a.example.com.", "a.example.com"));

    ingress_config_t cfg;
    memset(&cfg, 0, sizeof(cfg));
    origin_request_defaults(&cfg.defaults);
    parse_ok("app.example.com", NULL, "http://127.0.0.1:1", &cfg.rules[0]);
    parse_ok("*.example.com", "^/api/v[0-9]+", "http://127.0.0.1:2", &cfg.rules[1]);
    parse_ok("regex.example.com", "\\d+/item", "http://127.0.0.1:3", &cfg.rules[2]);
    parse_ok(NULL, NULL, "http_status:404", &cfg.rules[3]);
    cfg.count = 4;
    char err[256];
    assert(ingress_validate(cfg.rules, cfg.count, err, sizeof(err)) == 0);
    const route_t *r = route_match(&cfg, "app.example.com:443", "/anything");
    assert(r == &cfg.rules[0]);
    r = route_match(&cfg, "x.example.com", "/api/v2/users");
    assert(r == &cfg.rules[1]);
    r = route_match(&cfg, "x.example.com", "/other");
    assert(r == &cfg.rules[3]);
    r = route_match(&cfg, "regex.example.com", "/x/12/item/y");
    assert(r == &cfg.rules[2]); /* unanchored */
    r = route_match(&cfg, "example.com", "/");
    assert(r == &cfg.rules[3]);
    r = route_match(&cfg, "unknown.invalid", "/");
    assert(r == &cfg.rules[3]);
    ingress_clear(&cfg);
}

static void test_validation(void) {
    ingress_config_t cfg;
    memset(&cfg, 0, sizeof(cfg));
    char err[256];
    assert(ingress_validate(cfg.rules, 0, err, sizeof(err)) == -1);
    parse_ok("a.example.com", NULL, "http://h:1", &cfg.rules[0]);
    cfg.count = 1;
    assert(ingress_validate(cfg.rules, 1, err, sizeof(err)) == -1); /* no catch-all */
    parse_ok(NULL, NULL, "http_status:404", &cfg.rules[1]);
    cfg.count = 2;
    assert(ingress_validate(cfg.rules, 2, err, sizeof(err)) == 0);
    /* mid-list catch-all */
    parse_ok(NULL, NULL, "http_status:503", &cfg.rules[0]);
    parse_ok("a.example.com", NULL, "http://h:1", &cfg.rules[1]);
    parse_ok(NULL, NULL, "http_status:404", &cfg.rules[2]);
    cfg.count = 3;
    assert(ingress_validate(cfg.rules, 3, err, sizeof(err)) == -1);
    /* hostname with port */
    parse_ok("a.example.com:8080", NULL, "http://h:1", &cfg.rules[0]);
    parse_ok(NULL, NULL, "http_status:404", &cfg.rules[1]);
    cfg.count = 2;
    assert(ingress_validate(cfg.rules, 2, err, sizeof(err)) == -1);
    /* misplaced wildcard */
    parse_ok("a.*.example.com", NULL, "http://h:1", &cfg.rules[0]);
    cfg.count = 2;
    assert(ingress_validate(cfg.rules, 2, err, sizeof(err)) == -1);
    ingress_clear(&cfg);
}

int main(void) {
    test_services();
    test_matching();
    test_validation();
    puts("service parsing, wildcard/path matching, validation: PASS");
    return 0;
}