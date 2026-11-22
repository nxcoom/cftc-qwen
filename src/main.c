#include "edge_h2.h"
#include "log.h"
#include "util.h"

#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static void usage(const char *argv0) {
    fprintf(stderr, "usage: %s tunnel [--log-directory DIR] --protocol http2 run --token TOKEN "
                    "[--websockify PATH] [--vless PATH] [--ha-connections N] [--loglevel LEVEL]\n", argv0);
}

static int normalize_path_arg(const char *name, const char **path) {
    if ((*path)[0] == '/') (*path)++;
    if (!**path || strchr(*path, '/')) {
        fprintf(stderr, "invalid %s path\n", name);
        return -1;
    }
    return 0;
}

int main(int argc, char **argv) {
    const char *token_s = getenv("TUNNEL_TOKEN");
    const char *log_dir = getenv("TUNNEL_LOGDIRECTORY");
    const char *log_level = "info";
    const char *protocol = "http2";
    int tunnel = 0, run = 0;
    tunnel_options_t options = {.ha_connections = 4};
    for (int i = 1; i < argc; i++) {
        const char *arg = argv[i];
        if (!strcmp(arg, "--help") || !strcmp(arg, "-h")) { usage(argv[0]); return 0; }
        if (!strcmp(arg, "tunnel") && !tunnel && !run) { tunnel = 1; continue; }
        if (!strcmp(arg, "run") && tunnel && !run) { run = 1; continue; }
        if (i + 1 == argc) { usage(argv[0]); return 2; }
        const char *value = argv[++i];
        if (!strcmp(arg, "--token")) token_s = value;
        else if (!strcmp(arg, "--protocol")) protocol = value;
        else if (!strcmp(arg, "--log-directory")) log_dir = value;
        else if (!strcmp(arg, "--loglevel")) log_level = value;
        else if (!strcmp(arg, "--edge")) options.edge = value;
        else if (!strcmp(arg, "--websockify")) {
            options.websockify_path = value;
            if (normalize_path_arg(arg, &options.websockify_path) != 0) return 2;
        } else if (!strcmp(arg, "--vless")) {
            options.vless_path = value;
            if (normalize_path_arg(arg, &options.vless_path) != 0) return 2;
        } else if (!strcmp(arg, "--ha-connections")) {
            char *end;
            unsigned long count = strtoul(value, &end, 10);
            if (!*value || *end || count < 1 || count > 16) return 2;
            options.ha_connections = (unsigned)count;
        } else { usage(argv[0]); return 2; }
    }
    if (!tunnel || !run || strcmp(protocol, "http2") || !token_s || !*token_s) {
        usage(argv[0]); return 2;
    }
    if (log_init(log_dir, log_level) != 0) { fprintf(stderr, "invalid logging configuration\n"); return 2; }
    tunnel_token_t token;
    if (parse_token(token_s, &token) != 0) { LOG_ERROR("failed to parse tunnel token"); log_close(); return 2; }
    LOG_INFO("starting tunnel using http2 ha_connections=%u", options.ha_connections);
    int result = run_edge_h2(&token, &options);
    memset(&token, 0, sizeof(token));
    log_close();
    return result;
}
