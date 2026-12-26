#include "edge_h2.h"
#include "config.h"
#include "route.h"
#include "log.h"
#include "util.h"

#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#define MINI_CLI_VERSION "2026.12.2-mini-c"

static void usage(const char *argv0) {
    fprintf(stderr,
        "usage: %s tunnel [flags] run [flags]\n"
        "  --token TOKEN | --token-file FILE | --credentials-file FILE\n"
        "  --config/-c FILE            local config.yml (default: cloudflared search path)\n"
        "  --protocol auto|quic|http2  edge transport (default auto)\n"
        "  --edge HOST:PORT            override edge discovery (repeatable)\n"
        "  --edge-ip-version auto|4|6  --region REGION\n"
        "  --ha-connections N          1-16 (default 4)\n"
        "  --grace-period DURATION     in-flight drain on SIGTERM (default 30s)\n"
        "  --cacert FILE               replace edge trust roots\n"
        "  --websockify PATH           /PATH/HOST/PORT TCP-over-WebSocket bridge\n"
        "  --vless PATH                VLESS-over-WebSocket endpoint\n"
        "  --log-directory DIR --loglevel LEVEL\n", argv0);
}

static int normalize_path_arg(const char *name, const char **path) {
    if ((*path)[0] == '/') (*path)++;
    if (!**path || strchr(*path, '/')) {
        fprintf(stderr, "invalid %s path\n", name);
        return -1;
    }
    return 0;
}

/* CLI > env > config file > default. `slot` receives the winning value. */
static void pick_str(const char *cli, const char *env_name, const char *file, const char *def,
                     const char **slot) {
    if (cli && *cli) { *slot = cli; return; }
    const char *env = getenv(env_name);
    if (env && *env) { *slot = env; return; }
    if (file && *file) { *slot = file; return; }
    *slot = def;
}

static int valid_protocol(const char *p) {
    return !strcmp(p, "auto") || !strcmp(p, "quic") || !strcmp(p, "http2") ||
           !strcmp(p, "h2") || !strcmp(p, "h2mux") || !*p;
}

int main(int argc, char **argv) {
    const char *cli_token = NULL, *cli_token_file = NULL, *cli_cred_file = NULL;
    const char *cli_config = NULL, *cli_protocol = NULL, *cli_edge_ip_version = NULL;
    const char *cli_region = NULL, *cli_grace = NULL, *cli_cacert = NULL;
    const char *cli_log_dir = NULL, *cli_log_level = NULL;
    const char *cli_websockify = NULL, *cli_vless = NULL;
    char edges[1024] = {0};
    size_t edges_len = 0;
    int cli_ha = 0;
    int tunnel = 0, run = 0;
    for (int i = 1; i < argc; i++) {
        const char *arg = argv[i];
        if (!strcmp(arg, "--help") || !strcmp(arg, "-h")) { usage(argv[0]); return 0; }
        if (!strcmp(arg, "--version") || !strcmp(arg, "-v")) { puts(MINI_CLI_VERSION); return 0; }
        if (!strcmp(arg, "tunnel") && !tunnel && !run) { tunnel = 1; continue; }
        if (!strcmp(arg, "run") && tunnel && !run) { run = 1; continue; }
        if (i + 1 == argc) { usage(argv[0]); return 2; }
        const char *value = argv[++i];
        if (!strcmp(arg, "--token")) cli_token = value;
        else if (!strcmp(arg, "--token-file")) cli_token_file = value;
        else if (!strcmp(arg, "--credentials-file") || !strcmp(arg, "--cred-file")) cli_cred_file = value;
        else if (!strcmp(arg, "--config") || !strcmp(arg, "-c")) cli_config = value;
        else if (!strcmp(arg, "--protocol")) cli_protocol = value;
        else if (!strcmp(arg, "--log-directory")) cli_log_dir = value;
        else if (!strcmp(arg, "--loglevel")) cli_log_level = value;
        else if (!strcmp(arg, "--cacert")) cli_cacert = value;
        else if (!strcmp(arg, "--region")) cli_region = value;
        else if (!strcmp(arg, "--edge-ip-version")) cli_edge_ip_version = value;
        else if (!strcmp(arg, "--grace-period")) cli_grace = value;
        else if (!strcmp(arg, "--edge")) {
            int n = snprintf(edges + edges_len, sizeof(edges) - edges_len, "%s%s",
                             edges_len ? "," : "", value);
            if (n < 0 || (size_t)n >= sizeof(edges) - edges_len) {
                fprintf(stderr, "too many --edge values\n");
                return 2;
            }
            edges_len += (size_t)n;
        }
        else if (!strcmp(arg, "--websockify")) {
            cli_websockify = value;
            if (normalize_path_arg(arg, &cli_websockify) != 0) return 2;
        } else if (!strcmp(arg, "--vless")) {
            cli_vless = value;
            if (normalize_path_arg(arg, &cli_vless) != 0) return 2;
        } else if (!strcmp(arg, "--ha-connections")) {
            char *end;
            unsigned long count = strtoul(value, &end, 10);
            if (!*value || *end || count < 1 || count > 16) return 2;
            cli_ha = (int)count;
        } else { usage(argv[0]); return 2; }
    }
    if (!tunnel || !run) { usage(argv[0]); return 2; }

    /* Local config file: explicit --config/TUNNEL_CONFIG, else the first
     * existing config.yml in the cloudflared search path. */
    file_config_t file;
    memset(&file, 0, sizeof(file));
    origin_request_defaults(&file.ingress.defaults);
    char err[512];
    const char *config_path = cli_config;
    if (!config_path || !*config_path) config_path = getenv("TUNNEL_CONFIG");
    char *discovered = NULL;
    if (!config_path || !*config_path) {
        discovered = config_find_default();
        config_path = discovered;
    }
    if (config_path && *config_path) {
        if (config_load_file(config_path, &file, err, sizeof(err)) != 0) {
            fprintf(stderr, "%s\n", err);
            free(discovered);
            return 2;
        }
    }
    free(discovered);

    const char *protocol, *edge_ip_version, *region, *grace, *cacert, *log_dir, *log_level;
    pick_str(cli_protocol, "TUNNEL_PROTOCOL", file.protocol, "auto", &protocol);
    pick_str(cli_edge_ip_version, "TUNNEL_EDGE_IP_VERSION", file.edge_ip_version, "auto",
             &edge_ip_version);
    pick_str(cli_region, "TUNNEL_REGION", file.region, "", &region);
    pick_str(cli_grace, "TUNNEL_GRACE_PERIOD", file.grace_period, "30s", &grace);
    pick_str(cli_cacert, "TUNNEL_CACERT", NULL, NULL, &cacert);
    pick_str(cli_log_dir, "TUNNEL_LOGDIRECTORY", NULL, NULL, &log_dir);
    pick_str(cli_log_level, "TUNNEL_LOGLEVEL", NULL, "info", &log_level);
    if (!valid_protocol(protocol)) {
        fprintf(stderr, "invalid --protocol %s (auto|quic|http2)\n", protocol);
        file_config_clear(&file);
        return 2;
    }
    if (strcmp(protocol, "auto") && strcmp(protocol, "quic") && strcmp(protocol, "http2"))
        protocol = "http2"; /* h2/h2mux aliases */
    if (strcmp(edge_ip_version, "auto") && strcmp(edge_ip_version, "4") &&
        strcmp(edge_ip_version, "6") && strcmp(edge_ip_version, "ipv4") &&
        strcmp(edge_ip_version, "ipv6") && *edge_ip_version) {
        fprintf(stderr, "invalid --edge-ip-version %s\n", edge_ip_version);
        file_config_clear(&file);
        return 2;
    }
    long long grace_ms;
    if (parse_go_duration(grace, &grace_ms) != 0) {
        fprintf(stderr, "invalid --grace-period %s\n", grace);
        file_config_clear(&file);
        return 2;
    }
    unsigned ha = 4;
    if (cli_ha) ha = (unsigned)cli_ha;
    else {
        const char *env_ha = getenv("TUNNEL_HA_CONNECTIONS");
        if (env_ha && *env_ha) ha = (unsigned)strtoul(env_ha, NULL, 10);
        else if (file.ha_connections > 0) ha = (unsigned)file.ha_connections;
        if (ha < 1 || ha > 16) { fprintf(stderr, "invalid ha-connections\n"); file_config_clear(&file); return 2; }
    }
    if (!edges_len) {
        const char *env_edge = getenv("TUNNEL_EDGE");
        const char *src = env_edge && *env_edge ? env_edge : file.edges;
        snprintf(edges, sizeof(edges), "%s", src ? src : "");
    }

    if (log_init(log_dir, log_level) != 0) {
        fprintf(stderr, "invalid logging configuration\n");
        file_config_clear(&file);
        return 2;
    }

    /* Credentials: --token > --token-file > --credentials-file > config file. */
    tunnel_token_t token;
    int have_token = 0;
    const char *token_s = cli_token;
    if (!token_s || !*token_s) token_s = getenv("TUNNEL_TOKEN");
    if (token_s && *token_s) {
        if (credentials_parse_token(token_s, &token) != 0) {
            LOG_ERROR("failed to parse tunnel token");
            goto fail;
        }
        have_token = 1;
    }
    if (!have_token) {
        const char *token_file = cli_token_file;
        if (!token_file || !*token_file) token_file = getenv("TUNNEL_TOKEN_FILE");
        if (token_file && *token_file) {
            FILE *f = fopen(token_file, "rb");
            char buf[4096];
            size_t n = f ? fread(buf, 1, sizeof(buf) - 1, f) : 0;
            if (f) fclose(f);
            buf[n] = 0;
            if (!f || credentials_parse_token(buf, &token) != 0) {
                LOG_ERROR("failed to read tunnel token file %s", token_file);
                goto fail;
            }
            have_token = 1;
        }
    }
    if (!have_token) {
        const char *cred_file = cli_cred_file;
        if (!cred_file || !*cred_file) cred_file = getenv("TUNNEL_CRED_FILE");
        if (!cred_file || !*cred_file) cred_file = file.credentials_file;
        if (cred_file && *cred_file) {
            char expanded[1024];
            if (cred_file[0] == '~' && cred_file[1] == '/' && getenv("HOME"))
                snprintf(expanded, sizeof(expanded), "%s%s", getenv("HOME"), cred_file + 1);
            else
                snprintf(expanded, sizeof(expanded), "%s", cred_file);
            if (credentials_load_file(expanded, &token) != 0) {
                LOG_ERROR("failed to load credentials file %s", expanded);
                goto fail;
            }
            have_token = 1;
        }
    }
    if (!have_token) {
        LOG_ERROR("no tunnel credentials: provide --token, --token-file or --credentials-file");
        goto fail;
    }

    tunnel_options_t options = {
        .ha_connections = ha,
        .websockify_path = cli_websockify,
        .vless_path = cli_vless,
        .cacert = cacert,
        .edge = edges[0] ? edges : NULL,
        .protocol = protocol,
        .region = region && *region ? region : NULL,
        .edge_ip_version = edge_ip_version,
        .grace_period_ms = (int)grace_ms,
    };
    LOG_INFO("starting tunnel protocol=%s ha_connections=%u grace_period_ms=%lld%s",
             protocol, ha, grace_ms, file.has_ingress ? " (local ingress)" : "");
    int result = run_edge_h2(&token, &options, file.has_ingress ? &file.ingress : NULL);
    memset(&token, 0, sizeof(token));
    file_config_clear(&file);
    log_close();
    return result;
fail:
    file_config_clear(&file);
    log_close();
    return 2;
}