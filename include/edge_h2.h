#pragma once

#include "common.h"

typedef struct {
    const char *websockify_path;
    const char *vless_path;
    const char *edge;           /* comma-separated HOST:PORT overrides */
    const char *cacert;
    const char *protocol;       /* auto | quic | http2 */
    const char *region;
    const char *edge_ip_version; /* auto | 4 | 6 */
    unsigned ha_connections;
    int grace_period_ms;
} tunnel_options_t;

int run_edge_h2(const tunnel_token_t *token, const tunnel_options_t *options,
                const ingress_config_t *initial_config);
