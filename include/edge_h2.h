#pragma once

#include "common.h"

typedef struct {
    const char *websockify_path;
    const char *vless_path;
    const char *edge;
    unsigned ha_connections;
} tunnel_options_t;

int run_edge_h2(const tunnel_token_t *token, const tunnel_options_t *options);
