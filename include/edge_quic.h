#pragma once

#include "common.h"
#include "edge_h2.h"
#include "net.h"
#include "origin.h"
#include "transport.h"

#include <pthread.h>
#include <signal.h>
#include <stdatomic.h>

/* QUIC transport entry: spawns ha_connections worker threads, each running
 * one ngtcp2 connection. Workers exit on shutdown, fatal error, or auto
 * fallback to HTTP/2 (signalled via fatal_error=2 when the last worker
 * leaves). Returns 0 on clean shutdown. */
int run_edge_quic(const tunnel_token_t *token, const tunnel_options_t *options,
                  ingress_config_t *config, pthread_mutex_t *config_lock,
                  origin_runtime_t *origins, transport_selector_t *selector,
                  pthread_mutex_t *selector_lock, const edge_addr_t *edges,
                  unsigned *edge_in_use, size_t edge_count, const uint8_t client_id[16],
                  atomic_uint *network_generation, atomic_int *fatal_error,
                  volatile sig_atomic_t *shutdown, atomic_int *quic_active);