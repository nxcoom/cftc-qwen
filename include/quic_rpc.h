#pragma once

#include "common.h"
#include "config.h"

#include <stddef.h>
#include <stdint.h>
#include <sys/types.h>

/* QUIC stream signatures (upstream tunnelrpc/quic/protocol.go). */
#define QUIC_DATA_SIGNATURE "\x0a\x36\xcd\x12\xa1\x3e"
#define QUIC_RPC_SIGNATURE "\x52\xbb\x82\x5c\xdb\x65"
#define QUIC_SIGNATURE_LEN 6
#define QUIC_DATA_VERSION "01"

/* ConnectRequest / ConnectResponse (quic_metadata_protocol.capnp). */
#define QUIC_CONN_HTTP 0
#define QUIC_CONN_WS 1
#define QUIC_CONN_TCP 2

typedef struct {
    char key[128];
    char value[2048];
} quic_metadata_t;

typedef struct {
    char dest[512];
    int type; /* QUIC_CONN_*; unknown defaults to HTTP like cf-tunnel */
    quic_metadata_t *metadata;
    size_t count;
} quic_connect_request_t;

void quic_connect_request_free(quic_connect_request_t *req);
/* Parse a capnp ConnectRequest message (no preamble). */
int quic_connect_request_decode(const uint8_t *data, size_t len, quic_connect_request_t *out);
const char *quic_metadata_get(const quic_connect_request_t *req, const char *key);

/* Build a capnp ConnectResponse message: error text + metadata list. */
size_t quic_connect_response_encode(const char *error, const quic_metadata_t *metadata,
                                    size_t count, uint8_t *out, size_t out_cap);

/* RPC server role on an RPC-signature stream. Feed incoming capnp messages;
 * responses are appended to `out` (multiple messages may be produced).
 * Returns 0 on success, -1 on malformed input. `applied_version`/`apply_err`
 * receive the outcome of an updateConfiguration call. */
typedef struct {
    uint8_t *in;
    size_t in_len;
    size_t in_cap;
    int saw_bootstrap;
    uint32_t config_answer_id;
    int config_call_seen;
    int32_t config_version;
    uint8_t *config_json;
    size_t config_json_len;
    size_t config_json_cap;
} quic_rpc_server_t;

void quic_rpc_server_init(quic_rpc_server_t *rpc);
void quic_rpc_server_free(quic_rpc_server_t *rpc);
/* Process buffered input; appends response messages to out_buf. Returns the
 * number of bytes appended, or -1 on error. When an updateConfiguration call
 * completes, *config_ready is set and config_version/config_json are valid. */
ssize_t quic_rpc_server_feed(quic_rpc_server_t *rpc, const uint8_t *data, size_t len,
                             uint8_t *out_buf, size_t out_cap, size_t *out_len,
                             int *config_ready);
/* Encode a Bootstrap Return exporting our CloudflaredServer capability
 * (senderHosted cap 0). The edge resolves this on the control stream as its
 * liveness probe; without it the tunnel is marked degraded/offline. */
size_t quic_rpc_bootstrap_reply(uint32_t answer_id, uint8_t *out, size_t out_cap);

/* Encode the updateConfiguration return message after applying the config. */
size_t quic_rpc_config_reply(quic_rpc_server_t *rpc, int32_t latest_version, const char *err,
                             uint8_t *out, size_t out_cap);