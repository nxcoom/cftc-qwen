/* QUIC data-stream codec (ConnectRequest/ConnectResponse) and the RPC server
 * role for edge-initiated configuration pushes. Wire layouts follow the
 * capnp schemas in cf-tunnel/schema and the standard capnp RPC protocol,
 * matching the hand-encoded registration messages in control_stream.c. */
#include "quic_rpc.h"
#include "capnp_minimal.h"
#include "log.h"
#include "util.h"

#include <stdio.h>
#include <stdlib.h>
#include <string.h>

/* --- ConnectRequest --------------------------------------------------------- */

void quic_connect_request_free(quic_connect_request_t *req) {
    free(req->metadata);
    req->metadata = NULL;
    req->count = 0;
}

const char *quic_metadata_get(const quic_connect_request_t *req, const char *key) {
    for (size_t i = 0; i < req->count; i++)
        if (!strcmp(req->metadata[i].key, key)) return req->metadata[i].value;
    return NULL;
}

int quic_connect_request_decode(const uint8_t *data, size_t len, quic_connect_request_t *out) {
    memset(out, 0, sizeof(*out));
    capnp_reader_t r;
    if (capnp_read_message(data, len, &r) != 0) return -1;
    size_t root;
    uint16_t dw, pc;
    if (capnp_read_struct_ptr(&r, 0, &root, &dw, &pc) != 0) return -1;
    /* ConnectRequest: dest @0 Text, type @1 UInt16 (data byte 0), metadata @2 */
    size_t dl = 0;
    const char *dest = capnp_read_text(&r, root + dw * 8, &dl);
    if (dest && dl < sizeof(out->dest)) memcpy(out->dest, dest, dl);
    out->type = capnp_read_uint16(&r, root, 0);
    if (out->type > QUIC_CONN_TCP) out->type = QUIC_CONN_HTTP;
    size_t list;
    uint32_t count;
    uint16_t ldw, lpc;
    if (capnp_read_struct_list(&r, root + dw * 8 + 8, &list, &count, &ldw, &lpc) != 0) return -1;
    if (count > 256) return -1;
    if (count) {
        out->metadata = calloc(count, sizeof(*out->metadata));
        if (!out->metadata) return -1;
    }
    out->count = count;
    for (uint32_t i = 0; i < count; i++) {
        size_t elem = capnp_struct_list_elem(list, i, ldw, lpc);
        size_t kl = 0, vl = 0;
        const char *key = capnp_read_text(&r, elem + ldw * 8, &kl);
        const char *val = capnp_read_text(&r, elem + ldw * 8 + 8, &vl);
        if (key && kl < sizeof(out->metadata[i].key))
            memcpy(out->metadata[i].key, key, kl);
        if (val && vl < sizeof(out->metadata[i].value))
            memcpy(out->metadata[i].value, val, vl);
    }
    return 0;
}

size_t quic_connect_response_encode(const char *error, const quic_metadata_t *metadata,
                                    size_t count, uint8_t *out, size_t out_cap) {
    uint8_t work[65536];
    capnp_builder_t b;
    capnp_builder_init(&b, work, sizeof(work));
    int rp = capnp_alloc(&b, 1);
    int root = capnp_alloc(&b, 2); /* 0 data words, 2 pointers */
    if (rp < 0 || root < 0) return 0;
    capnp_write_struct_ptr(b.buf, (size_t)rp, (size_t)root, 0, 2);
    if (capnp_write_text(&b, (size_t)root, error ? error : "") != 0) return 0;
    if (count) {
        /* INLINE_COMPOSITE list: pointer carries the WORD count; the tag word
         * carries the element count in its offset field (capnp spec). */
        int list = capnp_alloc(&b, 1 + count * 2);
        if (list < 0) return 0;
        capnp_write_struct_ptr(b.buf, (size_t)list, (size_t)list + 8 + (size_t)count * 8, 0, 2);
        capnp_write_list_ptr(b.buf, (size_t)root + 8, (size_t)list, 7, (uint32_t)(count * 2));
        for (size_t i = 0; i < count; i++) {
            size_t elem = (size_t)list + 8 + i * 16;
            if (capnp_write_text(&b, elem, metadata[i].key) != 0) return 0;
            if (capnp_write_text(&b, elem + 8, metadata[i].value) != 0) return 0;
        }
    }
    return capnp_finalize(&b, out, out_cap);
}

/* --- RPC server ------------------------------------------------------------- */

void quic_rpc_server_init(quic_rpc_server_t *rpc) { memset(rpc, 0, sizeof(*rpc)); }

void quic_rpc_server_free(quic_rpc_server_t *rpc) {
    free(rpc->in);
    free(rpc->config_json);
    memset(rpc, 0, sizeof(*rpc));
}

static void w32(uint8_t *p, uint32_t v) { capnp_write_uint32(p, 0, v); }

/* Bootstrap reply: Return{answerId, which=results}, Payload{content=
 * anyPointer{interface{capabilityId=0}}}. The edge resolves this capability
 * as its liveness probe; without it the tunnel shows offline. */
size_t quic_rpc_bootstrap_reply(uint32_t answer_id, uint8_t *out, size_t out_cap) {
    uint8_t work[512];
    capnp_builder_t b;
    capnp_builder_init(&b, work, sizeof(work));
    int rp = capnp_alloc(&b, 1);
    int msg = capnp_alloc(&b, 2);   /* Message: 1 data word (which) + 1 ptr */
    int ret = capnp_alloc(&b, 2);   /* Return: 1 data word (answerId+which) + 1 ptr */
    if (rp < 0 || msg < 0 || ret < 0) return 0;
    capnp_write_struct_ptr(b.buf, (size_t)rp, (size_t)msg, 1, 1);
    capnp_write_uint16(b.buf, (size_t)msg, 3); /* Message.which = return */
    capnp_write_struct_ptr(b.buf, (size_t)msg + 8, (size_t)ret, 1, 1);
    w32(b.buf + ret, answer_id);
    capnp_write_uint16(b.buf, (size_t)ret + 6, 0); /* Return.which = results */
    int payload = capnp_alloc(&b, 1);
    int content = capnp_alloc(&b, 1);
    if (payload < 0 || content < 0) return 0;
    capnp_write_struct_ptr(b.buf, (size_t)ret + 8, (size_t)payload, 0, 1);
    capnp_write_struct_ptr(b.buf, (size_t)payload, (size_t)content, 1, 0);
    /* CapDescriptor: which=senderHosted(0) @0, senderHosted @1 UInt32 */
    capnp_write_uint16(b.buf, (size_t)content + 4, 0);
    capnp_write_uint32(b.buf, (size_t)content, 0);
    return capnp_finalize(&b, out, out_cap);
}

size_t quic_rpc_config_reply(quic_rpc_server_t *rpc, int32_t latest_version, const char *err,
                             uint8_t *out, size_t out_cap) {
    uint8_t work[2048];
    capnp_builder_t b;
    capnp_builder_init(&b, work, sizeof(work));
    int rp = capnp_alloc(&b, 1);
    int msg = capnp_alloc(&b, 2);   /* Message: 1 data word (which) + 1 ptr */
    int ret = capnp_alloc(&b, 2);   /* Return: 1 data word (answerId+which) + 1 ptr */
    if (rp < 0 || msg < 0 || ret < 0) return 0;
    capnp_write_struct_ptr(b.buf, (size_t)rp, (size_t)msg, 1, 1);
    capnp_write_uint16(b.buf, (size_t)msg, 3); /* Message.which = return */
    capnp_write_struct_ptr(b.buf, (size_t)msg + 8, (size_t)ret, 1, 1);
    w32(b.buf + ret, rpc->config_answer_id);
    capnp_write_uint16(b.buf, (size_t)ret + 6, 0); /* Return.which = results */
    int payload = capnp_alloc(&b, 1);
    int results = capnp_alloc(&b, 2); /* UpdateConfigurationResponse: 1 data, 1 ptr */
    if (payload < 0 || results < 0) return 0;
    capnp_write_struct_ptr(b.buf, (size_t)ret + 8, (size_t)payload, 0, 1);
    capnp_write_struct_ptr(b.buf, (size_t)payload, (size_t)results, 1, 1);
    capnp_write_int32(b.buf, (size_t)results, latest_version);
    if (capnp_write_text(&b, (size_t)results + 8, err ? err : "") != 0) return 0;
    return capnp_finalize(&b, out, out_cap);
}

/* Exception return for refused RPCs (UDP sessions): Return.which=exception(1),
 * Exception{reason Text, type enum}. */
static size_t encode_exception(uint32_t answer_id, const char *reason, uint8_t *out,
                               size_t out_cap) {
    uint8_t work[1024];
    capnp_builder_t b;
    capnp_builder_init(&b, work, sizeof(work));
    int rp = capnp_alloc(&b, 1);
    int msg = capnp_alloc(&b, 2);
    int ret = capnp_alloc(&b, 2);
    if (rp < 0 || msg < 0 || ret < 0) return 0;
    capnp_write_struct_ptr(b.buf, (size_t)rp, (size_t)msg, 1, 1);
    capnp_write_uint16(b.buf, (size_t)msg, 3); /* Message.which = return */
    capnp_write_struct_ptr(b.buf, (size_t)msg + 8, (size_t)ret, 1, 1);
    w32(b.buf + ret, answer_id);
    capnp_write_uint16(b.buf, (size_t)ret + 6, 1); /* Return.which = exception */
    int exc = capnp_alloc(&b, 1);
    if (exc < 0) return 0;
    capnp_write_struct_ptr(b.buf, (size_t)ret + 8, (size_t)exc, 1, 1);
    capnp_write_uint16(b.buf, (size_t)exc + 4, 0); /* type = failed */
    if (capnp_write_text(&b, (size_t)exc + 8, reason) != 0) return 0;
    return capnp_finalize(&b, out, out_cap);
}

static int handle_message(quic_rpc_server_t *rpc, const uint8_t *msg, size_t msg_len,
                          uint8_t *out_buf, size_t out_cap, size_t *out_len,
                          int *config_ready) {
    capnp_reader_t r;
    if (capnp_read_message(msg, msg_len, &r) != 0) return -1;
    size_t root;
    uint16_t dw, pc;
    if (capnp_read_struct_ptr(&r, 0, &root, &dw, &pc) != 0) return -1;
    uint16_t which = capnp_read_uint16(&r, root, 0);
    if (which == 8) {
        /* Bootstrap: deprecatedObjectId pointer is ignored; answer with our
         * CloudflaredServer capability. */
        uint32_t answer_id = capnp_read_uint32(&r, root, 0);
        size_t n = quic_rpc_bootstrap_reply(answer_id, out_buf + *out_len, out_cap - *out_len);
        if (!n) return -1;
        *out_len += n;
        rpc->saw_bootstrap = 1;
        return 0;
    }
    if (which == 2) {
        /* Call{answerId @0, target @1 ptr, interfaceId @2 u64, methodId @3 u16,
         *      params @1 ptr, ...} */
        size_t call;
        uint16_t cdw, cpc;
        if (capnp_read_struct_ptr(&r, root + dw * 8, &call, &cdw, &cpc) != 0) return -1;
        uint32_t answer_id = capnp_read_uint32(&r, call, 0);
        uint64_t iid = 0;
        for (int i = 0; i < 8; i++) iid |= (uint64_t)r.seg[call + 8 + i] << (i * 8);
        uint16_t method = capnp_read_uint16(&r, call, 16);
        size_t call_ptrs = call + cdw * 8;
        /* params is pointer slot 1 (after target) */
        size_t payload, params;
        uint16_t pdw, ppc, sdw, spc;
        if (capnp_read_struct_ptr(&r, call_ptrs + 8, &payload, &pdw, &ppc) != 0) return -1;
        if (capnp_read_struct_ptr(&r, payload, &params, &sdw, &spc) != 0) return -1;
        if (iid == 0xb48edfbdaa25db04ULL && method == 0) {
            /* ConfigurationManager.updateConfiguration(version Int32, config Data) */
            rpc->config_answer_id = answer_id;
            rpc->config_call_seen = 1;
            rpc->config_version = capnp_read_int32(&r, params, 0);
            size_t jl = 0;
            const uint8_t *json = capnp_read_data(&r, params + sdw * 8, &jl);
            free(rpc->config_json);
            rpc->config_json = NULL;
            rpc->config_json_len = 0;
            rpc->config_json_cap = 0;
            if (json && jl) {
                if (buffer_append(&rpc->config_json, &rpc->config_json_len,
                                  &rpc->config_json_cap, 4 * 1024 * 1024, json, jl) != 0)
                    return -1;
            }
            *config_ready = 1;
            return 0;
        }
        if (iid == 0x839445a59fb01686ULL) {
            /* SessionManager: UDP is deliberately unsupported. */
            if (method == 0) {
                size_t n = encode_exception(answer_id, "UDP sessions are not supported",
                                            out_buf + *out_len, out_cap - *out_len);
                if (!n) return -1;
                *out_len += n;
            } else {
                /* unregisterUdpSession -> void results */
                uint8_t work[256];
                capnp_builder_t b;
                capnp_builder_init(&b, work, sizeof(work));
                int rp = capnp_alloc(&b, 1);
                int msg = capnp_alloc(&b, 2);
                int ret = capnp_alloc(&b, 2);
                if (rp < 0 || msg < 0 || ret < 0) return -1;
                capnp_write_struct_ptr(b.buf, (size_t)rp, (size_t)msg, 1, 1);
                capnp_write_uint16(b.buf, (size_t)msg, 3); /* Message.which = return */
                capnp_write_struct_ptr(b.buf, (size_t)msg + 8, (size_t)ret, 1, 1);
                capnp_write_uint32(b.buf, (size_t)ret, answer_id);
                capnp_write_uint16(b.buf, (size_t)ret + 6, 0); /* Return.which = results */
                int payload = capnp_alloc(&b, 1);
                int content = capnp_alloc(&b, 1);
                if (payload < 0 || content < 0) return -1;
                capnp_write_struct_ptr(b.buf, (size_t)ret + 8, (size_t)payload, 0, 1);
                capnp_write_struct_ptr(b.buf, (size_t)payload, (size_t)content, 0, 0);
                size_t n = capnp_finalize(&b, out_buf + *out_len, out_cap - *out_len);
                if (!n) return -1;
                *out_len += n;
            }
            return 0;
        }
        LOG_DEBUG("quic rpc: unknown interface %016llx method %u",
                  (unsigned long long)iid, method);
        size_t n = encode_exception(answer_id, "unsupported RPC", out_buf + *out_len,
                                    out_cap - *out_len);
        if (!n) return -1;
        *out_len += n;
        return 0;
    }
    if (which == 3) {
        /* Finish: nothing to release in this minimal server. */
        return 0;
    }
    /* Resolve/Release/Disembargo/etc: not needed for the edge's push flow. */
    return 0;
}

ssize_t quic_rpc_server_feed(quic_rpc_server_t *rpc, const uint8_t *data, size_t len,
                             uint8_t *out_buf, size_t out_cap, size_t *out_len,
                             int *config_ready) {
    *config_ready = 0;
    if (buffer_append(&rpc->in, &rpc->in_len, &rpc->in_cap, 8 * 1024 * 1024, data, len) != 0)
        return -1;
    size_t pos = 0;
    while (pos < rpc->in_len) {
        size_t msg = capnp_wire_message_size(rpc->in + pos, rpc->in_len - pos);
        if (!msg) break;
        if (handle_message(rpc, rpc->in + pos, msg, out_buf, out_cap, out_len,
                           config_ready) != 0)
            return -1;
        pos += msg;
    }
    if (pos) {
        memmove(rpc->in, rpc->in + pos, rpc->in_len - pos);
        rpc->in_len -= pos;
    }
    return (ssize_t)*out_len;
}