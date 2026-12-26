/* Exercise the production receive callback over a real nghttp2 client/server
 * pair. One stream's origin queue is full; another stream must still send DATA
 * over the same connection after the first exhausts its initial window. */
#include "../src/edge_h2.c"
#include <assert.h>

static int peer_fd;

static int test_headers(nghttp2_session *session, const nghttp2_frame *frame, void *arg) {
    (void)session;
    h2_ctx_t *ctx = arg;
    if (frame->hd.type != NGHTTP2_HEADERS) return 0;
    stream_t *s = add_stream(ctx, frame->hd.stream_id);
    assert(s);
    s->kind = STREAM_HTTP;
    s->origin_fd = dup(peer_fd);
    s->origin.fd = s->origin_fd;
    assert(s->origin_fd >= 0);
    if (s->id == 1) {
        uint8_t *data = calloc(1, STREAM_QUEUE_LOW);
        assert(data);
        assert(queue_append(&s->to_origin, data, STREAM_QUEUE_LOW, 0) == 0);
        free(data);
    }
    return 0;
}

static ssize_t client_data(nghttp2_session *session, int32_t id, uint8_t *buf,
                           size_t len, uint32_t *flags, nghttp2_data_source *source, void *arg) {
    (void)session; (void)id; (void)arg;
    size_t *remaining = source->ptr;
    if (len > *remaining) len = *remaining;
    memset(buf, 'x', len);
    *remaining -= len;
    if (!*remaining) *flags |= NGHTTP2_DATA_FLAG_EOF;
    return (ssize_t)len;
}

static void exchange(nghttp2_session *client, nghttp2_session *server) {
    for (unsigned round = 0; round < 1000; round++) {
        int progress = 0;
        const uint8_t *data;
        ssize_t n;
        while ((n = nghttp2_session_mem_send(client, &data)) > 0) {
            assert(nghttp2_session_mem_recv(server, data, (size_t)n) == n);
            progress = 1;
        }
        assert(n == 0);
        while ((n = nghttp2_session_mem_send(server, &data)) > 0) {
            assert(nghttp2_session_mem_recv(client, data, (size_t)n) == n);
            progress = 1;
        }
        assert(n == 0);
        if (!progress) return;
    }
    assert(!"HTTP/2 exchange did not quiesce");
}

int main(void) {
    int pair[2];
    assert(socketpair(AF_UNIX, SOCK_STREAM, 0, pair) == 0);
    peer_fd = pair[0];
    h2_ctx_t ctx;
    memset(&ctx, 0, sizeof(ctx));
    nghttp2_session_callbacks *callbacks;
    assert(nghttp2_session_callbacks_new(&callbacks) == 0);
    nghttp2_session_callbacks_set_on_frame_recv_callback(callbacks, test_headers);
    nghttp2_session_callbacks_set_on_data_chunk_recv_callback(callbacks, on_data_chunk_recv_cb);
    nghttp2_option *option;
    assert(nghttp2_option_new(&option) == 0);
    nghttp2_option_set_no_auto_window_update(option, 1);
    assert(nghttp2_session_server_new2(&ctx.session, callbacks, &ctx, option) == 0);
    nghttp2_session_callbacks_del(callbacks);
    nghttp2_option_del(option);
    nghttp2_settings_entry setting = {NGHTTP2_SETTINGS_INITIAL_WINDOW_SIZE, 256 * 1024};
    assert(nghttp2_submit_settings(ctx.session, NGHTTP2_FLAG_NONE, &setting, 1) == 0);
    nghttp2_session *client;
    assert(nghttp2_session_callbacks_new(&callbacks) == 0);
    assert(nghttp2_session_client_new(&client, callbacks, NULL) == 0);
    nghttp2_session_callbacks_del(callbacks);
    assert(nghttp2_submit_settings(client, NGHTTP2_FLAG_NONE, NULL, 0) == 0);
    nghttp2_nv headers[] = {nv_lit(":method", "POST"), nv_lit(":scheme", "http"),
                            nv_lit(":authority", "fixture"), nv_lit(":path", "/")};
    size_t blocked = 256 * 1024;
    nghttp2_data_provider provider = {.source.ptr = &blocked, .read_callback = client_data};
    assert(nghttp2_submit_request(client, NULL, headers, 4, &provider, NULL) == 1);
    exchange(client, ctx.session);
    size_t healthy = 1024;
    provider.source.ptr = &healthy;
    assert(nghttp2_submit_request(client, NULL, headers, 4, &provider, NULL) == 3);
    exchange(client, ctx.session);
    stream_t *s = find_stream(&ctx, 3);
    assert(s && s->to_origin.bytes == 1024);
    assert(healthy == 0);
    assert(find_stream(&ctx, 1)->to_origin.bytes >= STREAM_QUEUE_LOW);
    /* Congested TLS must still admit a new origin response into the fair
     * scheduler; otherwise a prefilled large flow can starve it forever. */
    ctx.tls_out.bytes = TLS_QUEUE_LOW;
    ctx.ssl_write_want = POLLOUT;
    assert(origin_read_capacity(&ctx, s, STREAM_QUEUE_GLOBAL_HIGH) == BUF_SIZE);
    ctx.tls_out.bytes = 0;
    ctx.ssl_write_want = 0;
    /* recv() must leave enough room for the WebSocket frame header. */
    s->kind = STREAM_VLESS;
    s->vless.cmd = 1;
    uint8_t *buffer = calloc(1, STREAM_QUEUE_LOW);
    assert(buffer);
    assert(queue_append(&s->to_edge, buffer, STREAM_EDGE_QUEUE_HIGH - 32, 0) == 0);
    assert(send(pair[1], buffer, BUF_SIZE, 0) == BUF_SIZE);
    struct pollfd pfd = {.fd = s->origin_fd, .events = POLLIN, .revents = POLLIN};
    stream_t *stream = s;
    pump_origins(&ctx, &pfd, &stream, 0, 1);
    assert(s->origin_fd >= 0 && !s->reset_pending);
    assert(s->to_edge.bytes <= STREAM_EDGE_QUEUE_HIGH);
    assert(recv(pair[0], buffer, 1, MSG_PEEK | MSG_DONTWAIT) == 1);
    /* Many blocked origins must not cause unbounded receive buffering. */
    assert(queue_append(&s->to_origin, buffer, STREAM_QUEUE_LOW, 0) == 0);
    enforce_edge_budget(&ctx);
    assert(find_stream(&ctx, 1)->reset_pending && !s->reset_pending);
    /* Likewise, many blocked downloads shed queued flows under aggregate
     * pressure instead of disabling reads for every healthy flow. */
    for (int id = 5; id < 85; id += 2) {
        stream_t *blocked_stream = add_stream(&ctx, id);
        assert(blocked_stream);
        assert(queue_append(&blocked_stream->to_edge, buffer, STREAM_EDGE_QUEUE_HIGH, 0) == 0);
    }
    enforce_edge_budget(&ctx);
    assert(total_edge_queue_bytes(&ctx) < STREAM_QUEUE_GLOBAL_HIGH);
    assert(!s->reset_pending);
    free(buffer);
    nghttp2_session_del(client);
    nghttp2_session_del(ctx.session);
    clear_streams(&ctx);
    close(pair[0]); close(pair[1]);
    puts("HTTP/2 flow isolation, recv framing allowance, bounded queues: PASS");
    return 0;
}
