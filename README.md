# cloudflared-mini-c

Minimal Linux `cloudflared tunnel --protocol http2 run` client in C.

```sh
./cloudflared-mini tunnel --log-directory /var/log --protocol http2 run \
  --token TOKEN --websockify tcp --vless vless
```

Routes come from the Cloudflare-managed tunnel configuration. Supported ingress
services are `http://host:port`, including WebSocket upgrades to an HTTP origin.

With `--websockify tcp`, WebSocket binary frames at `/tcp/HOST/PORT` are bridged
to the requested TCP endpoint. With `--vless vless`, `/vless` handles VLESS over
WebSocket (TCP and UDP). These paths are checked before forwarding to the HTTP
origin. For SSH over websockify, use `websocat --binary`; text mode corrupts SSH.

## Connections and recovery

The default is four independently registered HTTP/2 connections, sharing a
connector ID and the latest remote ingress configuration. Override the count
with `--ha-connections N` (1–16). The client resolves both global edge regions
at startup and rotates through their addresses on failures. An explicit
`--edge HOST:PORT` overrides discovery, including for local fault testing.

Initial edge DNS discovery is bounded; if no edge addresses can be resolved,
the process exits with status 1. TCP dialing has a 15-second deadline, followed
by a separate 15-second TLS handshake deadline. HTTP/2 setup/registration also
has a 15-second deadline. After discovery succeeds, temporary network failures
are retried inside the process, with jittered waits capped at five seconds.
Successful registration resets the retry backoff. Linux link, address and route
notifications wake waiting retries early.

Each connection sends an HTTP/2 PING every five seconds and reconnects if its
matching ACK does not arrive within ten seconds. This deadline includes time
queued for TLS output. TCP keepalive provides additional protection. There is
no public `/status` interception or child process that restarts the executable.
Origin DNS lookups and dialing are asynchronous, so an unreachable origin does
not block edge heartbeats. Reconnecting drops existing proxied sessions; their
clients must reconnect too.

HTTP/2 connection receive credit is returned independently of each stream's
credit, so an origin that stops reading applies backpressure to its own upload.
Downloads pause origin reads before their 256 KiB output queue fills, reserving
space for WebSocket framing. Each HA connection has an 8 MiB queue budget in
each direction; under aggregate overload the largest queued flows are reset
instead of stopping reads for every origin. Streams still share the edge TCP
transport, CPU and bandwidth, so this does not eliminate transport-level
head-of-line blocking or congestion.

TLS certificate verification to Cloudflare edge is currently disabled in this
minimal client.

## Logs and process supervision

Without `--log-directory`, logs go to stderr. With the option, logs still go to
stderr and are also written as JSON lines to `DIR/cloudflared.log`. This follows
the official cloudflared directory logger's defaults: append across restarts,
rotate at 1 MiB, and retain five timestamped backups without compression or an
age limit. Missing directories are created; file setup failures fall back to
stderr. The former `--log-size`, `--log-dir` and alternating a/b files are removed.

`--loglevel debug` includes PING RTTs and periodic stream/socket/queue counters.
The default level is `info`. Options may appear before or after `run`.
`TUNNEL_TOKEN` and `TUNNEL_LOGDIRECTORY` are supported as environment variables.

An external supervisor can handle crashes and fatal startup failures:

```sh
while true; do
    "$CLOUDFLARED" tunnel --log-directory /var/log --protocol http2 \
        run --token "$TOKEN" --websockify tcp --vless vless
    echo "exited, restarting in 10 seconds..."
    sleep 10
done
```

## Build

```sh
make
```

The Makefile downloads and statically builds nghttp2 and c-ares under `.deps/`.
Static builds also build OpenSSL 1.1.1w there. c-ares provides bounded,
asynchronous DNS without resolver worker threads. Cross-compile for OpenWrt
MIPS32 big-endian:

```sh
STAGING_DIR=$HOME/mcp/openwrt/staging_dir \
make CROSS_COMPILE=$HOME/mcp/openwrt/staging_dir/toolchain-mips_mips32_gcc-14.3.0_musl/bin/mips-openwrt-linux-musl- \
  OPENSSL_TARGET=linux-mips32 BIN=cloudflared-mini-linux-mips32-be
```

## Tests

`make test` requires Python 3, the OpenSSL command and host OpenSSL development
headers/libraries. It builds an ASan/UBSan executable and checks malformed
protocol input, log rotation/retention, four HA connections, PING/ACK,
blackhole recovery, abrupt disconnects, startup retries, independent TCP/TLS
deadlines, initial DNS failure, and stream resets with queued DATA providers.
The offline fake edge uses only Python's standard library and no tunnel token.
The flow-control regression also uses an nghttp2 client/server pair to verify
that a full stream receive queue cannot exhaust connection credit for another
stream, and checks framing space and aggregate queue pressure.

For real-edge VLESS tests, start the client above and configure Xray with
WebSocket transport, `security: none`, path `/vless`, address `ifconfig.co:80`,
and the ingress hostname as the WebSocket Host. SNI has no effect with TLS
disabled, though the same hostname can be set in `tlsSettings.serverName`.
Expose a local SOCKS inbound on port 18080, then run:

```sh
python3 tests/traffic.py --serve
# In another shell, on the machine running the SOCKS client:
python3 tests/traffic.py --requests 1000 --concurrency 64
python3 tests/traffic.py --requests 100 --concurrency 16 --bytes 1048576 --upload
python3 tests/traffic.py --requests 200 --concurrency 32 --bytes 1048576 --abort
```

The origin fixture listens on port 18081. When the tunnel runs on another
machine, use `--target-host HOST_IP` for the traffic driver. Payloads and upload
hashes are verified; compare `/proc/PID/fd` and debug resource counters before
and after traffic to check reclamation.

For large-file and stalled-flow isolation tests, keep the same origin fixture
and Xray configuration, and run:

```sh
python3 tests/isolation.py --large-mib 256 --output results.json
```

This measures small-request latency while an origin stops responding, an
origin stops reading an upload, and one or two download clients stop reading.
Paused downloads are resumed and checked in full. The large file is hashed
incrementally with SHA-256. For the strongest isolation check, first run the
tunnel with `--ha-connections 1`, then repeat with the default four connections.
`--probe-port PORT` uses a separate origin process for the small requests.
The default probe deadline is three seconds; `--probe-timeout` changes it.

## Fair sharing under edge congestion

Business DATA uses equal byte-based round robin: each runnable HTTP,
WebSocket or VLESS stream gets up to 4 KiB per turn. Short queue fragments are
combined before accounting. Empty streams and streams without HTTP/2 credit
relinquish their share, and resumed streams rejoin the rotation. The unit of
fairness is a logical stream, rather than a protocol class or a SOCKS listener;
ten VLESS streams therefore receive ten shares alongside one HTTP stream.

HA workers coordinate their virtual byte counters, weighted by the number of
runnable streams on each connection. Idle workers accumulate no credit.
Control frames are flushed before business grants. Congested TLS does not
disable all origin reads: each origin can still fill its bounded queue and
enter the rotation. TLS buffering is bounded,
and edge sockets use TCP_NOTSENT_LOWAT where available or a small SO_SNDBUF
on old kernels, limiting how much previously scheduled data can queue ahead
of new traffic. Nonblocking pipes wake workers without requiring eventfd.
The TLS receive loop drains records until WANT_READ/WANT_WRITE or its per-loop
budget; exhausting that budget schedules another read without waiting for a
new socket event. SSL_pending alone cannot identify all buffered TLS records.

Connection receive credit is returned immediately so a stalled origin cannot
block other streams. Business stream receive credit is returned in rotating
4 KiB grants, with a 32 KiB initial stream window; blocked origins withhold
their own credit. This provides bounded receive-side backpressure. The CF
edge controls incoming DATA scheduling, so these mechanisms cannot guarantee
strictly equal inbound bandwidth, eliminate TCP head-of-line blocking, or
provide a fixed latency guarantee during loss or extreme link congestion.

The deterministic fairness fixture mixes HTTP, WebSocket and VLESS over a
real TLS/TCP connection, limits aggregate DATA to 32 KiB/s, blocks one stream,
resumes it, and checks byte shares plus PING progress:

```sh
python3 tests/fairness.py ./cloudflared-mini
python3 tests/fairness.py ./cloudflared-mini --transport tcp
# After uploading the MIPS executable using nc:
python3 tests/fairness.py /tmp/cloudflared-mini-test-next \
  --remote root@192.168.0.200 --bind 192.168.0.100
```

The default test constrains HTTP/2 connection credit and exercises blocked
streams. TCP mode keeps HTTP/2 windows open and shapes encrypted bytes through
a separate TCP proxy, so it exercises socket backpressure before TLS decoding.
`make test` also checks weighted HA scheduling, idle recovery and independent
send/receive counters under ASan/UBSan.
