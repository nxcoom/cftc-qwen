# cloudflared-mini-c

Linux `cloudflared tunnel run` client in C. QUIC and HTTP/2 transports to the
Cloudflare edge, token or credentials-file authentication, local `config.yml`
ingress rules, and HTTP/HTTPS/TCP/Unix-socket origins — plus VLESS and
websockify extensions for proxy use on routers.

```sh
# dashboard-managed token tunnel (routes pushed from the edge)
./cloudflared-mini tunnel run --token TOKEN

# local ingress rules
./cloudflared-mini tunnel run --token-file token --config config.yml

# credentials file written by `cloudflared tunnel create`
./cloudflared-mini tunnel run --credentials-file ~/.cloudflared/<uuid>.json --config config.yml
```

## What works

| Area | Status |
| --- | --- |
| `--token`, `--token-file`, `--credentials-file` (short `a/s/t` and long keys) | ✅ |
| **QUIC transport** (ngtcp2 + OpenSSL 3.5), ALPN `argotunnel` | ✅ |
| **HTTP/2 transport**, `--protocol auto\|quic\|http2`, automatic fallback | ✅ |
| `registerConnection` / `unregisterConnection` capnp RPC | ✅ |
| Edge-pushed config (`updateConfiguration`) | ✅ |
| Local `ingress:` rules from `--config`, file-level `originRequest` | ✅ |
| Default config discovery (`~/.cloudflared`, `/etc/cloudflared`, …) | ✅ |
| Wildcard `*.example.com`, `hostname: "*"` catch-all, path regex | ✅ |
| HTTP/1.1 proxying (headers, chunked, `Content-Length`, `HEAD`, body) | ✅ |
| **HTTPS origins** (`https://`, `wss://`), `caPool` / `noTLSVerify` / `matchSNItoHost` | ✅ |
| **Unix socket origins** (`unix:`, `unix+tls:`) | ✅ |
| `originRequest` durations (Go strings in YAML, seconds in JSON) | ✅ |
| `tcpKeepAlive`, `disableChunkedEncoding`, keep-alive pool | ✅ |
| `--cacert`, `--edge-ip-version`, `--region`, config-file defaults | ✅ |
| **WebSocket**, including over an `http(s)://` origin | ✅ |
| `http_status:NNN` and `hello_world` services | ✅ |
| Raw TCP proxying (`tcp://`) | ✅ |
| **`ssh://` `rdp://` `smb://`** (TCP over WebSocket, RFC 6455 server side) | ✅ |
| Multiple connections (`--ha-connections`, default 4), address occupancy | ✅ |
| Reconnect with backoff, `EDUPCONN` rotation | ✅ |
| SIGTERM/SIGINT with `--grace-period` for in-flight requests | ✅ |
| **VLESS over WebSocket** (`--vless`, TCP and UDP) | ✅ |
| **websockify** (`--websockify`, `/tcp/HOST/PORT` bridge) | ✅ |
| Byte-fair scheduling, backpressure isolation, bounded queues | ✅ |
| JSON log rotation (`--log-directory`) | ✅ |
| Static musl builds for linux amd64 / arm64 | ✅ |
| Edge TLS verification (system roots + embedded Cloudflare CAs) | ✅ |

## Out of scope

Deliberately not implemented, to keep the surface small:

- **UDP / ICMP** (WARP datagram sessions). `SessionManager` RPCs are refused.
- `originRequest.proxyType: socks`, `bastionMode`, `socks-proxy` services.
- Auth `login` / cert.pem flows, `tunnel create|list|delete|route`.
- Metrics, management service, diagnostics.
- `originRequest.http2Origin` and `originRequest.access` are parsed and warned
  about, not acted on.

## Build

```sh
make                # native static binary
make test           # ASan/UBSan unit + offline fake-edge regression suite
make amd64 arm64    # static musl cross builds (zig cc, auto-downloaded)
make dist           # both cross builds into dist/
```

Dependencies (OpenSSL 3.5, nghttp2, c-ares, libyaml, ngtcp2) are downloaded as
release tarballs and built statically under `.deps/<target>/`. Cross builds
need no system cross toolchain: `make amd64` fetches zig and compiles with
`zig cc -target x86_64-linux-musl`. The OpenWrt MIPS flow still works via
`CROSS_COMPILE=<prefix> OPENSSL_TARGET=linux-mips32`.

Binaries: `dist/cloudflared-mini-linux-{amd64,arm64}` (static, stripped).

Requires: a C compiler, make, curl, perl (for OpenSSL), and Python 3 for tests.
QUIC tests additionally need `pip install aioquic`.

## Usage

```sh
cloudflared-mini tunnel run --token "$TUNNEL_TOKEN"
cloudflared-mini tunnel run --token-file token --config config.yml
cloudflared-mini tunnel run --credentials-file ~/.cloudflared/<uuid>.json --config config.yml
cloudflared-mini tunnel run --token-file token --edge 198.41.192.27:7844 --edge-ip-version 4
cloudflared-mini tunnel run --token-file token --region sin --protocol http2
cloudflared-mini tunnel run --token-file token --grace-period 10s
```

Flags: `--token`, `--token-file`, `--credentials-file`, `--config/-c`,
`--ha-connections`, `--edge` (repeatable), `--edge-ip-version`, `--protocol`,
`--region`, `--grace-period`, `--cacert`, `--loglevel`, `--log-directory`,
`--websockify`, `--vless`.
Env equivalents: `TUNNEL_TOKEN`, `TUNNEL_TOKEN_FILE`, `TUNNEL_CRED_FILE`,
`TUNNEL_CONFIG`, `TUNNEL_HA_CONNECTIONS`, `TUNNEL_EDGE`, `TUNNEL_EDGE_IP_VERSION`,
`TUNNEL_PROTOCOL`, `TUNNEL_REGION`, `TUNNEL_GRACE_PERIOD`, `TUNNEL_CACERT`,
`TUNNEL_LOGLEVEL`, `TUNNEL_LOGDIRECTORY`.

Without `--config` (and without a token), the first existing `config.yml` /
`config.yaml` in `~/.cloudflared`, `~/.cloudflare-warp`, `~/cloudflare-warp`,
`/etc/cloudflared`, `/usr/local/etc/cloudflared` is loaded, as cloudflared does.
CLI flags and env vars win over the file.

Config file:

```yaml
originRequest:
  connectTimeout: 10s
  keepAliveConnections: 16
  keepAliveTimeout: 30s

ingress:
  - hostname: app.example.com
    path: ^/api/v[0-9]+/
    service: http://127.0.0.1:8080
  - hostname: unix.example.com
    service: unix:/run/app/app.sock
  - hostname: secure.example.com
    service: https://127.0.0.1:8443
    originRequest:
      noTLSVerify: true
      matchSNItoHost: true
  - hostname: "*.example.com"
    service: http://127.0.0.1:8001
  - service: tcp://127.0.0.1:22
  - service: http_status:404      # must be last: catch-all is mandatory
```

Rules match in order, first wins. `path` is a regular expression.
`*.example.com` matches subdomains but not the apex. `http://`, `https://`,
`ws://`, `wss://`, `unix:`, `unix+tls:`, `tcp://`, bare `host:port`,
`http_status:NNN` (100–999), `hello_world`, and `ssh://` / `rdp://` / `smb://`
are supported. `tcp://` without a port uses cloudflared's 7864 default.

`ssh://`, `rdp://` and `smb://` are **TCP over WebSocket**: the eyeball
(`cloudflared access tcp`) opens a WebSocket, so the stream carries RFC 6455
frames and the origin gets plain bytes. Default ports: 22 / 3389 / 445.

If no `--config` is given, the client starts with a `503` catch-all and waits
for the edge to push routing (dashboard-managed token tunnels).

## VLESS and websockify extensions

With `--websockify tcp`, WebSocket binary frames at `/tcp/HOST/PORT` are bridged
to the requested TCP endpoint. With `--vless vless`, `/vless` handles VLESS over
WebSocket (TCP and UDP). These paths are checked before forwarding to the HTTP
origin. For SSH over websockify, use `websocat --binary`; text mode corrupts SSH.

```sh
./cloudflared-mini tunnel --log-directory /var/log run \
  --token TOKEN --websockify tcp --vless vless
```

## Connections and recovery

The default is four independently registered connections, sharing a connector
ID and the latest remote ingress configuration. Override the count with
`--ha-connections N` (1–16). The client resolves both global edge regions at
startup and rotates through their addresses on failures. An explicit
`--edge HOST:PORT` overrides discovery, including for local fault testing.

Each connection holds its edge address; another connection is never handed one
that is in use. `EDUPCONN` denies only the current node: the address is given
back, a different one nobody holds is taken, and the retry is immediate.

Initial edge DNS discovery is bounded; if no edge addresses can be resolved,
the process exits with status 1. After discovery succeeds, temporary network
failures are retried inside the process, with jittered waits. Linux link,
address and route notifications wake waiting retries early.

### Protocol selection

`--protocol auto` (the default) starts on QUIC and falls back to HTTP/2 after
three troubles in 30 minutes, or immediately on a dial failure before QUIC ever
registered. A healthy HTTP/2 connection is never torn down to retry QUIC; the
retry waits for a reconnect 30 minutes after fallback. `--protocol quic` and
`--protocol http2` pin the transport.

### Fair sharing and backpressure

Business DATA uses equal byte-based round robin across streams. HA workers
coordinate virtual byte counters weighted by runnable stream count. Connection
receive credit is returned immediately so a stalled origin cannot block other
streams; business stream credit is returned in rotating grants. Each connection
has a bounded queue budget; under aggregate overload the largest queued flows
are reset instead of stopping reads for every origin.

## Tests

```sh
make test           # ASan/UBSan unit tests + offline h2 fake-edge regression
python3 tests/quic_edge.py .build/asan/cloudflared-mini   # QUIC fake edge (aioquic)
```

The offline fake edges need no Cloudflare credentials. `runtime.py` covers HA
registration, EDUPCONN, PING/ACK, blackhole recovery, abrupt disconnects,
startup retries, TCP/TLS deadlines, initial DNS failure, and stream resets.
`fairness.py` checks byte-fair scheduling under congestion. `quic_edge.py`
covers QUIC registration, config push, HTTP GET/POST, and catch-all 404.

For real-edge VLESS tests, configure Xray with WebSocket transport,
`security: none`, path `/vless`, and the ingress hostname as the WebSocket Host.
Expose a local SOCKS inbound, then run `python3 tests/traffic.py --requests 1000
--concurrency 64`.

## Layout

```
src/main.c            CLI, config discovery, credentials precedence
src/config.c          libyaml config, cJSON remote push, credentials, durations
src/route.c           service parsing, wildcard/path matching, validation
src/edge_h2.c         HTTP/2 transport, nghttp2 session, stream lifecycle
src/edge_quic.c       QUIC transport (ngtcp2 + OpenSSL 3.5), poll loop
src/quic_rpc.c        capnp ConnectRequest/Response, RPC server (config push)
src/control_stream.c  capnp registration/unregistration codec
src/capnp_minimal.c   minimal capnp reader/writer
src/origin.c          origin TLS, unix dial, keep-alive pool
src/transport.c       auto protocol selector
src/net.c             c-ares resolver, async dial, netlink watch
src/fair.c            byte-fair scheduler
src/vless.c           VLESS protocol
src/log.c             JSON log rotation
include/cloudflare_ca_pem.h  embedded Cloudflare Origin CAs
third_party/cjson/    vendored cJSON
tests/                unit tests + offline fake edges
```