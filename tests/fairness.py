#!/usr/bin/env python3
"""Mixed HTTP/WS/VLESS scheduling under a 32 KiB/s HTTP/2 connection window.

Only stdlib is required. Optional --remote runs an already uploaded binary over
SSH, using the same TLS fake edge and real origin sockets on the host LAN.
"""
import argparse
import asyncio
import json
from pathlib import Path
import socket
import ssl
import struct
import subprocess
import tempfile
import time

from runtime import Edge, Process, frame, headers, websocket
from traffic import origin

QUANTUM = 4096
RATE = 32768
HTTP, WS, VLESS = 7, 9, 11


class LimitedEdge(Edge):
    def __init__(self, context, origin_port, transport="window"):
        super().__init__(context, origin_port)
        self.transport = transport
        self.counts = {HTTP: 0, WS: 0, VLESS: 0}
        self.blocked = set()
        self.held = {}
        self.ping_acks = 0
        self.probe_body = bytearray()
        self.probe_done = asyncio.Event()

    async def on_frame(self, peer, kind, flags, stream, data):
        if kind == 6 and flags & 1 and data == b'fairtest':
            self.ping_acks += 1
        if kind == 0 and stream == 13:
            self.probe_body.extend(data)
            if flags & 1:
                self.probe_done.set()
            return True
        if kind == 0 and stream in self.counts:
            if self.transport == "tcp":
                peer.writer.write(frame(8, 0, 0, struct.pack("!I", len(data))))
            self.counts[stream] += len(data)
            if stream in self.blocked:
                self.held[stream] = self.held.get(stream, 0) + len(data)
            else:
                peer.writer.write(frame(8, 0, stream, struct.pack('!I', len(data))))
            await peer.writer.drain()
            return True
        return False

    async def credit_clock(self, peer):
        while True:
            await asyncio.sleep(QUANTUM / RATE)
            peer.writer.write(frame(8, 0, 0, struct.pack('!I', QUANTUM)))
            await peer.writer.drain()

    async def sample(self, seconds, streams):
        before = dict(self.counts)
        start = time.monotonic()
        await asyncio.sleep(seconds)
        elapsed = time.monotonic() - start
        delta = {str(s): self.counts[s] - before[s] for s in streams}
        values = list(delta.values())
        # One quantum of RR skew plus a few TLS/event-loop boundary quanta.
        assert min(values) > 0 and max(values) - min(values) <= 3 * QUANTUM, delta
        return {'bytes': delta, 'elapsed_s': round(elapsed, 3),
                'KiB_per_s': {s: round(n / elapsed / 1024, 2) for s, n in delta.items()}}


class RemoteProcess:
    def __init__(self, remote, binary, directory, edge, extra_args=()):
        import base64
        import shlex
        token = base64.b64encode(json.dumps({'a': 'test', 't': '00000000-0000-0000-0000-000000000000',
                    's': base64.b64encode(b'test-secret-0123456789abcdef0123').decode()}).encode()).decode()
        self.log = Path(directory) / 'fairness-remote.log'
        self.file = self.log.open('w')
        # Ship the fixture CA to the remote host so verification stays on.
        remote_args = []
        args = list(extra_args)
        for i, a in enumerate(args):
            if a == '--cacert':
                subprocess.run(['scp', '-o', 'BatchMode=yes', args[i + 1],
                                f'{remote}:/tmp/cfd-fairness-ca.pem'], check=True,
                               stdout=subprocess.DEVNULL)
                remote_args += ['--cacert', '/tmp/cfd-fairness-ca.pem']
        command = 'export TUNNEL_TOKEN=' + shlex.quote(token) + '; exec ' + shlex.join([binary, 'tunnel',
                '--protocol', 'http2', 'run', '--edge', edge, '--ha-connections', '1',
                '--vless', 'vless', '--websockify', 'tcp', '--loglevel', 'debug', *remote_args])
        self.child = subprocess.Popen(['ssh', '-o', 'BatchMode=yes', remote,
                'echo $$ >/tmp/cfd-fairness.pid; ' + command],
                stdout=self.file, stderr=self.file)
        self.remote = remote
    text = Process.text
    until = Process.until

    async def stop(self):
        await asyncio.to_thread(subprocess.run, ['ssh', '-o', 'BatchMode=yes', self.remote,
                'kill -TERM $(cat /tmp/cfd-fairness.pid); rm -f /tmp/cfd-fairness.pid'],
                check=True, stdout=subprocess.DEVNULL)
        await asyncio.wait_for(asyncio.to_thread(self.child.wait), 10)
        self.file.close()
        assert self.child.returncode == 0, self.text()[-8000:]


async def suite(args, directory, context):
    host = args.bind
    server = await asyncio.start_server(origin, host, 0)
    port = server.sockets[0].getsockname()[1]
    edge = LimitedEdge(context, port, args.transport)
    edge.server = await asyncio.start_server(edge.accept, host, 0, ssl=context)
    edge.port = edge.server.sockets[0].getsockname()[1]
    proxy = None
    proxy_tasks = set()
    endpoint = f'{host}:{edge.port}'
    if args.transport == 'tcp':
        # Shape encrypted TCP bytes before TLS decoding. Delaying the TLS
        # application's reads instead would measure SSLProtocol buffering and
        # stall PING parsing, rather than emulate a bandwidth-limited link.
        async def forward(reader, writer, limited):
            while data := await reader.read(4096):
                if limited:
                    await asyncio.sleep(len(data) / RATE)
                writer.write(data)
                await writer.drain()
        async def proxy_peer(reader, writer):
            task = asyncio.current_task()
            proxy_tasks.add(task)
            backend = None
            tasks = []
            try:
                br, backend = await asyncio.open_connection(host, edge.port)
                tasks = [asyncio.create_task(forward(reader, backend, True)),
                         asyncio.create_task(forward(br, writer, False))]
                await asyncio.wait(tasks, return_when=asyncio.FIRST_COMPLETED)
            finally:
                for t in tasks:
                    t.cancel()
                await asyncio.gather(*tasks, return_exceptions=True)
                writer.close()
                if backend:
                    backend.close()
                proxy_tasks.discard(task)
        listener = socket.socket()
        listener.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        listener.setsockopt(socket.SOL_SOCKET, socket.SO_RCVBUF, 32768)
        listener.bind((host, 0))
        listener.listen(16)
        listener.setblocking(False)
        proxy = await asyncio.start_server(proxy_peer, sock=listener, limit=4096)
        endpoint = f'{host}:{proxy.sockets[0].getsockname()[1]}'
    proc = RemoteProcess(args.remote, args.binary, directory, endpoint,
                         extra_args=['--cacert', str(Path(directory) / 'cert.pem')]) if args.remote else \
        Process(str(Path(args.binary).resolve()), directory, 'fairness', endpoint,
                extra_args=['--cacert', str(Path(directory) / 'cert.pem')])
    clock = None
    try:
        await proc.until(lambda s: 'conn=0 registered' in s)
        peer = next(p for p in edge.peers if p.registered)
        await asyncio.wait_for(peer.configured.wait(), 5)
        # HTTP ingress uses loopback in the shared fixture. For remote runs,
        # replace it by a host-LAN route via another remote config update.
        if args.remote:
            config = json.dumps({'version': 2, 'config': {'ingress': [
                {'hostname': 'fixture.invalid', 'service': f'http://{host}:{port}'},
                {'service': 'http_status:404'}]}}).encode()
            peer.writer.write(headers(5, 'update-configuration') + frame(0, 1, 5, config))
            await peer.writer.drain()
            await proc.until(lambda s: 'applied remote config version=2' in s)
        if args.transport == 'tcp':
            # Keep connection credit wide open: this case must exercise TCP
            # backpressure instead of the default 64 KiB connection window.
            peer.writer.write(frame(4, 0, 0, struct.pack('!HI', 4, 16 * 1024 * 1024)))
            peer.writer.write(frame(8, 0, 0, struct.pack('!I', 32 * 1024 * 1024)))
        target = socket.inet_aton(host)
        request = b'GET /bytes/1048576 HTTP/1.1\r\nHost: fixture\r\n\r\n'
        vless = b'\0' + b'\0' * 16 + b'\0\x01' + struct.pack('!H', port) + b'\x01' + target + request
        peer.writer.write(headers(HTTP, '', '/bytes/1048576', end=True))
        peer.writer.write(headers(WS, 'websocket', f'/tcp/{host}/{port}') + frame(0, 0, WS, websocket(request)))
        peer.writer.write(headers(VLESS, 'websocket', '/vless') + frame(0, 0, VLESS, websocket(vless)))
        await peer.writer.drain()
        if args.transport == "window":
            clock = asyncio.create_task(edge.credit_clock(peer))
        await asyncio.sleep(4 if args.transport == "tcp" else 2)
        result = {'transport': args.transport, 'limit_KiB_per_s': RATE / 1024, 'streams': {str(HTTP): 'HTTP', str(WS): 'WebSocket', str(VLESS): 'VLESS'}}
        result['all_active'] = await edge.sample(8 if args.transport == "tcp" else 6, [HTTP, WS, VLESS])
        if args.transport == 'tcp':
            # Introduce a fresh origin only after bulk traffic has saturated
            # TLS. A global origin-read pause used to starve this response.
            probe_start = time.monotonic()
            peer.writer.write(headers(13, '', '/bytes/1024', end=True))
            await peer.writer.drain()
            await asyncio.wait_for(edge.probe_done.wait(), 8)
            assert edge.probe_body == bytes(range(256)) * 4, len(edge.probe_body)
            result['new_small_response_s'] = round(time.monotonic() - probe_start, 3)
        if args.transport == "window":
            # The WebSocket stream stops granting WINDOW_UPDATE. Its initial window must drain
            # first; then the other two should fairly reuse its entire share.
            edge.blocked.add(WS)
            for _ in range(600):
                if edge.held.get(WS, 0) == 65535:
                    break
                await asyncio.sleep(.05)
            assert edge.held.get(WS, 0) == 65535, edge.held
            stopped = edge.counts[WS]
            result['one_blocked'] = await edge.sample(4, [HTTP, VLESS])
            assert edge.counts[WS] == stopped, (edge.counts, stopped)
        # Heartbeats must cross the saturated connection without DATA credit.
        ping_start = time.monotonic()
        peer.writer.write(frame(6, 0, 0, b'fairtest'))
        await peer.writer.drain()
        for _ in range(160 if args.transport == "tcp" else 40):
            if edge.ping_acks:
                break
            await asyncio.sleep(.05)
        assert edge.ping_acks == 1
        result['control_ping_ack'] = True
        result['control_ping_rtt_s'] = round(time.monotonic() - ping_start, 3)
        assert edge.pings > 0
        if args.transport == "window":
            edge.blocked.clear()
            peer.writer.write(frame(8, 0, WS, struct.pack('!I', edge.held[WS])))
            await peer.writer.drain()
            await asyncio.sleep(.5)
            result['resumed'] = await edge.sample(4, [HTTP, WS, VLESS])
        for stream in [HTTP, WS, VLESS]:
            peer.writer.write(frame(3, 0, stream, struct.pack('!I', 8)))
        await peer.writer.drain()
        await proc.until(lambda s: all(f'stream {i} closed by edge' in s for i in [HTTP, WS, VLESS]))
        return result
    finally:
        if clock:
            clock.cancel()
            await asyncio.gather(clock, return_exceptions=True)
        await proc.stop()
        if proxy:
            proxy.close()
            await proxy.wait_closed()
            for task in list(proxy_tasks):
                task.cancel()
            await asyncio.gather(*list(proxy_tasks), return_exceptions=True)
        await edge.close()
        server.close()
        await server.wait_closed()


async def main(args):
    if args.output:
        Path(args.output).unlink(missing_ok=True)
    with tempfile.TemporaryDirectory(prefix='cfd-fairness-') as directory:
        cert, key = Path(directory) / 'cert.pem', Path(directory) / 'key.pem'
        subprocess.run(['openssl', 'req', '-x509', '-newkey', 'rsa:2048', '-nodes', '-days', '1',
                        '-subj', '/CN=h2.cftunnel.com',
                        '-addext', 'subjectAltName=DNS:h2.cftunnel.com,DNS:quic.cftunnel.com,DNS:localhost,IP:127.0.0.1',
                        '-keyout', str(key), '-out', str(cert)],
                       check=True, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
        context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        context.load_cert_chain(cert, key)
        try:
            result = await suite(args, directory, context)
            print(json.dumps(result, indent=2))
            if args.output:
                Path(args.output).write_text(json.dumps(result, indent=2) + '\n')
        except BaseException:
            for path in Path(directory).glob('*.log'):
                print(path.name, path.read_text()[-10000:], flush=True)
            raise


if __name__ == '__main__':
    p = argparse.ArgumentParser()
    p.add_argument('binary')
    p.add_argument('--remote')
    p.add_argument('--bind', default='127.0.0.1')
    p.add_argument('--output')
    p.add_argument('--transport', choices=['window', 'tcp'], default='window')
    asyncio.run(main(p.parse_args()))
