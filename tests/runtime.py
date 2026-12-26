#!/usr/bin/env python3
"""Offline HTTP/2 edge, timeout/reconnect and resource regression tests.

No Cloudflare credentials or Python dependencies are needed. Run against an
ASan/UBSan build for leak, use-after-free and double-free checks.
"""
import argparse
import asyncio
import base64
import json
import os
from pathlib import Path
import signal
import socket
import ssl
import struct
import subprocess
import tempfile
import time

from traffic import origin


def frame(kind, flags=0, stream=0, data=b''):
    return len(data).to_bytes(3, 'big') + bytes([kind, flags]) + struct.pack('!I', stream) + data


def hpack_string(value):
    value = value.encode()
    length = len(value)
    if length < 127:
        return bytes([length]) + value
    encoded = bytearray([127])
    length -= 127
    while length >= 128:
        encoded.append((length & 127) | 128)
        length >>= 7
    encoded.append(length)
    return bytes(encoded) + value


def headers(stream, upgrade, path='/', end=False):
    data = b'\x82\x87'  # GET, https
    for name, value in [(':authority', 'fixture.invalid'), (':path', path),
                        ('cf-cloudflared-proxy-connection-upgrade', upgrade),
                        ('sec-websocket-key', 'dGhlIHNhbXBsZSBub25jZQ==')]:
        data += b'\0' + hpack_string(name) + hpack_string(value)
    return frame(1, 4 | int(end), stream, data)


def registration_reply(answer=1, duplicate=False):
    def ptr(dw, pc):
        return (pc << 48) | (dw << 32)
    words = [ptr(1, 1), 3, ptr(1, 1), answer, ptr(0, 1), ptr(0, 1), ptr(1, 1),
             1, ptr(1, 2), 1, 0, 0]
    if duplicate:
        words = [ptr(1, 1), 3, ptr(1, 1), answer, ptr(0, 1), ptr(0, 1), ptr(1, 1),
                 0, ptr(2, 1), 0, 0, (74 << 32) | 1, int.from_bytes(b'EDUPCONN', 'little'), 0]
    return struct.pack('<II', 0, len(words)) + struct.pack('<' + 'Q' * len(words), *words)


def websocket(payload):
    length = len(payload)
    prefix = b'\x82' + (bytes([128 | length]) if length < 126 else b'\xfe' + struct.pack('!H', length))
    return prefix + b'\0\0\0\0' + payload


class Peer:
    def __init__(self, edge, reader, writer):
        self.edge, self.reader, self.writer = edge, reader, writer
        self.registered = False
        self.configured = asyncio.Event()
        self.closed = False

    async def serve(self):
        try:
            self.writer.write(b'PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n' + frame(4) + headers(1, 'control-stream'))
            await self.writer.drain()
            while True:
                header = await self.reader.readexactly(9)
                length = int.from_bytes(header[:3], 'big')
                kind, flags = header[3:5]
                stream = int.from_bytes(header[5:], 'big') & 0x7fffffff
                payload = await self.reader.readexactly(length)
                # Leave protocol bytes pending until connectivity returns,
                # including registration on connections created during loss.
                while self.edge.drop:
                    await asyncio.sleep(.05)
                if hasattr(self.edge, "on_frame") and await self.edge.on_frame(self, kind, flags, stream, payload):
                    continue
                if kind == 4 and not flags & 1:
                    self.writer.write(frame(4, 1))
                elif kind == 6 and not flags & 1:
                    self.edge.pings += 1
                    self.writer.write(frame(6, 1, 0, payload))
                elif kind == 0 and stream == 1 and payload:
                    if not self.registered:
                        if self.edge.duplicates:
                            self.edge.duplicates -= 1
                            self.writer.write(frame(0, 0, 1, registration_reply(duplicate=True)))
                            await self.writer.drain()
                            continue
                        self.registered = True
                        self.writer.write(frame(0, 0, 1, registration_reply()))
                        config = json.dumps({'version': 1, 'config': {'ingress': [
                            {'hostname': 'fixture.invalid', 'service': f'http://127.0.0.1:{self.edge.origin_port}'},
                            {'service': 'http_status:404'}]}}).encode()
                        self.writer.write(headers(3, 'update-configuration') + frame(0, 1, 3, config))
                    else:
                        self.writer.write(frame(0, 0, 1, registration_reply(2)))
                elif kind == 0 and stream == 3:
                    self.configured.set()
                await self.writer.drain()
        except (ConnectionError, asyncio.IncompleteReadError, ssl.SSLError):
            pass
        finally:
            self.closed = True
            self.writer.close()
            try:
                await self.writer.wait_closed()
            except (ConnectionError, ssl.SSLError):
                pass


class Edge:
    def __init__(self, context, origin_port):
        self.context, self.origin_port = context, origin_port
        self.drop = False
        self.duplicates = 0
        self.pings = 0
        self.peers = []
        self.tasks = set()

    async def accept(self, reader, writer):
        peer = Peer(self, reader, writer)
        self.peers.append(peer)
        task = asyncio.current_task()
        self.tasks.add(task)
        try:
            await peer.serve()
        finally:
            self.tasks.discard(task)

    async def start(self, port=0):
        self.server = await asyncio.start_server(self.accept, '127.0.0.1', port, ssl=self.context)
        self.port = self.server.sockets[0].getsockname()[1]
        return self

    async def close(self):
        self.server.close()
        for peer in self.peers:
            peer.writer.transport.abort()
        await self.server.wait_closed()
        for task in list(self.tasks):
            task.cancel()
        if self.tasks:
            await asyncio.gather(*list(self.tasks), return_exceptions=True)


class Process:
    def __init__(self, binary, directory, name, edge, ha=1, extra_args=()):
        self.log = Path(directory) / f'{name}.log'
        env = os.environ.copy()
        env['TUNNEL_TOKEN'] = base64.b64encode(json.dumps({'a': 'test', 't': '00000000-0000-0000-0000-000000000000',
                's': base64.b64encode(b'test-secret-0123456789abcdef0123').decode()}).encode()).decode()
        env['ASAN_OPTIONS'] = 'detect_leaks=1:abort_on_error=1'
        self.file = self.log.open('w')
        self.child = subprocess.Popen([binary, 'tunnel', '--protocol', 'http2', 'run', '--edge', edge,
                '--ha-connections', str(ha), '--vless', 'vless', '--websockify', 'tcp', '--loglevel', 'debug',
                *extra_args],
                env=env, stdout=self.file, stderr=self.file)

    def text(self):
        return self.log.read_text()

    async def until(self, predicate, timeout=25):
        start = time.monotonic()
        while time.monotonic() - start < timeout:
            text = self.text()
            if predicate(text):
                return time.monotonic() - start
            assert self.child.poll() is None, text[-5000:]
            await asyncio.sleep(.05)
        raise AssertionError(self.text()[-5000:])

    async def stop(self):
        if self.child.poll() is None:
            self.child.send_signal(signal.SIGTERM)
        for _ in range(150):
            if self.child.poll() is not None:
                break
            await asyncio.sleep(.05)
        if self.child.poll() is None:
            self.child.kill()
        result = self.child.wait()
        self.file.close()
        assert result == 0, (result, self.text()[-8000:])
        assert 'runtime error:' not in self.text(), self.text()[-8000:]

    def fds(self):
        return len(os.listdir(f'/proc/{self.child.pid}/fd'))


async def suite(binary, directory, context):
    results = {}
    cacert = ['--cacert', str(Path(directory) / 'cert.pem')]
    origin_server = await asyncio.start_server(origin, '127.0.0.1', 0)
    origin_port = origin_server.sockets[0].getsockname()[1]
    edge = await Edge(context, origin_port).start()
    edge.duplicates = 1
    proc = Process(binary, directory, 'ha', f'127.0.0.1:{edge.port}', ha=4, extra_args=cacert)
    try:
        await proc.until(lambda s: all(f'conn={i} registered' in s for i in range(4)))
        assert 'registration error: EDUPCONN' in proc.text()
        baseline = proc.fds()
        await proc.until(lambda s: s.count('ping ACK') >= 4, timeout=12)
        results['ha_and_ping'] = {'connections': 4, 'baseline_fds': baseline, 'EDUPCONN_retried': True}
        # Hold the HTTP/2 receive windows closed, then reset streams with DATA
        # providers still queued. This used to leak their source.ptr allocations.
        peer = next(p for p in edge.peers if p.registered and not p.closed)
        await asyncio.wait_for(peer.configured.wait(), 5)
        for stream in range(5, 133, 2):
            request = (b'\0' + b'\0' * 16 + b'\0\x01' + struct.pack('!H', origin_port) +
                       b'\x01\x7f\0\0\x01' + b'GET /bytes/1048576 HTTP/1.1\r\nHost: fixture\r\n\r\n')
            peer.writer.write(headers(stream, 'websocket', '/vless') + frame(0, 0, stream, websocket(request)))
        await peer.writer.drain()
        await asyncio.sleep(2)
        peak = proc.fds()
        for stream in range(5, 133, 2):
            peer.writer.write(frame(3, 0, stream, struct.pack('!I', 8)))
        await peer.writer.drain()
        await proc.until(lambda s: s.count('kind=5 to_origin=') >= 64)
        await asyncio.sleep(.5)
        assert proc.fds() == baseline, (baseline, proc.fds())
        results['reset_pending_data'] = {'streams': 64, 'peak_fds': peak, 'recovered_fds': proc.fds(),
                                        'overload_resets': proc.text().count('reset under aggregate queue pressure')}
        # Reset before asynchronous DNS completes. Dial state must outlive its
        # stream only until the resolver callback releases its last reference.
        for stream in range(133, 261, 2):
            name = f'cancel-{stream}.does-not-exist.invalid'.encode()
            request = (b'\0' + b'\0' * 16 + b'\0\x01\0\x50\x02' + bytes([len(name)]) + name)
            peer.writer.write(headers(stream, 'websocket', '/vless') + frame(0, 0, stream, websocket(request)) +
                              frame(3, 0, stream, struct.pack('!I', 8)))
        await peer.writer.drain()
        await proc.until(lambda s: s.count('kind=5 to_origin=') >= 128)
        results['reset_pending_dns'] = 64
        # Link remains up and TCP stays open, but all protocol replies disappear.
        edge.drop = True
        started = time.monotonic()
        await proc.until(lambda s: s.count('PING timeout') >= 4, timeout=18)
        detected = time.monotonic() - started
        edge.drop = False
        restored = time.monotonic()
        await proc.until(lambda s: s.count(' registered location=') >= 8, timeout=10)
        results['blackhole'] = {'detected_s': round(detected, 3),
                               'recovered_s': round(time.monotonic() - restored, 3)}
        assert proc.fds() == baseline, (baseline, proc.fds())
        # Abrupt transport closure should reconnect without waiting for PING.
        previous = proc.text().count(' registered location=')
        for peer in edge.peers:
            if not peer.closed:
                peer.writer.transport.abort()
        started = time.monotonic()
        await proc.until(lambda s: s.count(' registered location=') >= previous + 4, timeout=10)
        results['disconnect'] = {'recovered_s': round(time.monotonic() - started, 3), 'fds': proc.fds()}
    finally:
        await proc.stop()
        await edge.close()
        origin_server.close()
        await origin_server.wait_closed()

    # A server accepting TCP but sending no TLS handshake tests the independent
    # 15-second TLS deadline. Closing the listener emulates startup without edge.
    stalls = []
    async def stall(reader, writer):
        stalls.append(writer)
        try:
            await reader.read()
        finally:
            writer.close()
    server = await asyncio.start_server(stall, '127.0.0.1', 0)
    port = server.sockets[0].getsockname()[1]
    proc = Process(binary, directory, 'tls-timeout', f'127.0.0.1:{port}', extra_args=cacert)
    try:
        started = time.monotonic()
        await proc.until(lambda s: 'TLS handshake deadline' in s, timeout=18)
        results['tls_deadline_s'] = round(time.monotonic() - started, 3)
    finally:
        await proc.stop()
        server.close()
        await server.wait_closed()
        for writer in stalls:
            writer.close()

    # Fill a local TCP listener's accept queue: further SYNs are silently
    # dropped, allowing a real unprivileged TCP dial deadline test.
    listener = socket.socket()
    listener.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    listener.bind(('127.0.0.1', 0))
    listener.listen(0)
    port = listener.getsockname()[1]
    blocker = socket.create_connection(('127.0.0.1', port))
    proc = Process(binary, directory, 'tcp-timeout', f'127.0.0.1:{port}', extra_args=cacert)
    try:
        started = time.monotonic()
        # Unrelated host route/link events can cancel an attempt early. Allow
        # a fresh attempt to run its complete 15-second deadline.
        await proc.until(lambda s: 'TCP dial failed: Connection timed out' in s or 'TCP dial failed: Operation timed out' in s, timeout=45)
        results['tcp_deadline_s'] = round(time.monotonic() - started, 3)
    finally:
        await proc.stop()
        blocker.close()
        listener.close()

    # Startup TCP unavailable, then ready: same process must connect promptly.
    probe = socket.socket()
    probe.bind(('127.0.0.1', 0))
    port = probe.getsockname()[1]
    probe.close()
    proc = Process(binary, directory, 'startup', f'127.0.0.1:{port}', extra_args=cacert)
    try:
        await proc.until(lambda s: s.count('reconnecting') >= 3)
        edge = await Edge(context, origin_port).start(port)
        started = time.monotonic()
        await proc.until(lambda s: 'conn=0 registered' in s, timeout=8)
        results['startup_recovered_s'] = round(time.monotonic() - started, 3)
        await edge.close()
    finally:
        await proc.stop()

    proc = Process(binary, directory, 'dns', 'does-not-exist.invalid:7844', extra_args=cacert)
    for _ in range(400):
        if proc.child.poll() is not None:
            break
        await asyncio.sleep(.05)
    assert proc.child.poll() == 1, (proc.child.poll(), proc.text())
    assert 'initial edge DNS discovery failed' in proc.text()
    proc.file.close()
    results['initial_dns_failure'] = 'exited 1'
    return results


async def main(args):
    with tempfile.TemporaryDirectory(prefix='cfd-runtime-') as directory:
        cert, key = Path(directory) / 'cert.pem', Path(directory) / 'key.pem'
        subprocess.run(['openssl', 'req', '-x509', '-newkey', 'rsa:2048', '-nodes', '-days', '1',
                        '-subj', '/CN=h2.cftunnel.com',
                        '-addext', 'subjectAltName=DNS:h2.cftunnel.com,DNS:quic.cftunnel.com,DNS:localhost,IP:127.0.0.1',
                        '-keyout', str(key), '-out', str(cert)],
                       check=True, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
        context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        context.load_cert_chain(cert, key)
        try:
            result = await suite(str(Path(args.binary).resolve()), directory, context)
            print(json.dumps(result, indent=2))
        except BaseException:
            for path in Path(directory).glob('*.log'):
                print(path.name, path.read_text()[-8000:], flush=True)
            raise


if __name__ == '__main__':
    parser = argparse.ArgumentParser()
    parser.add_argument('binary')
    asyncio.run(main(parser.parse_args()))
