#!/usr/bin/env python3
"""Offline QUIC fake edge: registration, config push, HTTP proxying, VLESS.

Requires aioquic (pip install aioquic). The fake edge speaks the argotunnel
protocol over QUIC with ALPN "argotunnel"; the client under test verifies the
edge certificate via --cacert.
"""
import argparse
import asyncio
import base64
import json
import os
from pathlib import Path
import ssl
import struct
import subprocess
import sys
import tempfile
import time

from aioquic.asyncio import serve
from aioquic.asyncio.protocol import QuicConnectionProtocol
from aioquic.quic.configuration import QuicConfiguration
from aioquic.quic.events import HandshakeCompleted, StreamDataReceived

sys.path.insert(0, str(Path(__file__).parent))
import capnp_util as capnp
from traffic import origin
from runtime import Process

DATA_SIG = bytes.fromhex('0a36cd12a13e')
RPC_SIG = bytes.fromhex('52bb825cdb65')


class FakeEdgeProtocol(QuicConnectionProtocol):
    def __init__(self, *args, edge=None, **kwargs):
        super().__init__(*args, **kwargs)
        self.edge = edge
        self.streams = {}       # id -> bytearray buffer
        self.registered = False
        self.configured = asyncio.Event()
        self.control_id = None

    def quic_event_received(self, event):
        if isinstance(event, HandshakeCompleted):
            return
        if isinstance(event, StreamDataReceived):
            buf = self.streams.setdefault(event.stream_id, bytearray())
            buf.extend(event.data)
            self.process(event.stream_id, event.end_stream)

    def send_stream(self, stream_id, data, end_stream=False):
        self._quic.send_stream_data(stream_id, data, end_stream)
        self.transmit()

    def process(self, stream_id, end_stream):
        buf = self.streams[stream_id]
        if self.control_id is None:
            # first client-opened bidi stream is the control stream
            self.control_id = stream_id
            self.handle_control(stream_id, buf, end_stream)
            return
        if stream_id == self.control_id:
            self.handle_control(stream_id, buf, end_stream)
            return
        # edge-opened? no: client only opens control. Data streams are opened
        # by the edge itself, so anything else here is unexpected.
        self.handle_data(stream_id, buf, end_stream)

    def handle_control(self, stream_id, buf, end_stream):
        while True:
            n = capnp.message_size(buf)
            if not n:
                break
            msg = bytes(buf[:n])
            del buf[:n]
            body = msg[8:]
            root, dw, pc = capnp.read_struct_ptr(body, 0)
            which = struct.unpack('<H', body[root:root + 2])[0]
            if which == 8:  # bootstrap
                boot, bdw, bpc = capnp.read_struct_ptr(body, root + dw * 8)
                answer_id = struct.unpack('<I', body[boot:boot + 4])[0]
                self.send_stream(stream_id, capnp.bootstrap_reply(answer_id))
            elif which == 2:  # call
                call, cdw, cpc = capnp.read_struct_ptr(body, root + dw * 8)
                answer_id = struct.unpack('<I', body[call:call + 4])[0]
                iid = struct.unpack('<Q', body[call + 8:call + 16])[0]
                method = struct.unpack('<H', body[call + 16:call + 18])[0]
                if iid == capnp.REGISTRATION_SERVER_IID and method == 0:
                    if self.edge.duplicates > 0:
                        self.edge.duplicates -= 1
                        self.send_stream(stream_id,
                                         capnp.registration_reply(answer_id, duplicate=True))
                        continue
                    self.registered = True
                    self.edge.registrations += 1
                    self.send_stream(stream_id, capnp.registration_reply(answer_id))
                    self.push_config()
                elif iid == capnp.REGISTRATION_SERVER_IID and method == 1:
                    # unregisterConnection -> void results
                    self.send_stream(stream_id, capnp.void_reply(answer_id))
                    self.edge.unregistered += 1

    def push_config(self):
        config = json.dumps({'ingress': [
            {'hostname': 'fixture.invalid',
             'service': f'http://127.0.0.1:{self.edge.origin_port}'},
            {'service': 'http_status:404'}]})
        stream_id = self._quic.get_next_available_stream_id()
        self.edge.config_stream = stream_id
        call = capnp.update_configuration_call(1, 1, config)
        self.send_stream(stream_id, RPC_SIG + capnp.bootstrap_call(0) + call)

    def handle_data(self, stream_id, buf, end_stream):
        pass

    def open_request(self, dest, conn_type, metadata, body=b''):
        stream_id = self._quic.get_next_available_stream_id()
        req = capnp.connect_request(dest, conn_type, metadata)
        data = DATA_SIG + b'01' + req + body
        self.send_stream(stream_id, data, end_stream=bool(body))
        self.streams.setdefault(stream_id, bytearray())
        self.edge.requests[stream_id] = {'buf': bytearray(), 'head': None,
                                         'done': asyncio.Event()}
        return stream_id


def bootstrap_reply(answer_id):
    b = capnp.Builder()
    rp = b.alloc(1)
    ret = b.alloc(2)
    b.struct_ptr(rp, ret, 1, 1)
    b.u32(ret, answer_id)
    b.u16(ret + 4, 0)
    payload = b.alloc(1)
    content = b.alloc(1)
    b.struct_ptr(ret + 8, payload, 0, 1)
    b.struct_ptr(payload, content, 1, 0)
    b.u16(content + 4, 0)  # CapDescriptor.which = senderHosted
    b.u32(content, 0)
    return b.finalize()


def void_reply(answer_id):
    b = capnp.Builder()
    rp = b.alloc(1)
    ret = b.alloc(2)
    b.struct_ptr(rp, ret, 1, 1)
    b.u32(ret, answer_id)
    b.u16(ret + 4, 0)
    payload = b.alloc(1)
    content = b.alloc(1)
    b.struct_ptr(ret + 8, payload, 0, 1)
    b.struct_ptr(payload, content, 0, 0)
    return b.finalize()


capnp.bootstrap_reply = bootstrap_reply
capnp.void_reply = void_reply


class Edge:
    def __init__(self, origin_port):
        self.origin_port = origin_port
        self.duplicates = 0
        self.registrations = 0
        self.unregistered = 0
        self.protocols = []
        self.requests = {}
        self.config_stream = None
        self.config_reply = None

    async def start(self, cert, key, port=0):
        config = QuicConfiguration(is_client=False, alpn_protocols=['argotunnel'])
        config.load_cert_chain(cert, key)
        edge = self

        def factory(*args, **kwargs):
            proto = FakeEdgeProtocol(*args, edge=edge, **kwargs)
            edge.protocols.append(proto)
            return proto

        self.server = await serve('127.0.0.1', port, configuration=config,
                                  create_protocol=factory)
        self.port = self.server._transport.get_extra_info('sockname')[1]
        return self

    def close(self):
        self.server.close()


class QuicProcess(Process):
    def __init__(self, binary, directory, name, edge, ha=1, protocol='quic', extra=()):
        self.log = Path(directory) / f'{name}.log'
        env = os.environ.copy()
        env['TUNNEL_TOKEN'] = base64.b64encode(json.dumps({
            'a': 'test', 't': '00000000-0000-0000-0000-000000000000',
            's': base64.b64encode(b'test-secret-0123456789abcdef0123').decode()}).encode()).decode()
        env['ASAN_OPTIONS'] = 'detect_leaks=1:abort_on_error=1'
        self.file = self.log.open('w')
        self.child = subprocess.Popen(
            [binary, 'tunnel', '--protocol', protocol, 'run', '--edge', edge,
             '--ha-connections', str(ha), '--vless', 'vless', '--websockify', 'tcp',
             '--loglevel', 'debug', *extra],
            env=env, stdout=self.file, stderr=self.file)


async def read_response(edge, stream_id, timeout=10):
    """Collect ConnectResponse head + body from a data stream."""
    state = edge.requests[stream_id]
    proto = edge.protocols[0]
    deadline = time.monotonic() + timeout
    while time.monotonic() < deadline:
        # pump protocol events
        await asyncio.sleep(0.05)
        buf = state['buf']
        if state['head'] is None:
            if len(buf) < 8:
                continue
            if bytes(buf[:6]) != DATA_SIG:
                raise AssertionError(f'bad signature: {bytes(buf[:6]).hex()}')
            if bytes(buf[6:8]) != b'01':
                raise AssertionError('bad version')
            n = capnp.message_size(bytes(buf[8:]))
            if not n:
                continue
            error, meta = capnp.parse_connect_response(bytes(buf[8:8 + n]))
            state['head'] = (error, meta)
            del buf[:8 + n]
        if state['head'] is not None:
            cl = state['head'][1].get('HttpHeader:Content-Length')
            if cl is not None and len(buf) >= int(cl):
                state['done'].set()
                return state['head'], bytes(buf[:int(cl)])
            if state.get('fin') and cl is None:
                state['done'].set()
                return state['head'], bytes(buf)
    raise AssertionError(f'response timeout; buf={bytes(state["buf"])[:200]!r}')


async def suite(binary, directory, cert, key):
    results = {}
    origin_server = await asyncio.start_server(origin, '127.0.0.1', 0)
    origin_port = origin_server.sockets[0].getsockname()[1]
    edge = await Edge(origin_port).start(cert, key)
    proc = QuicProcess(binary, directory, 'quic', f'127.0.0.1:{edge.port}', ha=1,
                       extra=['--cacert', str(cert)])

    # intercept incoming data-stream bytes via the protocol
    orig_process = FakeEdgeProtocol.process

    def process_with_requests(self, stream_id, end_stream):
        if stream_id in edge.requests:
            buf = self.streams.get(stream_id, bytearray())
            state = edge.requests[stream_id]
            state['buf'].extend(buf)
            buf.clear()
            if end_stream:
                state['fin'] = True
            return
        orig_process(self, stream_id, end_stream)

    FakeEdgeProtocol.process = process_with_requests
    try:
        await proc.until(lambda s: 'conn=0 registered' in s, timeout=20)
        assert 'quic handshake completed' in proc.text()
        results['registration'] = True
        # config push reply
        await proc.until(lambda s: 'applied remote config version=1' in s, timeout=10)
        results['config_push'] = True
        # HTTP GET through the tunnel
        proto = edge.protocols[0]
        sid = proto.open_request('https://fixture.invalid/bytes/4096', 0, [
            ('HttpMethod', 'GET'), ('HttpHost', 'fixture.invalid'),
            ('HttpHeader:Host', 'fixture.invalid')])
        head, body = await read_response(edge, sid)
        assert head[0] == '', head
        assert head[1].get('HttpStatus') == '200', head
        assert len(body) == 4096, len(body)
        results['http_get'] = {'bytes': len(body)}
        # catch-all 404
        sid = proto.open_request('https://unknown.invalid/', 0, [
            ('HttpMethod', 'GET'), ('HttpHost', 'unknown.invalid')])
        head, body = await read_response(edge, sid)
        assert head[1].get('HttpStatus') == '404', head
        results['catchall_404'] = True
        # POST body echo (origin /echo sha256)
        payload = b'x' * 8192
        sid = proto.open_request('https://fixture.invalid/', 0, [
            ('HttpMethod', 'POST'), ('HttpHost', 'fixture.invalid'),
            ('HttpHeader:Content-Length', str(len(payload)))], body=payload)
        head, body = await read_response(edge, sid)
        assert head[1].get('HttpStatus') == '200', head
        import hashlib
        assert body.decode().strip() == hashlib.sha256(payload).hexdigest(), body[:100]
        results['post_echo'] = True
    finally:
        await proc.stop()
        edge.close()
        origin_server.close()
        await origin_server.wait_closed()
    return results


async def main(args):
    with tempfile.TemporaryDirectory(prefix='cfd-quic-') as directory:
        cert, key = Path(directory) / 'cert.pem', Path(directory) / 'key.pem'
        subprocess.run(['openssl', 'req', '-x509', '-newkey', 'rsa:2048', '-nodes',
                        '-days', '1', '-subj', '/CN=quic.cftunnel.com',
                        '-addext', 'subjectAltName=DNS:quic.cftunnel.com,DNS:localhost,IP:127.0.0.1',
                        '-keyout', str(key), '-out', str(cert)],
                       check=True, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
        try:
            result = await suite(str(Path(args.binary).resolve()), directory, cert, key)
            print(json.dumps(result, indent=2))
        except BaseException:
            for path in Path(directory).glob('*.log'):
                print(path.name, path.read_text()[-8000:], flush=True)
            raise


if __name__ == '__main__':
    parser = argparse.ArgumentParser()
    parser.add_argument('binary')
    asyncio.run(main(parser.parse_args()))