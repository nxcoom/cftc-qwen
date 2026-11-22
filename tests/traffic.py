#!/usr/bin/env python3
"""Stdlib-only Xray SOCKS/VLESS stress driver and deterministic local origin."""
import argparse
import asyncio
import hashlib
import json
import time

PAYLOAD = bytes(range(256)) * 256
STALLED = set()


async def origin(reader, writer):
    try:
        header = await reader.readuntil(b'\r\n\r\n')
        line = header.split(b'\r\n', 1)[0].decode().split()
        path = line[1]
        if path == '/release-stalls':
            for event in list(STALLED):
                event.set()
            writer.write(b'HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: close\r\n\r\nok')
            await writer.drain()
            return
        if path in ['/stall-upload', '/stall-response']:
            event = asyncio.Event()
            STALLED.add(event)
            try:
                if path == '/stall-upload':
                    reader._transport.pause_reading()
                else:
                    writer.write(b'HTTP/1.1 200 OK\r\nContent-Length: 1073741824\r\nConnection: close\r\n\r\n')
                    await writer.drain()
                await asyncio.wait_for(event.wait(), 180)
            finally:
                STALLED.discard(event)
            return
        if line[0] == 'POST':
            size = int(next(x.split(b':', 1)[1] for x in header.split(b'\r\n') if x.lower().startswith(b'content-length:')))
            body = await reader.readexactly(size)
            result = hashlib.sha256(body).hexdigest().encode()
            writer.write(b'HTTP/1.1 200 OK\r\nContent-Length: 64\r\nConnection: close\r\n\r\n' + result)
            await writer.drain()
        else:
            size = int(path.rsplit('/', 1)[-1])
            writer.write(f'HTTP/1.1 200 OK\r\nContent-Length: {size}\r\nConnection: close\r\n\r\n'.encode())
            while size:
                chunk = PAYLOAD[:min(size, len(PAYLOAD))]
                writer.write(chunk)
                await writer.drain()
                size -= len(chunk)
    except (ConnectionError, asyncio.IncompleteReadError, asyncio.LimitOverrunError):
        pass
    finally:
        writer.close()
        try:
            await writer.wait_closed()
        except ConnectionError:
            pass


async def socks(port, host, target):
    reader, writer = await asyncio.open_connection('127.0.0.1', port)
    try:
        writer.write(b'\x05\x01\x00')
        await writer.drain()
        assert await reader.readexactly(2) == b'\x05\x00'
        name = host.encode()
        writer.write(b'\x05\x01\x00\x03' + bytes([len(name)]) + name + target.to_bytes(2, 'big'))
        await writer.drain()
        response = await reader.readexactly(4)
        assert response[1] == 0, response
        if response[3] == 1:
            await reader.readexactly(6)
        elif response[3] == 4:
            await reader.readexactly(18)
        else:
            await reader.readexactly((await reader.readexactly(1))[0] + 2)
        return reader, writer
    except BaseException:
        writer.close()
        raise


async def request(args, number):
    reader, writer = await socks(args.socks, args.target_host, args.target_port)
    try:
        size = args.bytes
        if args.upload:
            body = (PAYLOAD * ((size + len(PAYLOAD) - 1) // len(PAYLOAD)))[:size]
            writer.write(f'POST /upload HTTP/1.1\r\nHost: fixture\r\nContent-Length: {size}\r\nConnection: close\r\n\r\n'.encode() + body)
        else:
            writer.write(f'GET /bytes/{size} HTTP/1.1\r\nHost: fixture\r\nConnection: close\r\n\r\n'.encode())
        await writer.drain()
        if args.abort:
            if number % 2:
                await reader.read(1024)
            writer.transport.abort()
            return
        header = await reader.readuntil(b'\r\n\r\n')
        assert b'200 OK' in header, header
        body = await reader.read()
        if args.upload:
            assert body == hashlib.sha256((PAYLOAD * ((size + len(PAYLOAD) - 1) // len(PAYLOAD)))[:size]).hexdigest().encode()
        else:
            expected = (PAYLOAD * ((size + len(PAYLOAD) - 1) // len(PAYLOAD)))[:size]
            assert body == expected, (len(body), size)
    finally:
        writer.close()
        try:
            await writer.wait_closed()
        except ConnectionError:
            pass


async def run(args):
    if args.serve:
        server = await asyncio.start_server(origin, '0.0.0.0', args.target_port)
        print('origin ready', args.target_port, flush=True)
        async with server:
            await server.serve_forever()
    semaphore = asyncio.Semaphore(args.concurrency)
    errors = []

    async def one(i):
        async with semaphore:
            try:
                await asyncio.wait_for(request(args, i), args.timeout)
            except Exception as e:
                errors.append(f'{type(e).__name__}: {e}')

    started = time.monotonic()
    await asyncio.gather(*(one(i) for i in range(args.requests)))
    result = {'requests': args.requests, 'concurrency': args.concurrency, 'bytes_each': args.bytes,
              'upload': args.upload, 'abort': args.abort, 'passed': args.requests - len(errors),
              'failed': len(errors), 'elapsed_s': round(time.monotonic() - started, 3), 'errors': errors[:5]}
    print(json.dumps(result), flush=True)
    return bool(errors)


if __name__ == '__main__':
    p = argparse.ArgumentParser()
    p.add_argument('--serve', action='store_true')
    p.add_argument('--socks', type=int, default=18080)
    p.add_argument('--target-host', default='127.0.0.1')
    p.add_argument('--target-port', type=int, default=18081)
    p.add_argument('--requests', type=int, default=200)
    p.add_argument('--concurrency', type=int, default=32)
    p.add_argument('--bytes', type=int, default=65536)
    p.add_argument('--timeout', type=int, default=45)
    p.add_argument('--upload', action='store_true')
    p.add_argument('--abort', action='store_true')
    raise SystemExit(asyncio.run(run(p.parse_args())))
