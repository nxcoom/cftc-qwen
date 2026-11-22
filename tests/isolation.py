#!/usr/bin/env python3
"""Measure independent SOCKS TCP flows while other VLESS/WS flows stall.

Uses the deterministic origin from traffic.py and streams large files through
SHA-256 instead of retaining them in memory. Results include small-request
latencies and failures during each load phase.
"""
import argparse
import asyncio
import hashlib
import json
import statistics
import time

from traffic import PAYLOAD, socks


async def connect(args, path, method='GET', length=None, port=None):
    reader, writer = await socks(args.socks, args.target_host, args.target_port if port is None else port)
    request = f'{method} {path} HTTP/1.1\r\nHost: fixture\r\nConnection: close\r\n'
    if length is not None:
        request += f'Content-Length: {length}\r\n'
    writer.write((request + '\r\n').encode())
    await writer.drain()
    return reader, writer


async def small(args):
    writer = None
    try:
        reader, writer = await connect(args, '/bytes/1024', port=args.probe_port)
        header = await reader.readuntil(b'\r\n\r\n')
        assert b'200 OK' in header, header
        assert await reader.readexactly(1024) == PAYLOAD[:1024]
    finally:
        if writer:
            writer.close()


async def probes(args, stop, state):
    latencies, errors = [], []
    stages = {}
    async def worker():
        while not stop.is_set():
            started = time.monotonic()
            stage = stages.setdefault(state['stage'], {'latencies': [], 'errors': []})
            try:
                await asyncio.wait_for(small(args), args.probe_timeout)
                latencies.append(time.monotonic() - started)
                stage['latencies'].append(latencies[-1])
            except Exception as error:
                errors.append(type(error).__name__ + ': ' + str(error))
                stage['errors'].append(errors[-1])
            await asyncio.sleep(.15)
    await asyncio.gather(*(worker() for _ in range(args.probes)))
    def metrics(latencies, errors):
        latencies.sort()
        return {'passed': len(latencies), 'failed': len(errors), 'errors': errors[:5],
                'p50_ms': round(statistics.median(latencies) * 1000, 2) if latencies else None,
                'p95_ms': round(latencies[int((len(latencies) - 1) * .95)] * 1000, 2) if latencies else None,
                'max_ms': round(max(latencies) * 1000, 2) if latencies else None}
    return {**metrics(latencies, errors),
            'by_stage': {name: metrics(data['latencies'], data['errors']) for name, data in stages.items()}}


async def release(args):
    reader, writer = await asyncio.open_connection(args.target_host, args.target_port)
    writer.write(b'GET /release-stalls HTTP/1.1\r\nHost: fixture\r\n\r\n')
    await writer.drain()
    await reader.read()
    writer.close()
    await writer.wait_closed()


async def stalled(args, mode, state):
    handles, tasks, paused = [], [], []
    sent = [0]
    try:
        if mode == 'stalled_upload':
            reader, writer = await connect(args, '/stall-upload', 'POST', 128 * 1024 * 1024)
            handles.append(writer)
            async def upload():
                for _ in range(2048):
                    writer.write(PAYLOAD)
                    await writer.drain()
                    sent[0] += len(PAYLOAD)
            tasks.append(asyncio.create_task(upload()))
        elif mode == 'stalled_response':
            reader, writer = await connect(args, '/stall-response')
            handles.append(writer)
            await reader.readuntil(b'\r\n\r\n')
        elif mode in ['stalled_download', 'two_stalled_downloads']:
            for _ in range(2 if mode.startswith('two') else 1):
                reader, writer = await connect(args, '/bytes/33554432')
                handles.append(writer)
                await reader.readuntil(b'\r\n\r\n')
                reader._transport.pause_reading()
                paused.append(reader)
        state['stage'] = 'paused'
        await asyncio.sleep(args.seconds)
        state['stage'] = 'resuming'
        # A paused flow must remain usable; successful probes alone would hide
        # the old behavior which reset the stalled flow when its queue filled.
        async def resume(reader):
            reader._transport.resume_reading()
            actual, expected = hashlib.sha256(), hashlib.sha256()
            for _ in range(32 * 1024 * 1024 // len(PAYLOAD)):
                chunk = await asyncio.wait_for(reader.readexactly(len(PAYLOAD)), 20)
                actual.update(chunk)
                expected.update(PAYLOAD)
            assert actual.digest() == expected.digest()
        await asyncio.wait_for(asyncio.gather(*(resume(reader) for reader in paused)), args.large_timeout)
    finally:
        state['stage'] = 'cleanup'
        for writer in handles:
            writer.transport.abort()
        for task in tasks:
            task.cancel()
        await asyncio.gather(*tasks, return_exceptions=True)
        await release(args)
    return {'upload_accepted_bytes': sent[0], 'resumed_downloads': len(paused)}


async def download(args):
    size = args.large_mib * 1024 * 1024
    reader, writer = await connect(args, f'/bytes/{size}')
    actual, expected = hashlib.sha256(), hashlib.sha256()
    started = time.monotonic()
    received = 0
    try:
        header = await reader.readuntil(b'\r\n\r\n')
        assert b'200 OK' in header, header
        while received < size:
            chunk = await asyncio.wait_for(reader.readexactly(min(len(PAYLOAD), size - received)), 20)
            actual.update(chunk)
            expected.update(PAYLOAD[:len(chunk)])
            received += len(chunk)
        assert actual.digest() == expected.digest()
        elapsed = time.monotonic() - started
        return {'bytes': received, 'sha256': actual.hexdigest(), 'elapsed_s': round(elapsed, 3),
                'mib_s': round(received / 1048576 / elapsed, 3)}
    finally:
        writer.close()


async def main(args):
    modes = args.modes.split(',')
    results = {}
    for mode in modes:
        stop = asyncio.Event()
        state = {'stage': mode}
        probe_task = asyncio.create_task(probes(args, stop, state))
        started = time.monotonic()
        try:
            if mode == 'large_download':
                load = await asyncio.wait_for(download(args), args.large_timeout)
            elif mode == 'baseline':
                await asyncio.sleep(3)
                load = {}
            else:
                load = await asyncio.wait_for(stalled(args, mode, state), args.seconds + args.large_timeout + 30)
        except Exception as error:
            load = {'error': type(error).__name__ + ': ' + str(error)}
        finally:
            stop.set()
            metrics = await probe_task
        results[mode] = {'elapsed_s': round(time.monotonic() - started, 3), 'load': load, 'probes': metrics}
        print(json.dumps({'phase': mode, **results[mode]}), flush=True)
        await asyncio.sleep(1)
    if args.output:
        with open(args.output, 'w') as file:
            json.dump(results, file, indent=2)
    return any(r['probes']['failed'] or 'error' in r['load'] for r in results.values())


if __name__ == '__main__':
    p = argparse.ArgumentParser()
    p.add_argument('--socks', type=int, default=18080)
    p.add_argument('--target-host', default='127.0.0.1')
    p.add_argument('--target-port', type=int, default=18081)
    p.add_argument('--probe-port', type=int, help='Optional independent origin for small requests')
    p.add_argument('--seconds', type=int, default=20)
    p.add_argument('--probes', type=int, default=4)
    p.add_argument('--probe-timeout', type=int, default=3)
    p.add_argument('--large-mib', type=int, default=256)
    p.add_argument('--large-timeout', type=int, default=240)
    p.add_argument('--modes', default='baseline,stalled_response,stalled_upload,stalled_download,two_stalled_downloads,large_download')
    p.add_argument('--output')
    raise SystemExit(asyncio.run(main(p.parse_args())))
