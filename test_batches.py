"""Contract and acceptance tests for idempotent diagnostic batches.

Covers POST /append-batch on the hot store, batch metadata riding the existing
32-frame /archive pages into cold storage, GET /batches/<device>/<id> streaming
once a batch is completely durable, forced-kill replay semantics and the
backpressure / SQLite WAL checkpoint / Python heap acceptance scenario.
"""

import json
import os
import socket
import subprocess
import sys
import tempfile
import time
import tracemalloc
import unittest
from contextlib import ExitStack
from pathlib import Path
from urllib.error import HTTPError

from demo import local, ready
from service import Gateway, request, uri
from storage import Cold, Hot, PAGE, fingerprint

ROOT = Path(__file__).resolve().parent
BODY = '仪' * 128          # 128 characters, three UTF-8 bytes each
BATCH_FRAMES = 2048
BATCH_PAGES = BATCH_FRAMES // PAGE


def call(callable_):
    try:
        return 200, callable_()
    except HTTPError as error:
        with error:
            return error.code, json.load(error)


def frame(n):
    prefix = f'frame-{n:04d}-'
    return prefix + 'x' * (128 - len(prefix))


def raw_post(address, path, payload):
    data = json.dumps(payload).encode()
    host, port = address.split(':')
    with socket.create_connection((host, int(port)), timeout=10) as sock:
        sock.sendall(f'POST {path} HTTP/1.1\r\nHost: {address}\r\n'
                     f'Content-Type: application/json\r\nContent-Length: {len(data)}\r\n'
                     f'Connection: close\r\n\r\n'.encode() + data)
        response = b''
        while True:
            chunk = sock.recv(65536)
            if not chunk:
                break
            response += chunk
    head, _, body = response.partition(b'\r\n\r\n')
    code = int(head.split(b'\r\n')[0].split()[1])
    return code, json.loads(body)


def raw_get(address, path):
    host, port = address.split(':')
    sock = socket.create_connection((host, int(port)), timeout=10)
    sock.sendall(f'GET {path} HTTP/1.1\r\nHost: {address}\r\nConnection: close\r\n\r\n'.encode())
    return sock


def read_headers(sock):
    data = b''
    while b'\r\n\r\n' not in data:
        chunk = sock.recv(4096)
        if not chunk:
            raise ConnectionError('connection closed before headers')
        data += chunk
    head, _, leftover = data.partition(b'\r\n\r\n')
    code = int(head.split(b'\r\n')[0].split()[1])
    headers = {part.split(b':', 1)[0].strip().lower(): part.split(b':', 1)[1].strip()
               for part in head.split(b'\r\n')[1:]}
    return code, headers, leftover


class BatchContractTests(unittest.TestCase):
    def setUp(self):
        self._temp = tempfile.TemporaryDirectory()
        self.root = Path(self._temp.name)
        self.hot = Hot(self.root / 'hot.sqlite')
        self.cold = Cold(self.root / 'cold.sqlite')
        self.stack = ExitStack()
        self.hot_addr = self.stack.enter_context(local(self.hot))
        self.cold_addr = self.stack.enter_context(local(self.cold))
        self.gw = Gateway(self.hot_addr, self.cold_addr)
        self.gw_addr = self.stack.enter_context(local(self.gw))

    def tearDown(self):
        self.stack.close()
        self._temp.cleanup()

    def archive_all(self):
        cutoffs = []
        for _ in range(1000):
            result = request(self.gw_addr, '/archive', {})
            cutoffs.append(result['cutoff'])
            page = request(self.hot_addr, '/export')
            if not page['rows']:
                return cutoffs
        raise AssertionError('archive did not drain')

    def test_append_batch_validation_and_closed_interval(self):
        good_frames = [f'f-{n}' for n in range(4)]
        code, result = call(lambda: request(
            self.hot_addr, '/append-batch',
            {'device': 'probe-a', 'id': 'sweep-1', 'frames': good_frames}))
        self.assertEqual((code, result), (200, {'first': 1, 'last': 4}))
        # Ordinary appends still take the next sequence and interleave with batches.
        self.assertEqual(request(self.hot_addr, '/append', {'body': 'plain'})['seq'], 5)
        code, result = call(lambda: request(
            self.hot_addr, '/append-batch',
            {'device': 'probe-b', 'id': 'sweep-2', 'frames': good_frames}))
        self.assertEqual((code, result), (200, {'first': 6, 'last': 9}))

        bad_keys = ('', 'UPPER', 'a' * 49, 'a/b', 'a b', 123, None)
        for bad in bad_keys:
            code, _ = call(lambda bad=bad: request(
                self.hot_addr, '/append-batch',
                {'device': bad, 'id': 'ok-id', 'frames': good_frames}))
            self.assertEqual(code, 400, ('device', bad))
            code, _ = call(lambda bad=bad: request(
                self.hot_addr, '/append-batch',
                {'device': 'ok-dev', 'id': bad, 'frames': good_frames}))
            self.assertEqual(code, 400, ('id', bad))
        bad_frames = ([], ['x'] * 2049, 'nope', None,
                      [''], ['x' * 129], [123], [None], ['ok', ''] )
        for bad in bad_frames:
            code, _ = call(lambda bad=bad: request(
                self.hot_addr, '/append-batch',
                {'device': 'probe-c', 'id': 'sweep-c', 'frames': bad}))
            self.assertEqual(code, 400, ('frames', bad))

    def test_body_larger_than_four_mib_is_rejected(self):
        # A valid-shape list whose JSON encoding exceeds 4 MiB must be refused at
        # the framing layer rather than buffered or partially applied.
        huge = ['x' * 128 for _ in range(40000)]
        payload = huge_payload(huge)
        self.assertGreater(len(json.dumps(payload).encode()), 4 * 1024 * 1024)
        code, _ = raw_post(self.hot_addr, '/append-batch', payload)
        self.assertEqual(code, 400)
        self.assertEqual(request(self.hot_addr, uri(0, 0))['head'], 0)

    def test_retry_is_idempotent_but_different_frames_conflict(self):
        frames = [frame(n) for n in range(BATCH_FRAMES)]
        code, interval = call(lambda: request(
            self.hot_addr, '/append-batch',
            {'device': 'probe-a', 'id': 'sweep-1', 'frames': frames}))
        self.assertEqual(code, 200)
        self.assertEqual(interval, {'first': 1, 'last': BATCH_FRAMES})
        # A plain /append retry still writes a new row.
        self.assertEqual(request(self.hot_addr, '/append', {'body': 'plain'})['seq'],
                         BATCH_FRAMES + 1)
        self.assertEqual(request(self.hot_addr, '/append', {'body': 'plain'})['seq'],
                         BATCH_FRAMES + 2)
        # Exact retransmission returns the original interval without new sequences.
        code, replay = call(lambda: request(
            self.hot_addr, '/append-batch',
            {'device': 'probe-a', 'id': 'sweep-1', 'frames': frames}))
        self.assertEqual((code, replay), (200, interval))
        self.assertEqual(request(self.hot_addr, uri(0, 0))['head'], BATCH_FRAMES + 2)
        # Swapping two frames changes the ordered digest and conflicts.
        swapped = list(frames)
        swapped[0], swapped[1] = swapped[1], swapped[0]
        code, _ = call(lambda: request(
            self.hot_addr, '/append-batch',
            {'device': 'probe-a', 'id': 'sweep-1', 'frames': swapped}))
        self.assertEqual(code, 409)
        self.assertEqual(request(self.hot_addr, uri(0, 0))['head'], BATCH_FRAMES + 2)
        # Same frames under a different id is a separate sweep and interval.
        code, other = call(lambda: request(
            self.hot_addr, '/append-batch',
            {'device': 'probe-a', 'id': 'sweep-2', 'frames': frames}))
        self.assertEqual(code, 200)
        self.assertEqual(other, {'first': BATCH_FRAMES + 3, 'last': 2 * BATCH_FRAMES + 2})

    def test_mixed_pages_and_batch_visible_only_when_fully_archived(self):
        for n in range(8):
            self.assertEqual(request(self.hot_addr, '/append',
                                     {'body': f'plain-{n}'})['seq'], n + 1)
        frames = [frame(n) for n in range(BATCH_FRAMES)]
        interval = request(self.hot_addr, '/append-batch',
                           {'device': 'probe-a', 'id': 'sweep-1', 'frames': frames})
        # First batch sequence follows the plain rows; the batch spans 64 pages.
        self.assertEqual(interval, {'first': 9, 'last': 8 + BATCH_FRAMES})
        path = '/batches/probe-a/sweep-1'
        code, _ = call(lambda: request(self.cold_addr, path))
        self.assertEqual(code, 404)
        # Archive every page except the batch's final one. Plain rows and batch
        # frames share pages, which must keep moving through the same /archive.
        head = 8 + BATCH_FRAMES
        held_back_cutoff = ((head + PAGE - 1) // PAGE - 1) * PAGE
        while request(self.hot_addr, uri(0, 0))['cutoff'] < held_back_cutoff:
            result = request(self.gw_addr, '/archive', {})
        self.assertEqual(result['cutoff'], held_back_cutoff)
        code, _ = call(lambda: request(self.cold_addr, path))
        self.assertEqual(code, 404, 'partial batch must stay unreadable')
        # Unknown batch keys are 404 as well.
        code, _ = call(lambda: request(self.cold_addr, '/batches/probe-a/never'))
        self.assertEqual(code, 404)
        # Appends still confirm new sequences while the last page is held back.
        self.assertEqual(request(self.hot_addr, '/append',
                                 {'body': 'late-plain'})['seq'], 9 + BATCH_FRAMES)
        request(self.gw_addr, '/archive', {})
        sock = raw_get(self.cold_addr, path)
        code, headers, leftover = read_headers(sock)
        self.assertEqual(code, 200)
        self.assertEqual(headers[b'content-type'], b'application/x-ndjson')
        chunks = bytearray(leftover)
        while True:
            chunk = sock.recv(65536)
            if not chunk:
                break
            chunks += chunk
        sock.close()
        streamed = [json.loads(line) for line in bytes(chunks).splitlines() if line]
        self.assertEqual(streamed, [[9 + n, frames[n]] for n in range(BATCH_FRAMES)])

    def test_concurrent_plain_appends_interleave_with_batch(self):
        import threading
        frames = [frame(n) for n in range(512)]
        errors = []

        def worker():
            try:
                for n in range(64):
                    request(self.hot_addr, '/append', {'body': f'plain-{n}'})
            except Exception as error:  # pragma: no cover - surfaced below
                errors.append(error)

        threads = [threading.Thread(target=worker) for _ in range(4)]
        for thread in threads:
            thread.start()
        interval = request(self.hot_addr, '/append-batch',
                           {'device': 'probe-a', 'id': 'sweep-c', 'frames': frames})
        for thread in threads:
            thread.join(timeout=10)
        self.assertFalse(errors)
        # The batch occupies one continuous interval despite the concurrent writes.
        self.assertEqual(interval['last'] - interval['first'] + 1, 512)
        self.archive_all()
        code, streamed = read_ndjson(self.cold_addr, '/batches/probe-a/sweep-c')
        self.assertEqual(code, 200)
        self.assertEqual(streamed, [[interval['first'] + n, frames[n]] for n in range(512)])
        # The full log stays contiguous across the hot/cold boundary.
        head = request(self.gw_addr, uri(0, 0))['head']
        paged = []
        for start in range(0, head, PAGE):
            paged.extend(request(self.gw_addr,
                                 uri(start, min(start + PAGE, head)))['rows'])
        self.assertEqual([row[0] for row in paged], list(range(1, head + 1)))

    def test_small_batches_share_pages_and_survive_cutover(self):
        # Two tiny batches can finish inside a single 32-row page.
        frames_a = [f'a-{n}' for n in range(4)]
        frames_b = [f'b-{n}' for n in range(4)]
        first = request(self.hot_addr, '/append-batch',
                        {'device': 'probe-a', 'id': 'sweep-a', 'frames': frames_a})
        second = request(self.hot_addr, '/append-batch',
                         {'device': 'probe-a', 'id': 'sweep-b', 'frames': frames_b})
        self.assertEqual(first, {'first': 1, 'last': 4})
        self.assertEqual(second, {'first': 5, 'last': 8})
        for n in range(24):
            request(self.hot_addr, '/append', {'body': f'fill-{n}'})
        self.archive_all()
        code, rows_a = read_ndjson(self.cold_addr, '/batches/probe-a/sweep-a')
        self.assertEqual(code, 200)
        self.assertEqual(rows_a, [[1 + n, frames_a[n]] for n in range(4)])
        code, rows_b = read_ndjson(self.cold_addr, '/batches/probe-a/sweep-b')
        self.assertEqual(code, 200)
        self.assertEqual(rows_b, [[5 + n, frames_b[n]] for n in range(4)])

        # A cutover must republish both batches' metadata to the new cold store,
        # including the descriptor on the page already trimmed from the hot store.
        target = Cold(self.root / 'target.sqlite')
        target_addr = self.stack.enter_context(local(target))
        self.assertEqual(request(self.gw_addr, '/cold-cutover',
                                 {'cold': target_addr}), {'cold': target_addr})
        code, moved_a = read_ndjson(target_addr, '/batches/probe-a/sweep-a')
        self.assertEqual(code, 200)
        self.assertEqual(moved_a, rows_a)
        code, moved_b = read_ndjson(target_addr, '/batches/probe-a/sweep-b')
        self.assertEqual(code, 200)
        self.assertEqual(moved_b, rows_b)

    def test_paused_stream_keeps_heap_bounded_and_allows_wal_truncate(self):
        frames = [BODY for _ in range(BATCH_FRAMES)]
        interval = request(self.hot_addr, '/append-batch',
                           {'device': 'probe-a', 'id': 'sweep-1', 'frames': frames})
        self.assertEqual(interval, {'first': 1, 'last': BATCH_FRAMES})
        self.archive_all()
        path = '/batches/probe-a/sweep-1'

        tracemalloc.start()
        tracemalloc.reset_peak()
        sock = raw_get(self.cold_addr, path)
        code, headers, leftover = read_headers(sock)
        self.assertEqual(code, 200)
        self.assertEqual(headers[b'content-type'], b'application/x-ndjson')
        # Read only the first [seq,body] line, then stop pulling so the server's
        # socket buffer fills and its stream blocks under backpressure.
        buffer = bytearray(leftover)
        while b'\n' not in buffer:
            buffer += sock.recv(4096)
        first_line, rest = bytes(buffer).split(b'\n', 1)
        self.assertEqual(json.loads(first_line), [1, BODY])
        # Drain nothing further; give the server thread time to block on write.
        time.sleep(0.5)

        # A normal ≤32-frame archive must succeed within two seconds in this window.
        seq = request(self.hot_addr, '/append', {'body': 'during-pause'})['seq']
        started = time.monotonic()
        archived = request(self.gw_addr, '/archive', {})
        self.assertLess(time.monotonic() - started, 2.0)
        self.assertEqual(archived['cutoff'], seq)

        # A truncating WAL checkpoint on the same cold database must succeed and
        # empty the WAL while the stream is still paused.
        wal = self.root / 'cold.sqlite-wal'
        checkpoint_db = sqlite3_connect(self.root / 'cold.sqlite')
        try:
            busy, log_frames, checkpointed = checkpoint_db.execute(
                'PRAGMA wal_checkpoint(TRUNCATE)').fetchone()
        finally:
            checkpoint_db.close()
        self.assertEqual((busy, log_frames, checkpointed), (0, log_frames, log_frames))
        self.assertTrue(not wal.exists() or wal.stat().st_size == 0)

        # Heap growth attributable to the cold process for this request is bounded.
        _, peak = tracemalloc.get_traced_memory()
        tracemalloc.stop()
        self.assertLess(peak, 512 * 1024, f'cold heap peak {peak} bytes')

        # Resume and verify the whole batch line by line, exactly once and ordered.
        received = [json.loads(first_line)]
        pending = bytearray(rest)
        while True:
            if b'\n' in pending:
                line, pending = split_line(pending)
                received.append(json.loads(line))
                continue
            chunk = sock.recv(65536)
            if not chunk:
                break
            pending += chunk
        sock.close()
        self.assertEqual(len(received), BATCH_FRAMES)
        self.assertEqual(received, [[n + 1, BODY] for n in range(BATCH_FRAMES)])


def huge_payload(frames):
    return {'device': 'probe-huge', 'id': 'sweep-huge', 'frames': frames}


def split_line(buffer):
    line, _, rest = bytes(buffer).partition(b'\n')
    return line, bytearray(rest)


def read_ndjson(address, path):
    sock = raw_get(address, path)
    code, _headers, leftover = read_headers(sock)
    chunks = bytearray(leftover)
    while True:
        chunk = sock.recv(65536)
        if not chunk:
            break
        chunks += chunk
    sock.close()
    rows = [json.loads(line) for line in bytes(chunks).splitlines() if line]
    return code, rows


def sqlite3_connect(path):
    import sqlite3
    db = sqlite3.connect(path, timeout=5)
    db.execute('PRAGMA synchronous=FULL')
    return db


class ForcedKillReplayTests(unittest.TestCase):
    """Real hot and gateway processes, forcibly killed like the acceptance run."""

    def setUp(self):
        self._temp = tempfile.TemporaryDirectory()
        self.root = Path(self._temp.name)
        self.hot_db = self.root / 'hot.sqlite'
        self.cold_db = self.root / 'cold.sqlite'
        self.cold = Cold(self.cold_db)
        self.stack = ExitStack()
        self.cold_addr = self.stack.enter_context(local(self.cold))
        self.hot_port = free_port()
        self.gw_port = free_port()
        self.hot = None
        self.gw = None

    def tearDown(self):
        for process in (self.gw, self.hot):
            if process is not None:
                process.kill()
                process.wait(timeout=5)
        self.stack.close()
        self._temp.cleanup()

    def start_hot(self):
        self.hot = subprocess.Popen(
            [sys.executable, '-B', str(ROOT / 'service.py'), 'hot', str(self.hot_db),
             '--bind', '127.0.0.1', '--port', str(self.hot_port)],
            cwd=ROOT, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
        ready(self.hot_address)

    def start_gateway(self):
        self.gw = subprocess.Popen(
            [sys.executable, '-B', str(ROOT / 'service.py'), 'gateway', self.hot_address,
             '--cold', self.cold_addr, '--bind', '127.0.0.1', '--port', str(self.gw_port)],
            cwd=ROOT, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
        ready(self.gw_address)

    @property
    def hot_address(self):
        return f'127.0.0.1:{self.hot_port}'

    @property
    def gw_address(self):
        return f'127.0.0.1:{self.gw_port}'

    def test_full_acceptance_narrative_with_forced_kill(self):
        self.start_hot()
        self.start_gateway()
        # First confirm ordinary rows, then the 2048-frame sweep.
        for n in range(1, 9):
            self.assertEqual(request(self.hot_address, '/append',
                                     {'body': f'plain-{n}'})['seq'], n)
        frames = [frame(n) for n in range(BATCH_FRAMES)]
        interval = request(self.hot_address, '/append-batch',
                           {'device': 'probe-a', 'id': 'sweep-1', 'frames': frames})
        self.assertEqual(interval, {'first': 9, 'last': 8 + BATCH_FRAMES})
        path = '/batches/probe-a/sweep-1'

        # Archive through every page except the batch's last page.
        head = 8 + BATCH_FRAMES
        held_back_cutoff = ((head + PAGE - 1) // PAGE - 1) * PAGE
        while request(self.hot_address, uri(0, 0))['cutoff'] < held_back_cutoff:
            request(self.gw_address, '/archive', {})
        cutoff = request(self.hot_address, uri(0, 0))['cutoff']
        self.assertEqual(cutoff, held_back_cutoff)
        code, _ = call(lambda: request(self.cold_addr, path))
        self.assertEqual(code, 404)
        # The held-back last page does not stop new plain appends.
        late_seq = request(self.hot_address, '/append', {'body': 'late-plain'})['seq']
        self.assertEqual(late_seq, 9 + BATCH_FRAMES)

        # Make the final page durable in cold storage directly (the gateway receipt
        # is then discarded by killing both processes before they can trim hot).
        page = request(self.hot_address, '/export')
        self.assertEqual((page['start'], page['end']),
                         (held_back_cutoff, 8 + BATCH_FRAMES + 1))
        self.assertEqual(len(page['batches']), 1)
        descriptor = page['batches'][0]
        self.assertEqual((descriptor['device'], descriptor['id']), ('probe-a', 'sweep-1'))
        receipt = request(self.cold_addr, '/ingest',
                          {'start': page['start'], 'rows': page['rows'],
                           'batches': page['batches']})
        self.assertEqual(receipt['end'], 8 + BATCH_FRAMES + 1)

        # Forcibly kill gateway and hot; cold must now serve the batch alone.
        self.gw.kill()
        self.gw.wait(timeout=5)
        self.gw = None
        self.hot.kill()
        self.hot.wait(timeout=5)
        self.hot = None
        code, streamed = read_ndjson(self.cold_addr, path)
        self.assertEqual(code, 200)
        self.assertEqual(streamed, [[9 + n, frames[n]] for n in range(BATCH_FRAMES)])

        # Reopen with the same arguments; replay the batch and a swapped variant.
        self.start_hot()
        self.start_gateway()
        code, replay = call(lambda: request(
            self.hot_address, '/append-batch',
            {'device': 'probe-a', 'id': 'sweep-1', 'frames': frames}))
        self.assertEqual((code, replay), (200, interval))
        swapped = list(frames)
        swapped[2], swapped[3] = swapped[3], swapped[2]
        code, _ = call(lambda: request(
            self.hot_address, '/append-batch',
            {'device': 'probe-a', 'id': 'sweep-1', 'frames': swapped}))
        self.assertEqual(code, 409)
        self.assertEqual(request(self.hot_address, uri(0, 0))['head'], late_seq)

        # Retrying the final archive keeps the original sequences and bodies.
        result = request(self.gw_address, '/archive', {})
        self.assertEqual(result['cutoff'], 8 + BATCH_FRAMES + 1)
        # The previously appended plain row archives next, independently of the batch.
        result = request(self.gw_address, '/archive', {})
        self.assertEqual(result['cutoff'], late_seq)

        # Another plain row, archived while a batch stream is paused by backpressure.
        extra = request(self.hot_address, '/append', {'body': 'final-plain'})['seq']
        sock = raw_get(self.cold_addr, path)
        code, _headers, leftover = read_headers(sock)
        self.assertEqual(code, 200)
        buffer = bytearray(leftover)
        while b'\n' not in buffer:
            buffer += sock.recv(4096)
        first_line, buffer = split_line(buffer)
        self.assertEqual(json.loads(first_line), [9, frames[0]])
        time.sleep(0.3)
        started = time.monotonic()
        self.assertEqual(request(self.gw_address, '/archive', {})['cutoff'], extra)
        self.assertLess(time.monotonic() - started, 2.0)
        rows = [json.loads(first_line)]
        while True:
            if b'\n' in buffer:
                line, buffer = split_line(buffer)
                rows.append(json.loads(line))
                continue
            chunk = sock.recv(65536)
            if not chunk:
                break
            buffer += chunk
        sock.close()
        self.assertEqual(len(rows), BATCH_FRAMES)
        self.assertEqual(rows, [[9 + n, frames[n]] for n in range(BATCH_FRAMES)])

        # Gateway paging still returns every original row across the boundary.
        paged = []
        head = request(self.gw_address, uri(0, 0))['head']
        for start in range(0, head, PAGE):
            paged.extend(request(self.gw_address,
                                 uri(start, min(start + PAGE, head)))['rows'])
        expected = [[n, f'plain-{n}'] for n in range(1, 9)]
        expected += [[9 + n, frames[n]] for n in range(BATCH_FRAMES)]
        expected += [[9 + BATCH_FRAMES, 'late-plain'], [extra, 'final-plain']]
        self.assertEqual(paged, expected)
        self.assertEqual(fingerprint(paged), fingerprint(expected))


def free_port():
    with socket.socket() as sock:
        sock.bind(('127.0.0.1', 0))
        return sock.getsockname()[1]


if __name__ == '__main__':
    unittest.main()
