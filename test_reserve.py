"""Acceptance and contract tests for the --capture-reserve emergency path.

The full narrative follows the duty-officer scenario: a maintenance connection
holds the main hot SQLite write lock for the whole incident, urgent /append
traffic is confirmed from a separate emergency store against a bounded reserve,
archive pages mix pre-lock and emergency records, the gateway and hot process
are forcibly killed after a cold commit but before its receipt, the reserve
occupancy survives the reopen while the lock is still held, and reconciliation
restores one contiguous log once the lock is released.
"""

import json
import socket
import sqlite3
import subprocess
import sys
import tempfile
import time
import unittest
from concurrent.futures import ThreadPoolExecutor
from contextlib import ExitStack
from pathlib import Path
from threading import Barrier
from urllib.error import HTTPError

from demo import local, ready
from service import request, uri
from storage import Cold, Hot, PAGE

ROOT = Path(__file__).resolve().parent


def call(callable_):
    try:
        return 200, callable_()
    except HTTPError as error:
        with error:
            return error.code, json.load(error)


def free_port():
    with socket.socket() as sock:
        sock.bind(('127.0.0.1', 0))
        return sock.getsockname()[1]


class ReserveAcceptanceTests(unittest.TestCase):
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
        self.locker = None

    def tearDown(self):
        for process in (self.gw, self.hot):
            if process is not None:
                process.kill()
                process.wait(timeout=5)
        if self.locker is not None:
            self.locker.close()
        self.stack.close()
        self._temp.cleanup()

    @property
    def hot_address(self):
        return f'127.0.0.1:{self.hot_port}'

    @property
    def gw_address(self):
        return f'127.0.0.1:{self.gw_port}'

    def start_hot(self, reserve=2):
        command = [sys.executable, '-B', str(ROOT / 'service.py'), 'hot',
                   str(self.hot_db), '--bind', '127.0.0.1',
                   '--port', str(self.hot_port)]
        if reserve is not None:
            command += ['--capture-reserve', str(reserve)]
        self.hot = subprocess.Popen(command, cwd=ROOT,
                                    stdout=subprocess.DEVNULL,
                                    stderr=subprocess.DEVNULL)
        ready(self.hot_address)

    def start_gateway(self):
        self.gw = subprocess.Popen(
            [sys.executable, '-B', str(ROOT / 'service.py'), 'gateway',
             self.hot_address, '--cold', self.cold_addr,
             '--bind', '127.0.0.1', '--port', str(self.gw_port)],
            cwd=ROOT, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
        ready(self.gw_address)

    def hold_main_write_lock(self):
        # An independent maintenance connection, kept open for the whole test.
        self.locker = sqlite3.connect(self.hot_db)
        self.locker.execute('BEGIN IMMEDIATE')

    def release_main_write_lock(self):
        self.locker.rollback()
        self.locker.close()
        self.locker = None

    def append(self, text, address=None):
        return request(address or self.hot_address, '/append', {'body': text})

    def test_full_narrative_with_forced_kill_and_reopen_under_lock(self):
        self.start_hot(reserve=2)
        self.start_gateway()

        # Archive the first page; then fill the pre-lock log through seq 63,
        # with sequences 61-63 registered as one batch.
        for seq in range(1, 33):
            self.assertEqual(self.append(f'diag-{seq:03d}')['seq'], seq)
        self.assertEqual(request(self.gw_address, '/archive', {})['cutoff'], 32)
        for seq in range(33, 61):
            self.assertEqual(self.append(f'diag-{seq:03d}')['seq'], seq)
        batch = request(self.hot_address, '/append-batch',
                        {'device': 'probe-a', 'id': 'sweep-1',
                         'frames': [f'frame-61', 'frame-62', 'frame-63']})
        self.assertEqual(batch, {'first': 61, 'last': 63})
        self.assertEqual(request(self.hot_address, uri(0, 0))['head'], 63)

        # The maintenance window starts and the write lock stays held from here.
        self.hold_main_write_lock()

        # Queries still return the pre-lock confirmed view under the lock.
        pre = request(self.gw_address, uri(48, 63))
        self.assertEqual(pre['head'], 63)
        self.assertEqual(pre['cutoff'], 32)
        self.assertEqual([row[0] for row in pre['rows']], list(range(49, 64)))

        # Two emergency appends take the continuous sequences 64 and 65.
        started = time.monotonic()
        self.assertEqual(self.append('urgent-64')['seq'], 64)
        self.assertLess(time.monotonic() - started, 2.0)
        self.assertEqual(self.append('urgent-65')['seq'], 65)
        # The reserve is full: 429, no sequence allocated.
        code, body = call(lambda: self.append('urgent-66'))
        self.assertEqual(code, 429, body)
        self.assertEqual(request(self.hot_address, uri(0, 0))['head'], 65)

        # A cross-boundary read covers archived, pre-lock unarchived and
        # emergency-confirmed rows in one stable view with head and cutoff. Each
        # hot read is at most a page, so the gateway view is paged and merged.
        first = request(self.gw_address, uri(24, 56))
        second = request(self.gw_address, uri(56, 64))
        self.assertEqual((first['cutoff'], first['head']), (32, 65))
        self.assertEqual((second['cutoff'], second['head']), (32, 65))
        view_rows = first['rows'] + second['rows']
        self.assertEqual([row[0] for row in view_rows], list(range(25, 65)))
        self.assertEqual(view_rows[-2:], [[63, 'frame-63'], [64, 'urgent-64']])
        # The second emergency record is read on its own page.
        tail = request(self.gw_address, uri(64, 65))
        self.assertEqual(tail['rows'], [[65, 'urgent-65']])
        view = {'cutoff': first['cutoff'], 'head': first['head'],
                'rows': view_rows + tail['rows']}
        again_first = request(self.gw_address, uri(24, 56))
        again_second = request(self.gw_address, uri(56, 64))
        self.assertEqual(again_first['rows'], first['rows'])
        self.assertEqual(again_second['rows'], second['rows'])

        # Archive page (32,64]: 32 rows, mixing pre-lock rows and emergency 64,
        # carrying the descriptor of batch probe-a/sweep-1 (last frame 63).
        page = request(self.hot_address, '/export')
        self.assertEqual((page['start'], page['end'], len(page['rows'])),
                         (32, 64, 32))
        self.assertEqual([row[0] for row in page['rows']], list(range(33, 65)))
        self.assertEqual(page['rows'][-1], [64, 'urgent-64'])
        descriptors = [(d['device'], d['id'], d['first_seq'], d['last_seq'])
                       for d in page['batches']]
        self.assertEqual(descriptors, [('probe-a', 'sweep-1', 61, 63)])

        # Simulate the gateway being killed after the cold commit but before the
        # cold response reaches it: ingest directly, then kill both processes.
        receipt = request(self.cold_addr, '/ingest',
                          {'start': 32, 'rows': page['rows'],
                           'batches': page['batches']})
        self.assertEqual(receipt['end'], 64)
        self.gw.kill()
        self.gw.wait(timeout=5)
        self.gw = None
        self.hot.kill()
        self.hot.wait(timeout=5)
        self.hot = None
        # The lock is still held by the independent maintenance connection.

        # Reopen with the same arguments while the write lock remains held.
        self.start_hot(reserve=2)
        self.start_gateway()

        # Previously successful appends stay queryable; the un-archived emergency
        # record (65) still occupies its reserve slot.
        reopened = request(self.gw_address, uri(56, 65))
        self.assertEqual((reopened['cutoff'], reopened['head']), (32, 65))
        self.assertEqual([row[0] for row in reopened['rows']],
                         list(range(57, 66)))
        self.assertEqual(reopened['rows'][-1], [65, 'urgent-65'])
        code, _ = call(lambda: self.append('still-full'))
        self.assertEqual(code, 429)

        # Retry the interrupted archive: the cold page is already durable, so the
        # idempotent ingest succeeds and exactly the page's reserve slot returns.
        started = time.monotonic()
        result = request(self.gw_address, '/archive', {})
        self.assertLess(time.monotonic() - started, 2.0)
        self.assertEqual(result['cutoff'], 64)
        self.assertEqual(request(self.hot_address, uri(0, 0))['cutoff'], 64)
        # Record 65 was not part of the cold page; it still holds one slot while
        # seq 64's slot was returned, so exactly one emergency slot is free.

        # Two simultaneous appends race for that single freed slot: exactly one
        # gets sequence 66, the other is refused with 429.
        barrier = Barrier(2)

        def contender(text):
            barrier.wait()
            return call(lambda: self.append(text))

        with ThreadPoolExecutor(max_workers=2) as pool:
            outcomes = list(pool.map(contender, ('race-a', 'race-b')))
        codes = sorted(code for code, _ in outcomes)
        self.assertEqual(codes, [200, 429], outcomes)
        winner = next(body for code, body in outcomes if code == 200)
        self.assertEqual(winner, {'seq': 66})
        winning_text = 'race-a' if outcomes[0][0] == 200 else 'race-b'
        self.assertEqual(request(self.hot_address, uri(0, 0))['head'], 66)

        # Archive the remaining two emergency records (65, 66) while still locked.
        result = request(self.gw_address, '/archive', {})
        self.assertEqual(result['cutoff'], 66)
        cold_rows = request(self.cold_addr, uri(60, 66))['rows']
        self.assertEqual(cold_rows,
                         [[61, 'frame-61'], [62, 'frame-62'], [63, 'frame-63'],
                          [64, 'urgent-64'], [65, 'urgent-65'],
                          [66, winning_text]])
        # The old batch descriptor was delivered with the earlier page and the
        # cold store serves the complete batch on its own.
        batch_rows = self._read_ndjson('/batches/probe-a/sweep-1')
        self.assertEqual(batch_rows,
                         [[61, 'frame-61'], [62, 'frame-62'], [63, 'frame-63']])

        # The maintenance window ends; reopen cleanly and verify the log is whole.
        self.release_main_write_lock()
        self.gw.kill()
        self.gw.wait(timeout=5)
        self.gw = None
        self.hot.kill()
        self.hot.wait(timeout=5)
        self.hot = None
        self.start_hot(reserve=2)
        self.start_gateway()

        # The first post-lock append triggers reconciliation into one contiguous
        # main log and takes the next sequence.
        self.assertEqual(self.append('post-67')['seq'], 67)
        state = request(self.hot_address, uri(0, 0))
        self.assertEqual((state['cutoff'], state['head']), (66, 67))
        # New writes and further archives keep advancing from the same sequence.
        self.assertEqual(request(self.gw_address, '/archive', {})['cutoff'], 67)
        self.assertEqual(self.append('post-68')['seq'], 68)
        self.assertEqual(request(self.gw_address, '/archive', {})['cutoff'], 68)
        # Page through the whole log; every sequence is present once in order.
        full_rows = []
        for start in range(0, 68, PAGE):
            chunk = request(self.gw_address,
                            uri(start, min(start + PAGE, 68)))
            full_rows.extend(chunk['rows'])
        self.assertEqual([row[0] for row in full_rows], list(range(1, 69)))
        self.assertEqual(full_rows[-2:],
                         [[67, 'post-67'], [68, 'post-68']])
        # The cold store retained the original bodies byte for byte.
        self.assertEqual(request(self.cold_addr, uri(32, 64))['rows'],
                         page['rows'])

    def _read_ndjson(self, path):
        host, port = self.cold_addr.split(':')
        with socket.create_connection((host, int(port)), timeout=10) as sock:
            sock.sendall(f'GET {path} HTTP/1.0\r\nHost: {self.cold_addr}\r\n\r\n'
                         .encode())
            data = b''
            while True:
                chunk = sock.recv(65536)
                if not chunk:
                    break
                data += chunk
        _, _, body = data.partition(b'\r\n\r\n')
        return [json.loads(line) for line in body.splitlines() if line]


class ReserveContractTests(unittest.TestCase):
    def setUp(self):
        self._temp = tempfile.TemporaryDirectory()
        self.root = Path(self._temp.name)
        self.hot_path = self.root / 'hot.sqlite'

    def tearDown(self):
        self._temp.cleanup()

    def test_disabled_reserve_keeps_original_behavior_under_lock(self):
        hot = Hot(self.hot_path)
        self.assertEqual(hot.append('one'), 1)
        locker = sqlite3.connect(self.hot_path)
        locker.execute('BEGIN IMMEDIATE')
        try:
            # Without the reserve a write probes and fails on the lock rather
            # than inventing an emergency sequence.
            with self.assertRaises(sqlite3.OperationalError):
                hot.append('two')
            self.assertEqual(hot.read(0, 32)['head'], 1)
        finally:
            locker.rollback()
            locker.close()
        self.assertEqual(hot.append('two'), 2)

    def test_reserve_validation(self):
        for bad in (0, 65, -1, '2', 1.0):
            with self.assertRaises(ValueError):
                Hot(self.root / f'hot-{bad}.sqlite', capture_reserve=bad)
        hot = Hot(self.hot_path, capture_reserve=64)
        locker = sqlite3.connect(self.hot_path)
        locker.execute('BEGIN IMMEDIATE')
        try:
            for seq in range(1, 65):
                self.assertEqual(hot.append(f'e-{seq}'), seq)
            from storage import ReserveFull
            with self.assertRaises(ReserveFull):
                hot.append('overflow')
        finally:
            locker.rollback()
            locker.close()

    def test_concurrent_contenders_share_the_last_slot(self):
        hot = Hot(self.hot_path, capture_reserve=4)
        locker = sqlite3.connect(self.hot_path)
        locker.execute('BEGIN IMMEDIATE')
        barrier = Barrier(8)
        try:
            def contender(n):
                barrier.wait()
                try:
                    return ('ok', hot.append(f'e-{n}'))
                except Exception as error:  # noqa: BLE001 - asserted below
                    return ('full', type(error).__name__)

            with ThreadPoolExecutor(max_workers=8) as pool:
                outcomes = list(pool.map(contender, range(8)))
        finally:
            locker.rollback()
            locker.close()
        seqs = sorted(seq for kind, seq in outcomes if kind == 'ok')
        self.assertEqual(seqs, [1, 2, 3, 4])
        self.assertEqual(sum(1 for kind, _ in outcomes if kind == 'full'), 4)
        self.assertEqual(hot.read(0, 32)['head'], 4)

    def test_reopened_store_recovers_occupancy_and_archives_then_reconciles(self):
        from storage import ReserveFull
        cold = Cold(self.root / 'cold.sqlite')
        hot = Hot(self.hot_path, capture_reserve=2)
        for seq in range(1, 4):
            hot.append(f'pre-{seq}')
        locker = sqlite3.connect(self.hot_path)
        locker.execute('BEGIN IMMEDIATE')
        self.assertEqual(hot.append('e-4'), 4)
        self.assertEqual(hot.append('e-5'), 5)
        with self.assertRaises(ReserveFull):
            hot.append('e-6')
        # Reopen under the still-held lock: the side store restores occupancy.
        reopened = Hot(self.hot_path, capture_reserve=2)
        self.assertEqual(reopened.read(0, 32)['head'], 5)
        with self.assertRaises(ReserveFull):
            reopened.append('e-6')
        page = reopened.export()
        self.assertEqual((page['start'], page['end']), (0, 5))
        receipt = cold.ingest(0, page['rows'], page['batches'])
        self.assertEqual(reopened.trim(0, 5, receipt['digest']), 5)
        # Both slots returned after the archive confirmation.
        self.assertEqual(reopened.append('e-6'), 6)
        locker.rollback()
        locker.close()
        self.assertEqual(reopened.append('after-7'), 7)
        merged = Hot(self.hot_path, capture_reserve=2)
        state = merged.read(0, 32)
        self.assertEqual((state['cutoff'], state['head']), (5, 7))
        self.assertEqual(merged.read(5, 7)['rows'],
                         [[6, 'e-6'], [7, 'after-7']])

    def test_rescue_point_and_export_include_emergency_rows(self):
        hot = Hot(self.hot_path, capture_reserve=2)
        for seq in range(1, 4):
            hot.append(f'pre-{seq}')
        locker = sqlite3.connect(self.hot_path)
        locker.execute('BEGIN IMMEDIATE')
        try:
            self.assertEqual(hot.append('urgent-4'), 4)
            self.assertEqual(hot.append('urgent-5'), 5)
            # The rescue snapshot is one consistent read across both stores.
            snapshot = hot.rescue_point()
            self.assertEqual((snapshot['cutoff'], snapshot['head']), (0, 5))
            self.assertEqual(snapshot['rows'],
                             [[1, 'pre-1'], [2, 'pre-2'], [3, 'pre-3'],
                              [4, 'urgent-4'], [5, 'urgent-5']])
            # Export merges pre-lock and emergency rows into one continuous page.
            page = hot.export()
            self.assertEqual(page['start'], 0)
            self.assertEqual([row[0] for row in page['rows']], [1, 2, 3, 4, 5])
            self.assertEqual(page['rows'][-1], [5, 'urgent-5'])
        finally:
            locker.rollback()
            locker.close()

    def test_main_database_is_never_modified_while_lock_is_held(self):
        cold = Cold(self.root / 'cold.sqlite')
        hot = Hot(self.hot_path, capture_reserve=2)
        for seq in range(1, 5):
            hot.append(f'pre-{seq}')
        locker = sqlite3.connect(self.hot_path)
        locker.execute('BEGIN IMMEDIATE')
        try:
            baseline_state = locker.execute(
                'SELECT cutoff,head FROM state').fetchone()
            baseline_rows = locker.execute(
                'SELECT seq,body FROM records ORDER BY seq').fetchall()
            hot.append('urgent-5')
            hot.append('urgent-6')
            page = hot.export()
            receipt = cold.ingest(page['start'], page['rows'], page['batches'])
            hot.trim(page['start'], page['end'], receipt['digest'])
            # Reads reflect the emergency archive cursor, but the locked main
            # database file is byte-for-byte unchanged in its logical contents.
            self.assertEqual(locker.execute(
                'SELECT cutoff,head FROM state').fetchone(), baseline_state)
            self.assertEqual(locker.execute(
                'SELECT seq,body FROM records ORDER BY seq').fetchall(),
                baseline_rows)
            self.assertEqual(hot.read(0, 32)['cutoff'], 6)
        finally:
            locker.rollback()
            locker.close()


if __name__ == '__main__':
    unittest.main()
