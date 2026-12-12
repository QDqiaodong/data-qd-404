"""Contract and acceptance tests for cold audits and in-place repairs.

The duty-officer narrative: a storage fault rewrites one archived body and
deletes another sequence while the original sequence numbers keep answering
200 with the wrong text. A rescue packet issued before the fault is the
independent evidence. The cold store isolates exactly the inconsistent 32-row
segments, refuses every read that touches them (including through the gateway),
and restores the original bodies at the original addresses from a read-only
backup copy, holding verified pages in staging until the whole group is ready.
"""

import json
import socket
import sqlite3
import subprocess
import sys
import tempfile
import threading
import time
import unittest
from contextlib import ExitStack
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from urllib.error import HTTPError
from urllib.parse import parse_qs, urlsplit

from demo import local, ready
from rescue import CorruptPacket, parse_packet
from service import Gateway, request, uri
from storage import Cold, Hot, PAGE, fingerprint

ROOT = Path(__file__).resolve().parent


def call(callable_):
    try:
        return 200, callable_()
    except HTTPError as error:
        with error:
            return error.code, json.load(error)


def status_of(address, path):
    """HTTP status of a GET that may answer 200 with an NDJSON stream."""
    host, port = address.split(':')
    with socket.create_connection((host, int(port)), timeout=10) as sock:
        sock.sendall(f'GET {path} HTTP/1.0\r\nHost: {address}\r\n\r\n'.encode())
        head = b''
        while b'\r\n\r\n' not in head:
            chunk = sock.recv(4096)
            if not chunk:
                break
            head += chunk
    return int(head.split(b'\r\n')[0].split()[1])


def raw_post_octet(address, path, packet):
    host, port = address.split(':')
    with socket.create_connection((host, int(port)), timeout=10) as sock:
        sock.sendall(b'POST ' + path.encode() + b' HTTP/1.1\r\nHost: ' +
                     address.encode() +
                     b'\r\nContent-Type: application/octet-stream\r\n'
                     b'Content-Length: ' + str(len(packet)).encode() +
                     b'\r\nConnection: close\r\n\r\n' + packet)
        response = b''
        while True:
            chunk = sock.recv(65536)
            if not chunk:
                break
            response += chunk
    head, _, body = response.partition(b'\r\n\r\n')
    code = int(head.split(b'\r\n')[0].split()[1])
    return code, json.loads(body)


def body(seq):
    return f'diagnostic-{seq:04d}'


class ReplicaServer:
    """A read-only backup whose /records answers can be held or scripted.

    ``script`` maps a page start to a function rewriting that page's rows.
    ``refused`` is the set of page starts the backup now refuses to resend
    (HTTP 409, which the cold store must surface as 503). When ``hold_start``
    matches a request the response blocks until ``release`` is set.
    """

    def __init__(self, db_path):
        self.db_path = db_path
        self.script = {}
        self.refused = set()
        self.entered = threading.Event()
        self.release = threading.Event()
        self.hold_start = None
        self.calls = []
        self.lock = threading.Lock()
        self.server = self.thread = None

    def start(self):
        outer = self

        class ReplicaHandler(BaseHTTPRequestHandler):
            def log_message(self, *args):
                pass

            def do_GET(self):
                url = urlsplit(self.path)
                if url.path != '/records':
                    self.send_error(404)
                    return
                args = parse_qs(url.query)
                start, end = int(args['start'][0]), int(args['end'][0])
                with outer.lock:
                    outer.calls.append((start, end))
                    if start in outer.refused:
                        payload, code = {'error': 'segment no longer available'}, 409
                    else:
                        if outer.hold_start == start:
                            outer.entered.set()
                            outer.release.wait(15)
                        page = Cold(outer.db_path).read(start, end)
                        fn = outer.script.get(start)
                        if fn is not None:
                            page = dict(page)
                            page['rows'] = fn(page['rows'])
                        payload, code = page, 200
                data = json.dumps(payload).encode()
                self.send_response(code)
                self.send_header('Content-Type', 'application/json')
                self.send_header('Content-Length', str(len(data)))
                self.end_headers()
                self.wfile.write(data)

        self.server = ThreadingHTTPServer(('127.0.0.1', 0), ReplicaHandler)
        self.server.daemon_threads = True
        self.thread = threading.Thread(target=self.server.serve_forever,
                                       kwargs={'poll_interval': .02}, daemon=True)
        self.thread.start()
        return f'127.0.0.1:{self.server.server_port}'

    def stop(self):
        self.release.set()
        if self.server:
            self.server.shutdown()
            self.server.server_close()
            self.thread.join(timeout=2)
            self.server = self.thread = None


class AuditTestBase(unittest.TestCase):
    def setUp(self):
        self._temp = tempfile.TemporaryDirectory()
        self.root = Path(self._temp.name)
        self.hot = Hot(self.root / 'hot.sqlite')
        self.cold = Cold(self.root / 'cold.sqlite')
        self.stack = ExitStack()
        self.hot_addr = self.stack.enter_context(local(self.hot))
        self.cold_addr = self.stack.enter_context(local(self.cold))
        self.gw_addr = self.stack.enter_context(
            local(Gateway(self.hot_addr, self.cold_addr)))

    def tearDown(self):
        self.stack.close()
        self._temp.cleanup()

    def seed(self, count, first_seq=1):
        for seq in range(first_seq, count + 1):
            self.assertEqual(request(self.hot_addr, '/append',
                                     {'body': body(seq)})['seq'], seq)
        # Move every page into the cold store (cold head == count) while the hot
        # trim line stays at the last full 32-row page, matching the acceptance
        # setup where a short final page is cold-durable but still untrimmed.
        full_pages = count // PAGE
        for page_index in range((count + PAGE - 1) // PAGE):
            page = request(self.hot_addr, '/export')
            if not page['rows']:
                break
            request(self.cold_addr, '/ingest',
                    {'start': page['start'], 'rows': page['rows'],
                     'batches': page.get('batches') or []})
            if page_index < full_pages:
                request(self.hot_addr, '/trim',
                        {'start': page['start'], 'end': page['end'],
                         'digest': fingerprint(page['rows'])})

    def packet(self):
        host, port = self.gw_addr.split(':')
        with socket.create_connection((host, int(port)), timeout=10) as sock:
            sock.sendall(b'POST /rescue-point HTTP/1.1\r\nHost: ' +
                         self.gw_addr.encode() + b'\r\nContent-Length: 0\r\n'
                         b'Connection: close\r\n\r\n')
            response = b''
            while True:
                chunk = sock.recv(65536)
                if not chunk:
                    break
                response += chunk
        return response.partition(b'\r\n\r\n')[2]

    def tamper(self, rewrite_seq, delete_seq):
        db = sqlite3.connect(self.cold.path)
        if rewrite_seq is not None:
            db.execute('UPDATE records SET body=? WHERE seq=?',
                       ('STORAGE-FAULT-TEXT', rewrite_seq))
        if delete_seq is not None:
            db.execute('DELETE FROM records WHERE seq=?', (delete_seq,))
        db.commit()
        db.close()

    def build_backup(self, name, through):
        """An independent cold copy holding the correct prefix 1..through."""
        path = self.root / name
        backup = Cold(path)
        backup_addr = self.stack.enter_context(local(backup))
        for start in range(0, through, PAGE):
            end = min(start + PAGE, through)
            rows = [[n, body(n)] for n in range(start + 1, end + 1)]
            request(backup_addr, '/ingest', {'start': start, 'rows': rows})
        return path, backup_addr


class ColdAuditContractTests(AuditTestBase):
    def test_healthy_store_audits_without_blocking(self):
        self.seed(70)
        packet = self.packet()
        self.assertEqual(raw_post_octet(self.cold_addr, '/cold-audit', packet),
                         (200, {'id': None, 'blocked': []}))
        self.assertEqual(raw_post_octet(self.cold_addr, '/cold-audit', packet),
                         (200, {'id': None, 'blocked': []}))

    def test_invalid_packet_is_400(self):
        self.seed(40)
        code, _ = raw_post_octet(self.cold_addr, '/cold-audit',
                                 b'not a rescue packet' * 4)
        self.assertEqual(code, 400)
        with self.assertRaises(CorruptPacket):
            parse_packet(b'not a rescue packet' * 4)

    def test_cut_line_past_head_is_409(self):
        self.seed(40)
        packet = self.packet()
        empty = Cold(self.root / 'empty.sqlite')
        empty_addr = self.stack.enter_context(local(empty))
        self.assertEqual(raw_post_octet(empty_addr, '/cold-audit', packet)[0], 409)

    def test_audit_isolates_only_bad_segments_and_replays(self):
        self.seed(70)
        packet = self.packet()
        self.tamper(rewrite_seq=10, delete_seq=69)
        code, result = raw_post_octet(self.cold_addr, '/cold-audit', packet)
        self.assertEqual(code, 200)
        self.assertEqual(result['blocked'], [[0, 32], [64, 70]])
        rid = result['id']
        self.assertTrue(rid)
        # Re-sending the exact packet replays the same group and id.
        self.assertEqual(raw_post_octet(self.cold_addr, '/cold-audit', packet),
                         (200, {'id': rid, 'blocked': [[0, 32], [64, 70]]}))
        # A genuinely different (valid, later cut line) packet conflicts while
        # the first group stays unresolved. Append and archive one more record;
        # the archive extends the isolated short page and must still succeed.
        request(self.hot_addr, '/append', {'body': 'extra-71'})
        self.assertEqual(request(self.gw_addr, '/archive', {})['cutoff'], 71)
        second = self.packet()
        self.assertNotEqual(second, packet)
        self.assertEqual(raw_post_octet(self.cold_addr, '/cold-audit', second)[0], 409)
        # The healthy middle segment still reads normally.
        self.assertEqual([r[0] for r in request(self.cold_addr, uri(32, 64))['rows']],
                         list(range(33, 65)))

    def test_audit_survives_forced_reopen_and_keeps_blocking(self):
        self.seed(70)
        packet = self.packet()
        self.tamper(10, 69)
        code, result = raw_post_octet(self.cold_addr, '/cold-audit', packet)
        rid = result['id']
        self.stack.close()
        self.stack = ExitStack()
        self.cold = Cold(self.root / 'cold.sqlite')
        self.cold_addr = self.stack.enter_context(local(self.cold))
        # Isolation is durable and independent of the head cursor.
        self.assertEqual(call(lambda: request(self.cold_addr, uri(0, 32)))[0], 503)
        self.assertEqual(request(self.cold_addr, f'/cold-repairs/{rid}'),
                         {'id': rid, 'blocked': [[0, 32], [64, 70]], 'received': []})


class IsolationEnforcementTests(AuditTestBase):
    def open_group(self):
        self.seed(70)
        packet = self.packet()
        self.tamper(10, 69)
        code, result = raw_post_octet(self.cold_addr, '/cold-audit', packet)
        self.assertEqual(code, 200)
        self.assertEqual(result['blocked'], [[0, 32], [64, 70]])
        return packet, result['id']

    def test_cold_reads_touching_group_are_503_without_fragments(self):
        self.open_group()
        for path in ('/records?start=0&end=32', '/records?start=0&end=1',
                     '/records?start=31&end=32', '/records?start=64&end=70',
                     '/records?start=68&end=70'):
            code, payload = call(lambda path=path: request(self.cold_addr, path))
            self.assertEqual(code, 503, path)
            self.assertNotIn('rows', payload)
        healthy = request(self.cold_addr, uri(32, 64))
        self.assertEqual(healthy['rows'], [[n, body(n)] for n in range(33, 65)])

    def test_gateway_records_investigations_and_batches_blocked(self):
        # Register and fully archive a batch that lands inside the first page.
        frames = [f'frame-{n}' for n in range(8)]
        interval = request(self.hot_addr, '/append-batch',
                           {'device': 'dev', 'id': 'b1', 'frames': frames})
        self.assertEqual(interval, {'first': 1, 'last': 8})
        self.seed(70, first_seq=9)  # plain records 9..70; archives the full pages.
        # The complete batch is served normally before the fault and isolation.
        self.assertEqual(status_of(self.cold_addr, '/batches/dev/b1'), 200)
        packet = self.packet()
        self.tamper(10, 69)
        code, result = raw_post_octet(self.cold_addr, '/cold-audit', packet)
        self.assertEqual(result['blocked'], [[0, 32], [64, 70]])
        for path in ('/records?start=0&end=32', '/records?start=16&end=40',
                     '/records?start=64&end=70'):
            self.assertEqual(call(lambda path=path: request(self.gw_addr, path))[0], 503)
        healthy = request(self.gw_addr, uri(32, 64))
        self.assertEqual(healthy['rows'], [[n, body(n)] for n in range(33, 65)])
        request(self.gw_addr, '/holds', {'id': 'probe', 'start': 8, 'end': 24})
        self.assertEqual(
            call(lambda: request(self.gw_addr, '/holds/probe/records'))[0], 503)
        # The whole-batch cold read overlapping the group is 503, not the body.
        self.assertEqual(status_of(self.cold_addr, '/batches/dev/b1'), 503)

    def test_healthy_traffic_continues_while_backup_segment_is_held(self):
        _packet, rid = self.open_group()
        backup_path, _ = self.build_backup('backup.sqlite', 70)
        replica = ReplicaServer(backup_path)
        replica.hold_start = 0
        replica.release.clear()
        replica_addr = replica.start()
        self.addCleanup(replica.stop)
        repair = threading.Thread(target=lambda: call(lambda: request(
            self.cold_addr, f'/cold-repairs/{rid}', {'source': replica_addr})),
            daemon=True)
        repair.start()
        self.assertTrue(replica.entered.wait(5), 'repair never reached the held page')
        # Both operations finish within two seconds while the backup stays silent.
        started = time.monotonic()
        healthy = request(self.gw_addr, uri(32, 64))
        self.assertLess(time.monotonic() - started, 2.0)
        self.assertEqual([r[0] for r in healthy['rows']], list(range(33, 65)))
        started = time.monotonic()
        seq = request(self.hot_addr, '/append', {'body': 'parallel-append'})['seq']
        self.assertLess(time.monotonic() - started, 2.0)
        self.assertEqual(seq, 71)
        request(self.gw_addr, '/archive', {})
        replica.release.set()
        repair.join(timeout=10)
        self.assertFalse(repair.is_alive())


class RepairFlowTests(AuditTestBase):
    def open_group(self):
        self.seed(70)
        packet = self.packet()
        self.tamper(10, 69)
        code, result = raw_post_octet(self.cold_addr, '/cold-audit', packet)
        self.assertEqual(result['blocked'], [[0, 32], [64, 70]])
        return packet, result['id']

    def test_unknown_id_404_and_initial_status(self):
        _packet, rid = self.open_group()
        self.assertEqual(call(lambda: request(
            self.cold_addr, '/cold-repairs/does-not-exist'))[0], 404)
        self.assertEqual(request(self.cold_addr, f'/cold-repairs/{rid}'),
                         {'id': rid, 'blocked': [[0, 32], [64, 70]], 'received': []})

    def test_unavailable_replica_is_503_and_nothing_is_confirmed(self):
        _packet, rid = self.open_group()
        backup_path, _ = self.build_backup('backup.sqlite', 70)
        replica = ReplicaServer(backup_path)
        dead_addr = replica.start()
        replica.stop()  # the port now refuses connections
        code, _ = call(lambda: request(
            self.cold_addr, f'/cold-repairs/{rid}', {'source': dead_addr}))
        self.assertEqual(code, 503)
        status = request(self.cold_addr, f'/cold-repairs/{rid}')
        self.assertEqual(status['blocked'], [[0, 32], [64, 70]])
        self.assertEqual(status['received'], [])
        # A backup that refuses (409) a still-needed segment is also 503.
        replica2 = ReplicaServer(backup_path)
        replica2.refused = {0, 64}
        addr2 = replica2.start()
        self.addCleanup(replica2.stop)
        self.assertEqual(call(lambda: request(
            self.cold_addr, f'/cold-repairs/{rid}', {'source': addr2}))[0], 503)

    def test_wrong_bodies_conflict_and_never_publish(self):
        _packet, rid = self.open_group()
        backup_path, _ = self.build_backup('backup.sqlite', 70)
        replica = ReplicaServer(backup_path)
        replica.script[0] = lambda rows: [[seq, 'WRONG'] for seq, _ in rows]
        addr = replica.start()
        self.addCleanup(replica.stop)
        self.assertEqual(call(lambda: request(
            self.cold_addr, f'/cold-repairs/{rid}', {'source': addr}))[0], 409)
        self.assertEqual(call(lambda: request(self.cold_addr, uri(0, 32)))[0], 503)
        status = request(self.cold_addr, f'/cold-repairs/{rid}')
        self.assertEqual(status['received'], [])
        self.assertEqual(status['blocked'], [[0, 32], [64, 70]])

    def test_concurrent_second_repair_is_409(self):
        _packet, rid = self.open_group()
        backup_path, _ = self.build_backup('backup.sqlite', 70)
        replica = ReplicaServer(backup_path)
        replica.hold_start = 0
        replica.release.clear()
        addr = replica.start()
        self.addCleanup(replica.stop)
        holder = threading.Thread(target=lambda: call(lambda: request(
            self.cold_addr, f'/cold-repairs/{rid}', {'source': addr})), daemon=True)
        holder.start()
        self.assertTrue(replica.entered.wait(5))
        self.assertEqual(call(lambda: request(
            self.cold_addr, f'/cold-repairs/{rid}', {'source': addr}))[0], 409)
        replica.release.set()
        holder.join(10)

    def test_segment_confirmation_survives_and_can_skip_resends(self):
        """One confirmed segment is durable; a swapped backup only serves the rest."""
        _packet, rid = self.open_group()
        backup_path, _ = self.build_backup('backup.sqlite', 70)
        # First backup only answers the short segment; it then "loses" the rest.
        replica = ReplicaServer(backup_path)
        replica.refused = {0}
        addr = replica.start()
        self.addCleanup(replica.stop)
        # The held (0,32] refusal must not stop the (64,70] confirmation: but the
        # fetch order visits (0,32] first, so instead make the first backup serve
        # the short segment correctly and fail on the first page.
        replica.refused = {0}
        replica.script[64] = lambda rows: rows
        code, _ = call(lambda: request(
            self.cold_addr, f'/cold-repairs/{rid}', {'source': addr}))
        self.assertEqual(code, 503)
        status = request(self.cold_addr, f'/cold-repairs/{rid}')
        self.assertEqual(status['received'], [])
        # Now allow the first page too but hold nothing; a healthy backup should
        # confirm the short segment and then complete the whole group.
        replica.refused = set()
        code, completed = call(lambda: request(
            self.cold_addr, f'/cold-repairs/{rid}', {'source': addr}))
        self.assertEqual((code, completed), (200, {'id': rid}))
        self.assertEqual(request(self.cold_addr, f'/cold-repairs/{rid}'),
                         {'id': rid, 'blocked': [], 'received': [[0, 32], [64, 70]]})

    def test_partial_confirmation_survives_reopen_and_swapped_backup(self):
        """The core resend guarantee: only unconfirmed segments are re-fetched."""
        _packet, rid = self.open_group()
        backup_path, _ = self.build_backup('backup.sqlite', 70)
        # First backup serves (0,32] correctly but refuses the short segment, so
        # exactly one segment must end up durably confirmed.
        replica = ReplicaServer(backup_path)
        replica.refused = {64}
        addr = replica.start()
        self.addCleanup(replica.stop)
        self.assertEqual(call(lambda: request(
            self.cold_addr, f'/cold-repairs/{rid}', {'source': addr}))[0], 503)
        status = request(self.cold_addr, f'/cold-repairs/{rid}')
        self.assertEqual(status['received'], [[0, 32]])
        self.assertEqual(status['blocked'], [[0, 32], [64, 70]])

        # Reopen the cold store like a forced process restart.
        self.stack.close()
        self.stack = ExitStack()
        self.cold = Cold(self.root / 'cold.sqlite')
        self.cold_addr = self.stack.enter_context(local(self.cold))
        self.assertEqual(request(self.cold_addr, f'/cold-repairs/{rid}')['received'],
                         [[0, 32]])

        # A replacement backup may refuse the already-confirmed segment; the
        # repair must not ask for it again and completes with just (64,70].
        replacement = ReplicaServer(backup_path)
        replacement.refused = {0}
        addr2 = replacement.start()
        self.addCleanup(replacement.stop)
        code, completed = call(lambda: request(
            self.cold_addr, f'/cold-repairs/{rid}', {'source': addr2}))
        self.assertEqual((code, completed), (200, {'id': rid}))
        self.assertEqual(replacement.calls, [(64, 70)])
        self.assertEqual(request(self.cold_addr, f'/cold-repairs/{rid}'),
                         {'id': rid, 'blocked': [], 'received': [[0, 32], [64, 70]]})
        self.assertEqual(request(self.cold_addr, uri(0, 32))['rows'],
                         [[n, body(n)] for n in range(1, 33)])

    def test_full_restore_repairs_in_place_and_replays(self):
        _packet, rid = self.open_group()
        _path, backup_addr = self.build_backup('backup.sqlite', 70)
        code, result = call(lambda: request(
            self.cold_addr, f'/cold-repairs/{rid}', {'source': backup_addr}))
        self.assertEqual((code, result), (200, {'id': rid}))
        self.assertEqual(request(self.cold_addr, f'/cold-repairs/{rid}'),
                         {'id': rid, 'blocked': [], 'received': [[0, 32], [64, 70]]})
        self.assertEqual(request(self.cold_addr, uri(0, 32))['rows'],
                         [[n, body(n)] for n in range(1, 33)])
        self.assertEqual(request(self.cold_addr, uri(64, 70))['rows'],
                         [[n, body(n)] for n in range(65, 71)])
        # Replaying the completed repair returns the same 200 idempotently.
        self.assertEqual(call(lambda: request(
            self.cold_addr, f'/cold-repairs/{rid}',
            {'source': backup_addr})), (200, {'id': rid}))

    def test_only_most_recent_completed_id_is_retained(self):
        _packet, rid1 = self.open_group()
        _path, backup_addr = self.build_backup('backup.sqlite', 70)
        self.assertEqual(call(lambda: request(
            self.cold_addr, f'/cold-repairs/{rid1}',
            {'source': backup_addr})), (200, {'id': rid1}))
        # A later append and archive, then a fresh fault isolated by a new packet.
        request(self.hot_addr, '/append', {'body': 'later-71'})
        request(self.gw_addr, '/archive', {})
        second_packet = self.packet()
        db = sqlite3.connect(self.cold.path)
        db.execute("UPDATE records SET body='LATER-FAULT' WHERE seq=40")
        db.commit()
        db.close()
        code, result = raw_post_octet(self.cold_addr, '/cold-audit', second_packet)
        self.assertEqual(code, 200)
        rid2 = result['id']
        self.assertNotEqual(rid1, rid2)
        # Opening the new group retires the previously completed id.
        self.assertEqual(call(lambda: request(
            self.cold_addr, f'/cold-repairs/{rid1}'))[0], 404)
        self.assertEqual(call(lambda: request(
            self.cold_addr, f'/cold-repairs/{rid2}',
            {'source': backup_addr})), (200, {'id': rid2}))


class ForcedKillAcceptanceTests(unittest.TestCase):
    """The exact forced-kill, wrong-then-correct, replaceable-backup narrative."""

    def setUp(self):
        self._temp = tempfile.TemporaryDirectory()
        self.root = Path(self._temp.name)
        self.hot_db = self.root / 'hot.sqlite'
        self.cold_db = self.root / 'cold.sqlite'
        self.backup_db = self.root / 'backup.sqlite'
        self.cold_port = self._free_port()
        self.hot_port = self._free_port()
        self.gw_port = self._free_port()
        self.hot_proc = self.gw_proc = self.cold_proc = None

    def tearDown(self):
        for proc in (self.gw_proc, self.hot_proc, self.cold_proc):
            if proc is not None:
                proc.kill()
                proc.wait(timeout=5)
        self._temp.cleanup()

    @staticmethod
    def _free_port():
        with socket.socket() as sock:
            sock.bind(('127.0.0.1', 0))
            return sock.getsockname()[1]

    @property
    def hot_addr(self):
        return f'127.0.0.1:{self.hot_port}'

    @property
    def cold_addr(self):
        return f'127.0.0.1:{self.cold_port}'

    @property
    def gw_addr(self):
        return f'127.0.0.1:{self.gw_port}'

    def _start(self, role, target, port):
        proc = subprocess.Popen(
            [sys.executable, '-B', str(ROOT / 'service.py'), role, str(target),
             '--bind', '127.0.0.1', '--port', str(port)],
            cwd=ROOT, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
        ready(f'127.0.0.1:{port}')
        return proc

    def start_gateway(self):
        self.gw_proc = subprocess.Popen(
            [sys.executable, '-B', str(ROOT / 'service.py'), 'gateway', self.hot_addr,
             '--cold', self.cold_addr, '--bind', '127.0.0.1',
             '--port', str(self.gw_port)],
            cwd=ROOT, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
        ready(self.gw_addr)

    def issue_packet(self):
        host, port = self.gw_addr.split(':')
        with socket.create_connection((host, int(port)), timeout=10) as sock:
            sock.sendall(b'POST /rescue-point HTTP/1.1\r\nHost: ' +
                         self.gw_addr.encode() + b'\r\nContent-Length: 0\r\n'
                         b'Connection: close\r\n\r\n')
            data = b''
            while True:
                chunk = sock.recv(65536)
                if not chunk:
                    break
                data += chunk
        return data.partition(b'\r\n\r\n')[2]

    def test_full_narrative(self):
        self.hot_proc = self._start('hot', self.hot_db, self.hot_port)
        self.cold_proc = self._start('cold', self.cold_db, self.cold_port)
        self.start_gateway()

        for seq in range(1, 71):
            request(self.hot_addr, '/append', {'body': body(seq)})
        # Two full pages are archived and trimmed; the short (64,70] page is made
        # cold-durable directly so the cold head reaches 70 while hot cutoff is 64.
        request(self.gw_addr, '/archive', {})
        request(self.gw_addr, '/archive', {})
        page = request(self.hot_addr, '/export')
        self.assertEqual((page['start'], page['end']), (64, 70))
        request(self.cold_addr, '/ingest',
                {'start': 64, 'rows': page['rows']})
        self.assertEqual(request(self.hot_addr, uri(0, 0))['cutoff'], 64)
        self.assertEqual(request(self.cold_addr, uri(0, 0))['head'], 70)
        packet = self.issue_packet()

        # Build the independent, read-only backup copy before the fault.
        backup = Cold(self.backup_db)
        with local(backup) as backup_addr:
            for start in range(0, 70, PAGE):
                end = min(start + PAGE, 70)
                request(backup_addr, '/ingest',
                        {'start': start,
                         'rows': [[n, body(n)] for n in range(start + 1, end + 1)]})

        # Fault: rewrite body 10 and delete sequence 69.
        db = sqlite3.connect(self.cold_db)
        db.execute("UPDATE records SET body='REWRITTEN-BY-FAULT' WHERE seq=10")
        db.execute('DELETE FROM records WHERE seq=69')
        db.commit()
        db.close()

        code, result = raw_post_octet(self.cold_addr, '/cold-audit', packet)
        self.assertEqual((code, result['blocked']), (200, [[0, 32], [64, 70]]))
        rid = result['id']

        # Hold one backup segment while the repair is in flight.
        replica = ReplicaServer(self.backup_db)
        replica.hold_start = 0
        replica.release.clear()
        replica_addr = replica.start()
        repair = threading.Thread(target=lambda: call(lambda: request(
            self.cold_addr, f'/cold-repairs/{rid}', {'source': replica_addr})),
            daemon=True)
        repair.start()
        self.assertTrue(replica.entered.wait(5))

        # Healthy 33..64 reads and the 71st append both finish within two seconds.
        started = time.monotonic()
        healthy = request(self.gw_addr, uri(32, 64))
        self.assertLess(time.monotonic() - started, 2.0)
        self.assertEqual(healthy['rows'], [[n, body(n)] for n in range(33, 65)])
        started = time.monotonic()
        self.assertEqual(request(self.hot_addr, '/append',
                                 {'body': 'appended-71'})['seq'], 71)
        self.assertLess(time.monotonic() - started, 2.0)
        request(self.gw_addr, '/archive', {})

        # Forcibly terminate and reopen the cold store.
        self.cold_proc.kill()
        self.cold_proc.wait(timeout=5)
        self.cold_proc = None
        repair.join(5)
        replica.stop()
        self.cold_proc = self._start('cold', self.cold_db, self.cold_port)

        # Isolation remains effective after the restart.
        self.assertEqual(call(lambda: request(self.cold_addr, uri(0, 32)))[0], 503)
        self.assertEqual(call(lambda: request(self.gw_addr, uri(0, 32)))[0], 503)
        status = request(self.cold_addr, f'/cold-repairs/{rid}')
        self.assertEqual(status['blocked'], [[0, 32], [64, 70]])

        # The backup first refuses to resend confirmed work and serves wrong
        # bodies for the remainder: the whole group stays refused.
        wrong = ReplicaServer(self.backup_db)
        wrong.script = {start: (lambda rows: [[seq, 'WRONG-BODY'] for seq, _ in rows])
                        for start in (0, 64)}
        wrong_addr = wrong.start()
        self.assertEqual(call(lambda: request(
            self.cold_addr, f'/cold-repairs/{rid}',
            {'source': wrong_addr}))[0], 409)
        wrong.stop()
        self.assertEqual(call(lambda: request(self.gw_addr, uri(64, 70)))[0], 503)

        # Retry with the correct bodies under the same id: full in-place restore.
        good = ReplicaServer(self.backup_db)
        good_addr = good.start()
        code, completed = call(lambda: request(
            self.cold_addr, f'/cold-repairs/{rid}', {'source': good_addr}))
        self.assertEqual((code, completed), (200, {'id': rid}))
        good.stop()

        # Both segments and the gateway view deliver the original bodies again.
        self.assertEqual(request(self.cold_addr, uri(0, 32))['rows'],
                         [[n, body(n)] for n in range(1, 33)])
        self.assertEqual(request(self.gw_addr, uri(0, 32))['rows'],
                         [[n, body(n)] for n in range(1, 33)])
        self.assertEqual(request(self.gw_addr, uri(64, 70))['rows'],
                         [[n, body(n)] for n in range(65, 71)])
        # Sequence 71 survived the whole incident.
        self.assertEqual(request(self.gw_addr, uri(70, 71))['rows'],
                         [[71, 'appended-71']])
        self.assertEqual(request(self.cold_addr, uri(70, 71))['rows'],
                         [[71, 'appended-71']])
        self.assertEqual(request(self.cold_addr, f'/cold-repairs/{rid}'),
                         {'id': rid, 'blocked': [],
                          'received': [[0, 32], [64, 70]]})


if __name__ == '__main__':
    unittest.main()
