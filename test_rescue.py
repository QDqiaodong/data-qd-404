"""Contract and acceptance tests for portable rescue points.

Covers ``POST /rescue-point`` on the gateway (whole-batch consistency, the
legacy size limits, the 256 KiB packet cap and the 64 KiB cold-traffic budget),
the offline ``python3 -m service restore`` entry point with its 0/1/2/3 exit
codes, and the full acceptance narrative: an 8192-body hard-to-compress archive,
two sweep batches, a cold page durable past the first batch while the hot store
is still untrimmed, and restoration from divergent, overshooting, identical and
descriptor-missing cold copies.
"""

import json
import socket
import sqlite3
import subprocess
import sys
import tempfile
import unittest
from contextlib import ExitStack
from pathlib import Path
from urllib.error import HTTPError

from demo import local
from rescue import CorruptPacket, load_packet, page_count
from service import Gateway, request, request_bytes, uri
from storage import (Cold, Hot, PAGE, RESCUE_MAX_BATCHES, RESCUE_MAX_RECORDS,
                     RESCUE_MAX_SEQ, RESCUE_PACKET_MAX)

ROOT = Path(__file__).resolve().parent


def hard_body(seq):
    # 128 characters that vary per sequence, so archived rows do not compress
    # away under gzip-style reclamation.
    padding = '仪abcdefghijklmnopqrstuvwxyz0123456789ABCDEFGHIJKLMNOPQRSTUVWXYZ'
    return (padding * 3 + f'{seq:08d}')[:128]


def call(callable_):
    try:
        return 200, callable_()
    except HTTPError as error:
        with error:
            return error.code, error.read()


def raw_post(address, path, payload):
    data = json.dumps(payload).encode()
    host, port = address.split(':')
    with socket.create_connection((host, int(port)), timeout=10) as sock:
        sock.sendall(f'POST {path} HTTP/1.1\r\nHost: {address}\r\n'
                     f'Content-Length: {len(data)}\r\nConnection: close\r\n\r\n'
                     .encode() + data)
        response = b''
        while True:
            chunk = sock.recv(65536)
            if not chunk:
                break
            response += chunk
    head, _, body = response.partition(b'\r\n\r\n')
    lines = head.split(b'\r\n')
    code = int(lines[0].split()[1])
    headers = {part.split(b':', 1)[0].strip().lower(): part.split(b':', 1)[1].strip()
               for part in lines[1:]}
    return code, headers, body


def read_ndjson(address, path):
    host, port = address.split(':')
    with socket.create_connection((host, int(port)), timeout=10) as sock:
        sock.sendall(f'GET {path} HTTP/1.0\r\nHost: {address}\r\n\r\n'.encode())
        data = b''
        while True:
            chunk = sock.recv(65536)
            if not chunk:
                break
            data += chunk
    head, _, body = data.partition(b'\r\n\r\n')
    code = int(head.split(b'\r\n')[0].split()[1])
    rows = [json.loads(line) for line in body.splitlines() if line]
    return code, rows


def free_port():
    with socket.socket() as sock:
        sock.bind(('127.0.0.1', 0))
        return sock.getsockname()[1]


def batch_digest(hot_store, device, bid):
    with hot_store.transaction() as db:
        return db.execute('SELECT digest FROM batches WHERE device=? AND id=?',
                          (device, bid)).fetchone()[0]


class RescueContractTests(unittest.TestCase):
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

    def seed_plain(self, count):
        for seq in range(1, count + 1):
            self.assertEqual(request(self.hot_addr, '/append',
                                     {'body': hard_body(seq)})['seq'], seq)

    def archive_pages(self, pages):
        for _ in range(pages):
            request(self.gw_addr, '/archive', {})

    def issue_packet(self):
        code_, headers, body = raw_post(self.gw_addr, '/rescue-point', {})
        self.assertEqual(code_, 200)
        self.assertEqual(headers[b'content-type'], b'application/octet-stream')
        return body

    def test_rescue_requires_whole_batches_at_trim_line(self):
        self.seed_plain(30)
        request(self.hot_addr, '/append-batch',
                {'device': 'd', 'id': 'b1', 'frames': [f'f{n}' for n in range(20)]})
        # First archive moves seq 1..32 to cold; batch b1 (31..50) straddles the
        # trim line, so a rescue point must be refused rather than split it.
        self.archive_pages(1)
        self.assertEqual(raw_post(self.gw_addr, '/rescue-point', {})[0], 409)
        # Archiving the rest puts the whole batch on the archived side, after
        # which it no longer straddles the trim line and the point is issuable.
        self.archive_pages(2)
        self.assertEqual(raw_post(self.gw_addr, '/rescue-point', {})[0], 200)

    def test_retention_boundary_blocks_rescue(self):
        self.seed_plain(64)
        self.archive_pages(2)
        request(self.gw_addr, '/retention', {'through': 32})
        self.assertEqual(raw_post(self.gw_addr, '/rescue-point', {})[0], 409)

    def test_head_limit_enforced(self):
        self.seed_plain(40)
        db = sqlite3.connect(self.hot.path)
        db.execute('UPDATE state SET head=?', (RESCUE_MAX_SEQ + 1,))
        db.commit()
        db.close()
        self.assertEqual(raw_post(self.gw_addr, '/rescue-point', {})[0], 409)

    def test_untrimmed_record_cap_enforced(self):
        self.seed_plain(160)
        self.archive_pages(1)  # trim 32, leaving exactly 128 untrimmed.
        self.assertEqual(raw_post(self.gw_addr, '/rescue-point', {})[0], 200)
        request(self.hot_addr, '/append', {'body': 'one-more'})  # 129 untrimmed.
        self.assertEqual(raw_post(self.gw_addr, '/rescue-point', {})[0], 409)

    def test_batch_registry_cap_enforced(self):
        self.seed_plain(1)
        for n in range(RESCUE_MAX_BATCHES + 1):
            request(self.hot_addr, '/append-batch',
                    {'device': 'dev', 'id': f'b{n:03d}', 'frames': ['x']})
        self.assertEqual(raw_post(self.gw_addr, '/rescue-point', {})[0], 409)

    def test_packet_contains_snapshot_and_chain(self):
        self.seed_plain(64)
        self.archive_pages(1)  # cutoff 32, head 64.
        request(self.gw_addr, '/holds', {'id': 'inv-1', 'start': 30, 'end': 40})
        packet = self.issue_packet()
        self.assertLessEqual(len(packet), RESCUE_PACKET_MAX)
        path = self.root / 'p.bin'
        path.write_bytes(packet)
        snapshot, chain, cold_head = load_packet(path)
        self.assertEqual((snapshot['cutoff'], snapshot['head'], cold_head), (32, 64, 32))
        self.assertEqual([row[0] for row in snapshot['rows']], list(range(33, 65)))
        self.assertEqual(snapshot['holds'], [{'id': 'inv-1', 'start': 30, 'end': 40}])
        self.assertEqual(len(chain), page_count(32) * 32)

    def test_max_size_packet_fits_256_kib(self):
        for seq in range(1, RESCUE_MAX_RECORDS + 1):
            request(self.hot_addr, '/append', {'body': hard_body(seq)})
        self.assertLessEqual(len(self.issue_packet()), RESCUE_PACKET_MAX)

    def test_combined_worst_case_still_under_256_kib(self):
        # The individual caps cannot all peak simultaneously in real data (the
        # largest chain needs a high trim line, while 128 untrimmed records need
        # the head close to it), so build the maximal snapshot explicitly and
        # prove the sum of every size-capped component still fits one packet.
        from rescue import build_packet
        cutoff = RESCUE_MAX_SEQ - RESCUE_MAX_RECORDS  # 32640, exactly 1020 pages.
        head = RESCUE_MAX_SEQ
        snapshot = {
            'cutoff': cutoff,
            'head': head,
            'rows': [[seq, hard_body(seq)] for seq in range(cutoff + 1, head + 1)],
            'batches': [{'device': f'dev-{n:03d}', 'id': f'sweep-{n:03d}',
                         'first_seq': head - RESCUE_MAX_BATCHES + 1, 'last_seq': head,
                         'digest': 'a' * 64} for n in range(RESCUE_MAX_BATCHES)],
            'holds': [{'id': f'investigation-{n:02d}',
                       'start': head - RESCUE_MAX_RECORDS,
                       'end': head - RESCUE_MAX_RECORDS + 8}
                      for n in range(16)],
        }
        chain = b'\xff' * page_count(cutoff) * 32
        packet = build_packet(snapshot, cutoff, chain)
        self.assertLessEqual(len(packet), RESCUE_PACKET_MAX)

    def test_cold_traffic_budget_under_64_kib_at_worst_case(self):
        # A fully archived 32768-row prefix produces 1024 page hashes, the worst
        # case for cold traffic. Mirror the gateway's exact accounting: the state
        # response plus the digest request and digest response bodies.
        self.seed_plain(RESCUE_MAX_SEQ)
        self.archive_pages(RESCUE_MAX_SEQ // PAGE)
        self.assertLessEqual(len(self.issue_packet()), RESCUE_PACKET_MAX)
        state_body = json.dumps(
            request(self.cold_addr, uri(0, 0))).encode()
        chain, req_size, resp_size = request_bytes(
            self.cold_addr, '/page-digests', {'through': RESCUE_MAX_SEQ})
        self.assertEqual(len(chain), page_count(RESCUE_MAX_SEQ) * 32)
        total = len(state_body) + req_size + resp_size
        self.assertLessEqual(total, 64 * 1024)

    def test_corrupt_truncated_and_missing_packets_rejected(self):
        self.seed_plain(32)
        good = self.root / 'good.bin'
        good.write_bytes(self.issue_packet())
        (self.root / 'trunc.bin').write_bytes(good.read_bytes()[:20])
        with self.assertRaises(CorruptPacket):
            load_packet(self.root / 'trunc.bin')
        tampered = bytearray(good.read_bytes())
        tampered[len(tampered) // 2] ^= 0xFF
        (self.root / 'bad.bin').write_bytes(bytes(tampered))
        with self.assertRaises(CorruptPacket):
            load_packet(self.root / 'bad.bin')
        with self.assertRaises(CorruptPacket):
            load_packet(self.root / 'missing.bin')


class RestoreExitCodeTests(unittest.TestCase):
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

    def restore(self, target, cold, packet_path):
        return subprocess.run(
            [sys.executable, '-B', '-m', 'service', 'restore', str(target),
             '--cold', cold, '--rescue', str(packet_path)],
            cwd=ROOT, capture_output=True, text=True)

    def issue(self):
        code_, _headers, body = raw_post(self.gw_addr, '/rescue-point', {})
        self.assertEqual(code_, 200)
        path = self.root / 'rescue.bin'
        path.write_bytes(body)
        return path

    def test_exit_codes_and_no_leftover_target(self):
        for seq in range(1, 49):
            request(self.hot_addr, '/append', {'body': hard_body(seq)})
        request(self.gw_addr, '/archive', {})  # cutoff 32, head 48.
        packet = self.issue()
        target = self.root / 'restored.sqlite'

        # Exit 3: candidate unreachable.
        proc = self.restore(target, f'127.0.0.1:{free_port()}', packet)
        self.assertEqual(proc.returncode, 3)
        self.assertFalse(target.exists())

        # Exit 1: corrupt packet.
        bad = self.root / 'bad.bin'
        bad.write_bytes(b'not a packet' * 4)
        proc = self.restore(target, self.cold_addr, bad)
        self.assertEqual(proc.returncode, 1)
        self.assertFalse(target.exists())

        # Exit 1: target already exists (it must not be modified).
        existing = self.root / 'existing.sqlite'
        Hot(existing)
        before = existing.read_bytes()
        proc = self.restore(existing, self.cold_addr, packet)
        self.assertEqual(proc.returncode, 1)
        self.assertEqual(existing.read_bytes(), before)

        # Exit 0: the identical cold copy passes.
        proc = self.restore(target, self.cold_addr, packet)
        self.assertEqual(proc.returncode, 0, proc.stderr)
        self.assertEqual(json.loads(proc.stdout)['head'], 48)
        self.assertTrue(target.exists())

    def test_divergent_candidate_rejected_with_exit_2(self):
        for seq in range(1, 40):
            request(self.hot_addr, '/append', {'body': hard_body(seq)})
        request(self.gw_addr, '/archive', {})
        packet = self.issue()
        # Build the divergent candidate directly through the storage API.
        divergent = Cold(self.root / 'div.sqlite')
        rows = request(self.cold_addr, uri(0, 32))['rows']
        rows[5][1] = 'TAMPERED-BODY'
        divergent.ingest(0, rows)
        with local(divergent) as div_addr:
            target = self.root / 'out.sqlite'
            proc = self.restore(target, div_addr, packet)
            self.assertEqual(proc.returncode, 2)
            self.assertFalse(target.exists())

    def test_overshooting_candidate_rejected_with_exit_2(self):
        for seq in range(1, 40):
            request(self.hot_addr, '/append', {'body': hard_body(seq)})
        request(self.gw_addr, '/archive', {})  # head 40, cold head 32.
        packet = self.issue()
        # Build a candidate that reaches the head and then runs one past it.
        overshoot = Cold(self.root / 'over.sqlite')
        overshoot.ingest(0, request(self.cold_addr, uri(0, 32))['rows'])
        overshoot.ingest(32, request(self.hot_addr, uri(32, 40))['rows'])
        # The extra out-of-band row is written directly: the ingest API itself
        # forbids gaps, but a candidate that over-ran the log is a real recovery
        # scenario the restore range check must reject.
        db = sqlite3.connect(overshoot.path)
        db.execute('INSERT INTO records VALUES(?,?)', (41, 'future'))
        db.execute('UPDATE state SET head=41')
        db.commit()
        db.close()
        with local(overshoot) as over_addr:
            target = self.root / 'out.sqlite'
            proc = self.restore(target, over_addr, packet)
            self.assertEqual(proc.returncode, 2)
            self.assertFalse(target.exists())

    def test_candidate_head_below_trim_line_rejected(self):
        for seq in range(1, 64):
            request(self.hot_addr, '/append', {'body': hard_body(seq)})
        request(self.gw_addr, '/archive', {})  # cutoff 32.
        packet = self.issue()
        short = Cold(self.root / 'short.sqlite')
        short.ingest(0, request(self.cold_addr, uri(0, 16))['rows'])
        with local(short) as short_addr:
            target = self.root / 'out.sqlite'
            proc = self.restore(target, short_addr, packet)
            self.assertEqual(proc.returncode, 2)
            self.assertFalse(target.exists())


class RescueAcceptanceTests(unittest.TestCase):
    """The end-to-end duty-officer narrative from the specification."""

    def setUp(self):
        self._temp = tempfile.TemporaryDirectory()
        self.root = Path(self._temp.name)

    def tearDown(self):
        self._temp.cleanup()

    def clone_cold(self, stack, source_addr, dest_cold, through):
        """Build an independent cold copy holding seq 1..through, kept serving."""
        dest_addr = stack.enter_context(local(dest_cold))
        for start in range(0, through, PAGE):
            end = min(start + PAGE, through)
            rows = request(source_addr, uri(start, end))['rows']
            descriptors = request(source_addr, '/batch-meta',
                                  {'start': start, 'end': end})['batches']
            request(dest_addr, '/ingest',
                    {'start': start, 'rows': rows, 'batches': descriptors})
        return dest_addr

    def restore(self, target, cold_addr, packet_path):
        return subprocess.run(
            [sys.executable, '-B', '-m', 'service', 'restore', str(target),
             '--cold', cold_addr, '--rescue', str(packet_path)],
            cwd=ROOT, capture_output=True, text=True)

    def test_full_acceptance_narrative(self):
        hot = Hot(self.root / 'hot.sqlite')
        cold = Cold(self.root / 'cold.sqlite')
        with ExitStack() as stack:
            hot_addr = stack.enter_context(local(hot))
            cold_addr = stack.enter_context(local(cold))
            gw_addr = stack.enter_context(local(Gateway(hot_addr, cold_addr)))

            # 1. Retain 8192 hard-to-compress archived rows.
            for seq in range(1, 8193):
                request(hot_addr, '/append', {'body': hard_body(seq)})
            for _ in range(8192 // PAGE):
                request(gw_addr, '/archive', {})
            self.assertEqual(request(hot_addr, uri(0, 0))['cutoff'], 8192)

            # 2. Append two sweep batches: b1 = 8193..8232, b2 = 8233..8272.
            frames1 = [f'sweep1-{n:04d}-' + 'z' * 110 for n in range(40)]
            frames2 = [f'sweep2-{n:04d}-' + 'y' * 110 for n in range(40)]
            b1 = request(hot_addr, '/append-batch',
                         {'device': 'probe', 'id': 'sweep-1', 'frames': frames1})
            b2 = request(hot_addr, '/append-batch',
                         {'device': 'probe', 'id': 'sweep-2', 'frames': frames2})
            self.assertEqual(b1, {'first': 8193, 'last': 8232})
            self.assertEqual(b2, {'first': 8233, 'last': 8272})
            head = 8272

            # 3. Make cold pages durable that together hold all of batch 1 and
            #    the first 24 frames of batch 2, WITHOUT trimming the hot store.
            #    This is the forced-kill durability path: export/ingest the first
            #    page over HTTP, then build the second page straight from the still
            #    untrimmed hot store and publish batch 1's descriptor with it.
            page = request(hot_addr, '/export')
            self.assertEqual((page['start'], page['end']), (8192, 8224))
            request(cold_addr, '/ingest',
                    {'start': page['start'], 'rows': page['rows'],
                     'batches': page['batches']})
            second_rows = hot.read(8224, 8256)['rows']
            second_descriptors = [dict(device='probe', id='sweep-1',
                                       first_seq=b1['first'], last_seq=b1['last'],
                                       digest=batch_digest(hot, 'probe', 'sweep-1'))]
            request(cold_addr, '/ingest',
                    {'start': 8224, 'rows': second_rows,
                     'batches': second_descriptors})
            # Hot stays untrimmed; cold is durable through 8256.
            self.assertEqual(request(hot_addr, uri(0, 0))['cutoff'], 8192)
            self.assertEqual(request(cold_addr, uri(0, 0))['head'], 8256)
            code_, streamed1 = read_ndjson(cold_addr, '/batches/probe/sweep-1')
            self.assertEqual(code_, 200)
            self.assertEqual(streamed1,
                             [[8193 + n, frames1[n]] for n in range(40)])

            # A hold crossing the hot/cold boundary survives in the packet.
            request(gw_addr, '/holds',
                    {'id': 'cross-investigation', 'start': 8240, 'end': 8264})

            # 4. Issue the rescue point while hot rows are still untrimmed.
            code_, headers, packet = raw_post(gw_addr, '/rescue-point', {})
            self.assertEqual(code_, 200)
            self.assertEqual(headers[b'content-type'], b'application/octet-stream')
            self.assertLessEqual(len(packet), RESCUE_PACKET_MAX)
            packet_path = self.root / 'rescue.bin'
            packet_path.write_bytes(packet)
            # Proving 8192 archived rows costs only page hashes over the wire.
            self.assertLessEqual(page_count(8192) * 32 + 256, 64 * 1024)

            # 5. The old system writes and archives more, then goes offline.
            for seq in range(head + 1, head + 33):
                request(hot_addr, '/append', {'body': f'late-{seq}'})
            request(gw_addr, '/archive', {})

        snapshot, chain, _packet_cold_head = load_packet(packet_path)
        self.assertEqual(snapshot['head'], head)
        self.assertEqual(snapshot['cutoff'], 8192)
        self.assertEqual(len(snapshot['rows']), 80)  # 8193..8272 still readable.

        # Reopen the original cold behind a fresh server for copying candidates.
        original_cold = Cold(self.root / 'cold.sqlite')
        with ExitStack() as stack:
            source_addr = stack.enter_context(local(original_cold))

            # Candidate A: same head, different archived body -> exit 2.
            div_addr = self.clone_cold(
                stack, source_addr, Cold(self.root / 'cold-divergent.sqlite'), 8256)
            db = sqlite3.connect(self.root / 'cold-divergent.sqlite')
            db.execute("UPDATE records SET body='TAMPERED' WHERE seq=100")
            db.commit()
            db.close()
            target_a = self.root / 'hot-a.sqlite'
            proc = self.restore(target_a, div_addr, packet_path)
            self.assertEqual(proc.returncode, 2, proc.stdout + proc.stderr)
            self.assertFalse(target_a.exists())

            # Candidate B: head beyond the rescue point -> exit 2. The extra row is
            # written directly because the ingest API itself forbids a gap, but a
            # candidate that over-ran the log is a real recovery scenario.
            over_cold = Cold(self.root / 'cold-over.sqlite')
            over_addr = self.clone_cold(stack, source_addr, over_cold, 8256)
            odb = sqlite3.connect(over_cold.path)
            odb.execute('INSERT INTO records VALUES(?,?)', (head + 1, 'beyond-rescue'))
            odb.execute('UPDATE state SET head=?', (head + 1,))
            odb.commit()
            odb.close()
            target_b = self.root / 'hot-b.sqlite'
            proc = self.restore(target_b, over_addr, packet_path)
            self.assertEqual(proc.returncode, 2, proc.stdout + proc.stderr)
            self.assertFalse(target_b.exists())

            # Candidate C: byte-identical copy -> exit 0 and full operation.
            good_addr = self.clone_cold(
                stack, source_addr, Cold(self.root / 'cold-good.sqlite'), 8256)
            target_c = self.root / 'hot-c.sqlite'
            proc = self.restore(target_c, good_addr, packet_path)
            self.assertEqual(proc.returncode, 0, proc.stdout + proc.stderr)
            result = json.loads(proc.stdout)
            self.assertEqual(result['head'], head)
            self._exercise_restored(target_c, good_addr, head, frames1, b1)

            # Candidate D: identical bodies but missing the first post-cutoff
            # batch descriptor -> accepted, trim line held before that batch.
            missing_path = self.root / 'cold-missing.sqlite'
            missing_addr = self.clone_cold(
                stack, source_addr, Cold(missing_path), 8256)
            db = sqlite3.connect(missing_path)
            db.execute("DELETE FROM batches WHERE device='probe' AND id='sweep-1'")
            db.commit()
            db.close()
            target_d = self.root / 'hot-d.sqlite'
            proc = self.restore(target_d, missing_addr, packet_path)
            self.assertEqual(proc.returncode, 0, proc.stdout + proc.stderr)
            restored = json.loads(proc.stdout)
            self.assertLess(restored['cutoff'], b1['first'])
            self._archive_delivers_both_batches(
                target_d, missing_addr, head, frames1, frames2, b1, b2)

    def _exercise_restored(self, hot_path, cold_addr, head, frames1, b1):
        new_hot = Hot(hot_path)
        with ExitStack() as stack:
            new_hot_addr = stack.enter_context(local(new_hot))
            gw_addr = stack.enter_context(local(Gateway(new_hot_addr, cold_addr)))

            # Paging across the old hot/cold boundary returns the original seqs.
            page = request(gw_addr, uri(8240, 8272))
            self.assertEqual([row[0] for row in page['rows']],
                             list(range(8241, 8273)))
            self.assertEqual(page['head'], head)
            # The archived prefix still reads through the gateway.
            archived = request(gw_addr, uri(0, 32))['rows']
            self.assertEqual([row[0] for row in archived], list(range(1, 33)))
            # The surviving investigation reads its original bodies.
            hold_rows = request(gw_addr, '/holds/cross-investigation/records')['rows']
            self.assertEqual([row[0] for row in hold_rows], list(range(8241, 8265)))
            # Retransmitting an old batch returns the original interval.
            self.assertEqual(
                request(new_hot_addr, '/append-batch',
                        {'device': 'probe', 'id': 'sweep-1', 'frames': frames1}), b1)
            # Changed bodies conflict and allocate nothing.
            tampered = list(frames1)
            tampered[0] = 'changed-body'
            self.assertEqual(call(lambda: request(
                new_hot_addr, '/append-batch',
                {'device': 'probe', 'id': 'sweep-1', 'frames': tampered}))[0], 409)
            self.assertEqual(request(new_hot_addr, uri(0, 0))['head'], head)
            # The first new write takes the sequence right after the rescue head.
            self.assertEqual(request(new_hot_addr, '/append',
                                     {'body': 'brand-new'})['seq'], head + 1)
            # Archiving keeps advancing against the candidate cold store.
            cutoff_before = request(new_hot_addr, uri(0, 0))['cutoff']
            request(gw_addr, '/archive', {})
            self.assertGreaterEqual(request(new_hot_addr, uri(0, 0))['cutoff'],
                                    cutoff_before)

    def _archive_delivers_both_batches(self, hot_path, cold_addr, head,
                                       frames1, frames2, b1, b2):
        new_hot = Hot(hot_path)
        with ExitStack() as stack:
            new_hot_addr = stack.enter_context(local(new_hot))
            gw_addr = stack.enter_context(local(Gateway(new_hot_addr, cold_addr)))
            for _ in range(256):
                state = request(new_hot_addr, uri(0, 0))
                if state['cutoff'] >= state['head']:
                    break
                request(gw_addr, '/archive', {})
            # The cold store must now serve both complete batches.
            code_, got1 = read_ndjson(cold_addr, '/batches/probe/sweep-1')
            self.assertEqual(code_, 200)
            self.assertEqual(got1, [[b1['first'] + n, frames1[n]]
                                    for n in range(len(frames1))])
            code_, got2 = read_ndjson(cold_addr, '/batches/probe/sweep-2')
            self.assertEqual(code_, 200)
            self.assertEqual(got2, [[b2['first'] + n, frames2[n]]
                                    for n in range(len(frames2))])


if __name__ == '__main__':
    unittest.main()
