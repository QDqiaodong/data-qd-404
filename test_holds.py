"""Contract tests for investigation holds and retention expiry."""

import json
import tempfile
import unittest
from pathlib import Path
from urllib.error import HTTPError

from demo import local
from service import Gateway, request
from storage import Cold, Hot, fingerprint

BODY = '仪' * 128  # 128 characters, three UTF-8 bytes each


def call(callable_):
    try:
        return 200, callable_()
    except HTTPError as error:
        with error:
            return error.code, json.load(error)


class HoldContractTests(unittest.TestCase):
    def setUp(self):
        self._temp = tempfile.TemporaryDirectory()
        self.root = Path(self._temp.name)
        self.hot = Hot(self.root / 'hot.sqlite')
        self.cold = Cold(self.root / 'cold.sqlite')
        self._stack = None

    def tearDown(self):
        if self._stack is not None:
            self._stack.close()
        self._temp.cleanup()

    def start_gateway(self):
        hot_addr = self._enter(local(self.hot))
        cold_addr = self._enter(local(self.cold))
        self.gw_backend = Gateway(hot_addr, cold_addr)
        self.gw_addr = self._enter(local(self.gw_backend))
        return hot_addr, cold_addr, self.gw_addr

    def _enter(self, cm):
        addr = cm.__enter__()
        if self._stack is None:
            self._stack = ExitStackLike()
        self._stack.add(cm)
        return addr

    def seed_archive(self, count):
        for seq in range(1, count + 1):
            self.hot.append(BODY if seq <= 4096 else f'new-{seq}')
        for _ in range((count + 31) // 32):
            page = self.hot.export()
            if not page['rows']:
                break
            receipt = self.cold.ingest(page['start'], page['rows'])
            self.assertEqual(receipt['digest'], fingerprint(page['rows']))
            self.hot.trim(page['start'], page['end'], receipt['digest'])

    def test_hold_validation_and_idempotent_replay(self):
        _, _, gw = self.start_gateway()
        for bad in ('', 'Case-A', 'a' * 49, 'a/b', 'a b', 123, None):
            code, body = call(lambda bad=bad: request(gw, '/holds',
                                                      {'id': bad, 'start': 1, 'end': 2}))
            self.assertEqual(code, 400, (bad, code, body))
        for start, end in ((10, 10), (0, 33), (-1, 5), ('1', 3), (1.0, 3)):
            code, _ = call(lambda s=start, e=end: request(
                gw, '/holds', {'id': 'case-x', 'start': s, 'end': e}))
            self.assertEqual(code, 400, (start, end, code))
        self.seed_archive(64)
        code, result = call(lambda: request(gw, '/holds',
                                            {'id': 'case-a', 'start': 3068, 'end': 3092}))
        # 3092 > head 64 -> unconfirmed, so use a reachable interval below.
        self.assertEqual(code, 409)
        code, result = call(lambda: request(gw, '/holds',
                                            {'id': 'case-a', 'start': 24, 'end': 48}))
        self.assertEqual((code, result), (200, {'id': 'case-a', 'start': 24, 'end': 48}))
        code, replay = call(lambda: request(gw, '/holds',
                                            {'id': 'case-a', 'start': 24, 'end': 48}))
        self.assertEqual((code, replay), (200, result))
        code, _ = call(lambda: request(gw, '/holds',
                                       {'id': 'case-a', 'start': 24, 'end': 40}))
        self.assertEqual(code, 409)

    def test_sixteen_active_holds_cap_and_release_reuse(self):
        _, _, gw = self.start_gateway()
        self.seed_archive(64)
        for n in range(16):
            code, result = call(lambda n=n: request(
                gw, '/holds', {'id': f'case-{n:02d}', 'start': 1, 'end': 32}))
            self.assertEqual(code, 200, (n, result))
        code, _ = call(lambda: request(gw, '/holds',
                                       {'id': 'case-16', 'start': 1, 'end': 32}))
        self.assertEqual(code, 409)
        code, deleted = call(lambda: request(gw, '/holds/case-00', method='DELETE'))
        self.assertEqual((code, deleted), (200, {'id': 'case-00'}))
        code, _ = call(lambda: request(gw, '/holds/case-00', method='DELETE'))
        self.assertEqual(code, 200)
        code, result = call(lambda: request(
            gw, '/holds', {'id': 'case-00', 'start': 33, 'end': 64}))
        self.assertEqual((code, result), (200, {'id': 'case-00', 'start': 33, 'end': 64}))

    def test_hold_records_cross_boundary_survive_expiry(self):
        _, _, gw = self.start_gateway()
        self.seed_archive(64)
        code, _ = call(lambda: request(gw, '/holds',
                                       {'id': 'case-cross', 'start': 24, 'end': 40}))
        self.assertEqual(code, 200)
        before = request(gw, '/holds/case-cross/records')['rows']
        self.assertEqual([row[0] for row in before], list(range(25, 41)))
        self.assertEqual(before, [[n, BODY] for n in range(25, 41)])

        code, result = call(lambda: request(gw, '/retention', {'through': 32}))
        self.assertEqual((code, result), (200, {'through': 32}))
        # Ordinary queries touching the boundary are gone, even across live rows.
        for path in ('/records?start=0&end=32', '/records?start=24&end=40',
                     '/records?start=30&end=34'):
            code, _ = call(lambda path=path: request(gw, path))
            self.assertEqual(code, 410, path)
        # Queries fully after the boundary keep working with the same shape.
        after = request(gw, '/records?start=32&end=64')
        self.assertEqual([row[0] for row in after['rows']], list(range(33, 65)))
        # The investigation still reads every original body, expired part included.
        held = request(gw, '/holds/case-cross/records')['rows']
        self.assertEqual(held, [[n, BODY] for n in range(25, 41)])
        # Re-registering the same reserved interval replays despite expiry.
        code, replay = call(lambda: request(gw, '/holds',
                                            {'id': 'case-cross', 'start': 24, 'end': 40}))
        self.assertEqual((code, replay), (200, {'id': 'case-cross', 'start': 24, 'end': 40}))
        # A new hold reaching into expired rows is refused.
        code, _ = call(lambda: request(gw, '/holds',
                                       {'id': 'case-late', 'start': 30, 'end': 40}))
        self.assertEqual(code, 409)
        code, fresh = call(lambda: request(gw, '/holds',
                                           {'id': 'case-live', 'start': 33, 'end': 48}))
        self.assertEqual(code, 200, fresh)
        # Unknown / released investigation -> 404.
        code, _ = call(lambda: request(gw, '/holds/missing/records'))
        self.assertEqual(code, 404)
        request(gw, '/holds/case-cross', method='DELETE')
        code, _ = call(lambda: request(gw, '/holds/case-cross/records'))
        self.assertEqual(code, 404)

    def test_retention_boundary_rules(self):
        _, _, gw = self.start_gateway()
        self.seed_archive(64)
        for bad in ('32', 1.5, -1, 10**100, True):
            code, _ = call(lambda bad=bad: request(gw, '/retention', {'through': bad}))
            self.assertEqual(code, 400, (bad, code))
        code, _ = call(lambda: request(gw, '/retention', {'through': 65}))
        self.assertEqual(code, 409)
        code, result = call(lambda: request(gw, '/retention', {'through': 32}))
        self.assertEqual((code, result), (200, {'through': 32}))
        code, _ = call(lambda: request(gw, '/retention', {'through': 31}))
        self.assertEqual(code, 409)
        code, replay = call(lambda: request(gw, '/retention', {'through': 32}))
        self.assertEqual((code, replay), (200, {'through': 32}))

    def test_cutover_rejected_after_retention_but_current_repeats(self):
        hot_addr, cold_addr, gw = self.start_gateway()
        self.seed_archive(64)
        other = Cold(self.root / 'other.sqlite')
        other_addr = self._enter(local(other))
        request(gw, '/retention', {'through': 32})
        code, _ = call(lambda: request(gw, '/cold-cutover', {'cold': other_addr}))
        self.assertEqual(code, 409)
        code, result = call(lambda: request(gw, '/cold-cutover', {'cold': cold_addr}))
        self.assertEqual((code, result), (200, {'cold': cold_addr}))

    def test_state_survives_reopen(self):
        _, _, gw = self.start_gateway()
        self.seed_archive(64)
        request(gw, '/holds', {'id': 'case-durable', 'start': 10, 'end': 40})
        request(gw, '/retention', {'through': 32})
        # Close the in-process HTTP servers, then reopen the same database files
        # behind fresh servers and a fresh gateway, as a process restart would.
        self._stack.close()
        self._stack = None
        self.hot = Hot(self.root / 'hot.sqlite')
        self.cold = Cold(self.root / 'cold.sqlite')
        _, _, gw2 = self.start_gateway()
        held = request(gw2, '/holds/case-durable/records')['rows']
        self.assertEqual(held, [[n, BODY] for n in range(11, 41)])
        code, _ = call(lambda: request(gw2, '/records?start=0&end=32'))
        self.assertEqual(code, 410)
        code, result = call(lambda: request(gw2, '/retention', {'through': 32}))
        self.assertEqual((code, result), (200, {'through': 32}))


class ExitStackLike:
    def __init__(self):
        self.managers = []

    def add(self, cm):
        self.managers.append(cm)

    def close(self):
        for cm in reversed(self.managers):
            cm.__exit__(None, None, None)
        self.managers = []


if __name__ == '__main__':
    unittest.main()
