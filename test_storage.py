from pathlib import Path
import tempfile
import unittest

from demo import main
from storage import Cold, Conflict, Hot


class ArchiveTests(unittest.TestCase):
    def test_http_traffic_with_concurrent_archive(self):
        main()

    def test_durable_retry_after_cold_write_before_hot_trim(self):
        with tempfile.TemporaryDirectory() as tmp:
            hot_path, cold_path = (Path(tmp) / role for role in ('hot', 'cold'))
            hot = Hot(hot_path)
            hot.append('original')
            page = hot.export()
            receipt = Cold(cold_path).ingest(0, page['rows'])
            hot = Hot(hot_path)
            cold = Cold(cold_path)
            self.assertEqual(cold.ingest(0, hot.export()['rows']), receipt)
            with self.assertRaises(Conflict):
                cold.ingest(0, [[1, 'different']])
            self.assertEqual(hot.trim(0, 1, receipt['digest']), 1)
            with self.assertRaises(Conflict):
                hot.trim(0, 1, receipt['digest'])
            self.assertEqual(hot.append('next'), 2)
            self.assertEqual(cold.read(0, 1)['rows'], [[1, 'original']])

    def test_cold_cannot_skip_a_sequence(self):
        with tempfile.TemporaryDirectory() as tmp:
            cold = Cold(Path(tmp) / 'cold')
            with self.assertRaises(Conflict):
                cold.ingest(1, [[2, 'gap']])
            self.assertEqual(cold.read(0, 4)['head'], 0)

    def test_route_install_is_atomic_and_durable(self):
        with tempfile.TemporaryDirectory() as tmp:
            hot = Hot(Path(tmp) / 'hot')
            self.assertEqual(hot.route(), {'cold': None, 'head': 0})
            for n in range(4):
                hot.append(f'body-{n}')
            self.assertEqual(hot.install('new:1', 4), {'cold': 'new:1', 'head': 4})
            self.assertEqual(Hot(Path(tmp) / 'hot').route(), {'cold': 'new:1', 'head': 4})
            with self.assertRaises(Conflict):
                hot.install('new:1', 5)
            self.assertEqual(hot.route(), {'cold': 'new:1', 'head': 4})

    def test_stale_trim_cannot_outrun_the_routed_cold_store(self):
        with tempfile.TemporaryDirectory() as tmp:
            hot = Hot(Path(tmp) / 'hot')
            for n in range(4):
                hot.append(f'body-{n}')
            rows = hot.export()['rows']
            receipt = Cold(Path(tmp) / 'cold').ingest(0, rows)
            # Only seq 1-2 are routed to the new store; an old-store trim would
            # remove hot records the new store has not retained.
            hot.install('new:1', 2)
            with self.assertRaises(Conflict):
                hot.trim(0, 4, receipt['digest'], cold='old:1')
            self.assertEqual(hot.read(0, 4)['rows'], rows)
            self.assertEqual(hot.trim(0, 4, receipt['digest'], cold='new:1'), 4)
