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
