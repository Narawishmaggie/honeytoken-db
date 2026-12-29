import sys
import unittest
from importlib.util import find_spec
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent / "detector"))

ALERT = {"severity": "HIGH", "title": "t", "time": "2026-12-29 03:34:07.641 UTC", "user": "shop_app",
         "source": "172.19.0.2", "program": "psql", "statement": "SELECT 1"}


@unittest.skipUnless(find_spec("psycopg"), "psycopg is only installed in the container")
class ArchiveTest(unittest.TestCase):
    def test_same_alert_has_same_id(self):
        from archive import INSERT, to_row
        row = to_row(ALERT)
        self.assertEqual(row, to_row(dict(reversed(ALERT.items()))))
        self.assertNotEqual(row[0], to_row(ALERT | {"source": "172.19.0.9"})[0])
        self.assertEqual(INSERT.count("%s"), len(row))


if __name__ == "__main__":
    unittest.main()
