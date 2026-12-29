import gzip
import sys
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT / "leakcheck"))
from leakcheck import DECOYS, find_decoys


class LeakCheckTest(unittest.TestCase):
    def test_finds_decoys_in_text_and_gzip(self):
        leaked = f"201,Kanya Wongsa,{DECOYS[0].upper()}\n5,Someone,else@example.com\n".encode()
        self.assertEqual(find_decoys(leaked), [DECOYS[0]])
        self.assertEqual(find_decoys(gzip.compress(leaked)), [DECOYS[0]])

    def test_finds_decoys_in_a_file_saved_by_powershell(self):
        leaked = f"201,Kanya Wongsa,{DECOYS[0]}\r\n".encode("utf-16")
        self.assertEqual(find_decoys(leaked), [DECOYS[0]])

    def test_unrelated_file_is_clean(self):
        self.assertEqual(find_decoys(b"1,Busaba Thongdee,busaba.thongdee1@example.com\n"), [])

    def test_list_matches_the_database(self):
        bait_sql = (ROOT / "db" / "04_bait.sql").read_text(encoding="utf-8")
        self.assertEqual(len(DECOYS), 5)
        for email in DECOYS:
            self.assertIn(email, bait_sql)


if __name__ == "__main__":
    unittest.main()
