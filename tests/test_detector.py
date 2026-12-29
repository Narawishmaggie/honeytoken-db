import json
import sys
import tempfile
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent / "detector"))
from detector import LogReader, Notifier, classify, discord_payload, thai_time


def record(**changes):
    base = {
        "timestamp": "2026-12-29 03:34:07.641 UTC",
        "user": "shop_app",
        "remote_host": "172.19.0.2",
        "error_severity": "LOG",
        "application_name": "psql",
        "message": "",
    }
    return base | changes


def bait_read(statement="SELECT * FROM customer_cards_backup"):
    quoted = '"' + statement.replace('"', '""') + '"'
    return record(message="AUDIT: OBJECT,1,1,READ,SELECT,TABLE,"
                          f"public.customer_cards_backup,{quoted},<not logged>")


class ClassifyTest(unittest.TestCase):
    def test_bait_table_read(self):
        alert = classify(bait_read('SELECT "card_number", 1\nFROM customer_cards_backup'))
        self.assertEqual(alert["severity"], "HIGH")
        self.assertIn("public.customer_cards_backup", alert["title"])
        self.assertEqual(alert["statement"], 'SELECT "card_number", 1\nFROM customer_cards_backup')
        self.assertEqual(alert["source"], "172.19.0.2")

    def test_very_long_statement_does_not_crash(self):
        alert = classify(bait_read("SELECT 1 /*" + "x" * 300_000 + "*/ FROM customer_cards_backup"))
        self.assertEqual(alert["severity"], "HIGH")

    def test_bait_login_with_right_password(self):
        alert = classify(record(user="legacy_admin", error_severity="FATAL",
                                message='role "legacy_admin" is not permitted to log in'))
        self.assertEqual(alert["severity"], "CRITICAL")

    def test_bait_login_with_wrong_password(self):
        alert = classify(record(user="legacy_admin", error_severity="FATAL",
                                message='password authentication failed for user "legacy_admin"'))
        self.assertEqual(alert["severity"], "MEDIUM")

    def test_app_account_denied(self):
        alert = classify(record(error_severity="ERROR", state_code="42501",
                                message="permission denied for table customers",
                                statement="DELETE FROM customers"))
        self.assertEqual(alert["severity"], "MEDIUM")
        self.assertEqual(alert["statement"], "DELETE FROM customers")

    def test_normal_records_are_ignored(self):
        self.assertIsNone(classify(record(message="checkpoint starting: time", user="")))
        self.assertIsNone(classify(record(state_code="42P01", message='relation "x" does not exist')))


class PayloadTest(unittest.TestCase):
    def test_statement_cannot_escape_or_ping(self):
        payload = discord_payload(classify(bait_read("SELECT 1 -- ``` @everyone " + "x" * 2000)))
        value = payload["embeds"][0]["fields"][-1]["value"]
        self.assertEqual(value.count("```"), 2)
        self.assertLessEqual(len(value), 1024)
        self.assertEqual(payload["allowed_mentions"], {"parse": []})

    def test_thai_time(self):
        self.assertEqual(thai_time("2026-12-29 03:34:07.641 UTC"), "29/12/2026 10:34:07")


class NotifierTest(unittest.TestCase):
    def test_repeats_are_grouped_but_new_statements_are_not(self):
        sent, now = [], [0]
        notifier = Notifier(deliver=sent.append, clock=lambda: now[0])
        for _ in range(3):
            notifier.handle(classify(bait_read()))
        notifier.handle(classify(bait_read("COPY customer_cards_backup TO stdout")))
        self.assertEqual(len(sent), 2)
        now[0] = 61
        notifier.flush()
        self.assertEqual(len(sent), 3)
        self.assertIn("ซ้ำอีก 2 ครั้ง", sent[2]["embeds"][0]["title"])


class LogReaderTest(unittest.TestCase):
    def setUp(self):
        self.folder = tempfile.TemporaryDirectory()
        self.addCleanup(self.folder.cleanup)
        self.logs = Path(self.folder.name)
        self.log = self.logs / "postgresql-2026-12-29.json"
        self.state = self.logs / "offsets.state"
        self.line = json.dumps(bait_read()) + "\n"

    def read(self, reader):
        alerts = []
        reader.poll(alerts.append)
        return len(alerts)

    def test_skips_history_then_reads_new_lines_once(self):
        self.log.write_text(self.line)
        reader = LogReader(self.logs, self.state)
        self.assertEqual(self.read(reader), 0)
        with self.log.open("a") as log:
            log.write(self.line)
        self.assertEqual(self.read(reader), 1)
        self.assertEqual(self.read(reader), 0)

    def test_events_during_downtime_are_found_after_restart(self):
        LogReader(self.logs, self.state)
        self.log.write_text(self.line)
        self.assertEqual(self.read(LogReader(self.logs, self.state)), 1)

    def test_waits_for_half_written_line(self):
        reader = LogReader(self.logs, self.state)
        self.log.write_text(self.line[:40])
        self.assertEqual(self.read(reader), 0)
        self.log.write_text(self.line)
        self.assertEqual(self.read(reader), 1)

    def test_same_theft_is_found_again_after_the_log_is_emptied(self):
        reader = LogReader(self.logs, self.state)
        self.log.write_text(self.line)
        self.assertEqual(self.read(reader), 1)
        self.log.write_text("")
        self.assertEqual(self.read(reader), 0)
        self.log.write_text(self.line)
        self.assertEqual(self.read(reader), 1)


if __name__ == "__main__":
    unittest.main()
