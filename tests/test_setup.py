import sys
import tempfile
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent / "cloud"))
from setup import new_password, owner_url, save_setting, writer_url

URL = "postgresql://neondb_owner:npg_abc@ep-x-1-pooler.ap-southeast-1.aws.neon.tech/neondb?sslmode=require"


class SetupTest(unittest.TestCase):
    def test_accepts_url_or_psql_command(self):
        self.assertEqual(owner_url(URL).geturl(), URL)
        self.assertEqual(owner_url(f"psql '{URL}'").geturl(), URL)

    def test_rejects_other_input(self):
        for wrong in ("hello", URL.replace("npg_abc", "****"), "postgresql://a:b@localhost/x"):
            with self.assertRaises(SystemExit):
                owner_url(wrong)

    def test_writer_address_has_no_owner_secret(self):
        self.assertEqual(writer_url(owner_url(URL), "pw"),
                         "postgresql://alert_writer:pw@ep-x-1.ap-southeast-1.aws.neon.tech/neondb")

    def test_save_keeps_other_settings_and_replaces_old_value(self):
        with tempfile.TemporaryDirectory() as folder:
            env = Path(folder) / ".env"
            env.write_text("A=1\nNEON_ALERTS_URL=old\nB=2")
            save_setting(env, "new")
            self.assertEqual(env.read_text(), "A=1\nB=2\nNEON_ALERTS_URL=new\n")

    def test_password_is_long_and_new_each_time(self):
        self.assertGreaterEqual(len(new_password()), 32)
        self.assertNotEqual(new_password(), new_password())


if __name__ == "__main__":
    unittest.main()
