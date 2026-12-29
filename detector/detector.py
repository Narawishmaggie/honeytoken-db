"""Watch the PostgreSQL JSON logs and send a Discord alert when bait is touched."""
import csv
import json
import os
import sys
import time
import urllib.error
import urllib.request
from datetime import datetime, timedelta, timezone
from pathlib import Path

LOG_DIR = Path(os.environ.get("LOG_DIR", "/var/log/postgresql"))
STATE_FILE = Path(os.environ.get("STATE_FILE", "/state/offsets.json"))
WEBHOOK_URL = os.environ.get("DISCORD_WEBHOOK_URL", "")
BAIT_LOGIN = "legacy_admin"
APP_LOGIN = "shop_app"
POLL_SECONDS = 1
REPEAT_WINDOW = 60  # seconds in which identical events count as one alert
THAI_TIME = timezone(timedelta(hours=7))

# A thief could otherwise crash the CSV parser with one very long query.
csv.field_size_limit(2**31 - 1)  # the largest value Windows accepts

COLORS = {"CRITICAL": 0xC0392B, "HIGH": 0xE67E22, "MEDIUM": 0xF1C40F}


def classify(record):
    """Return an alert for a suspicious log record, or None for normal activity."""
    message = record.get("message", "")
    user = record.get("user", "")
    statement = record.get("statement", "")

    if message.startswith("AUDIT: OBJECT,"):
        fields = next(csv.reader([message[len("AUDIT: "):]], strict=False))
        severity, title = "HIGH", f"มีคนแตะตารางปลอม {fields[6]}"
        statement = fields[7]
    elif user == BAIT_LOGIN and "is not permitted to log in" in message:
        severity, title = "CRITICAL", f"มีคนใช้รหัสผ่านของบัญชีปลอม {BAIT_LOGIN}"
    elif user == BAIT_LOGIN and "authentication failed" in message:
        severity, title = "MEDIUM", f"มีคนเดารหัสผ่านของบัญชีปลอม {BAIT_LOGIN}"
    elif user == APP_LOGIN and record.get("state_code") == "42501":
        severity, title = "MEDIUM", f"บัญชีแอป {APP_LOGIN} ทำสิ่งที่ไม่มีสิทธิ์"
    else:
        return None

    return {
        "severity": severity,
        "title": title,
        "time": record.get("timestamp", ""),
        "user": user,
        "source": record.get("remote_host", "local"),
        "program": record.get("application_name", ""),
        "statement": statement,
    }


def thai_time(timestamp):
    try:
        parsed = datetime.strptime(timestamp, "%Y-%m-%d %H:%M:%S.%f UTC")
    except ValueError:
        return timestamp
    return parsed.replace(tzinfo=timezone.utc).astimezone(THAI_TIME).strftime("%d/%m/%Y %H:%M:%S")


def discord_payload(alert, repeats=0):
    # The thief controls the SQL text: keep it inside the code block, and
    # never let it ping anyone.
    statement = alert["statement"].replace("`", "'")
    if len(statement) > 900:
        statement = statement[:900] + "..."
    fields = [
        {"name": "ใคร", "value": alert["user"] or "-", "inline": True},
        {"name": "จาก IP", "value": alert["source"] or "-", "inline": True},
        {"name": "เวลา (ไทย)", "value": thai_time(alert["time"]) or "-", "inline": True},
        {"name": "โปรแกรม", "value": alert["program"].replace("`", "'")[:200] or "-", "inline": True},
    ]
    if statement:
        fields.append({"name": "คำสั่ง", "value": f"```sql\n{statement}\n```"})
    title = f"[{alert['severity']}] {alert['title']}"
    if repeats:
        title += f" (ซ้ำอีก {repeats} ครั้ง)"
    return {
        "embeds": [{"title": title[:256], "color": COLORS[alert["severity"]], "fields": fields}],
        "allowed_mentions": {"parse": []},
    }


def send(payload):
    """Deliver one message, retrying until Discord accepts it. True if delivered."""
    if not WEBHOOK_URL:
        return False
    request = urllib.request.Request(
        WEBHOOK_URL,
        data=json.dumps(payload).encode(),
        headers={"Content-Type": "application/json", "User-Agent": "honeytoken-db/1.0"},
    )
    wait = 2
    while True:
        try:
            with urllib.request.urlopen(request, timeout=10):
                return True
        except urllib.error.HTTPError as error:
            if error.code == 400:
                print("Discord rejected the message format; skipped", file=sys.stderr)
                return False
            if error.code == 429:
                wait = max(wait, float(error.headers.get("Retry-After", wait)))
            print(f"Discord answered {error.code}; retry in {wait:.0f}s", file=sys.stderr)
        except OSError as error:
            print(f"Cannot reach Discord ({type(error).__name__}); retry in {wait:.0f}s", file=sys.stderr)
        time.sleep(wait)
        wait = min(wait * 2, 60)


class Notifier:
    """Send the first of several identical alerts now and count the rest."""

    def __init__(self, deliver=send, clock=time.monotonic):
        self.deliver = deliver
        self.clock = clock
        self.recent = {}

    def handle(self, alert):
        key = (alert["title"], alert["user"], alert["source"], alert["statement"])
        if key in self.recent:
            self.recent[key]["repeats"] += 1
            self.record(alert, "repeat")
            return
        delivered = self.deliver(discord_payload(alert))
        self.recent[key] = {"since": self.clock(), "repeats": 0, "alert": alert}
        self.record(alert, "delivered" if delivered else "printed only")

    def record(self, alert, status):
        # One JSON line per event in the container log; attacks/run.py reads it.
        handled_at = datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M:%S.%f UTC")
        print(json.dumps(alert | {"status": status, "handled_at": handled_at}, ensure_ascii=False))

    def flush(self):
        for key, entry in list(self.recent.items()):
            if self.clock() - entry["since"] >= REPEAT_WINDOW:
                del self.recent[key]
                if entry["repeats"]:
                    self.deliver(discord_payload(entry["alert"], entry["repeats"]))


class LogReader:
    """Read new log lines and remember the position across restarts."""

    def __init__(self, log_dir=LOG_DIR, state_file=STATE_FILE):
        self.log_dir = log_dir
        self.state_file = state_file
        if state_file.exists():
            self.offsets = json.loads(state_file.read_text())
        else:
            # First run ever: skip history so old tests do not raise alerts.
            self.offsets = {f.name: f.stat().st_size for f in log_dir.glob("*.json")}
            self.save()

    def save(self):
        temporary = self.state_file.with_suffix(".tmp")
        temporary.write_text(json.dumps(self.offsets))
        temporary.replace(self.state_file)

    def poll(self, handle):
        for path in sorted(self.log_dir.glob("*.json")):
            offset = self.offsets.get(path.name, 0)
            size = path.stat().st_size
            if size == offset:
                continue
            if size < offset:  # someone emptied the log: start over
                offset = self.offsets[path.name] = 0
            with path.open("rb") as log:
                log.seek(offset)
                for line in log:
                    if not line.endswith(b"\n"):
                        break  # still being written; read it next time
                    try:
                        record = json.loads(line)
                    except ValueError:
                        print("Skipped a log line that is not JSON", file=sys.stderr)
                    else:
                        alert = classify(record)
                        if alert:
                            handle(alert)
                    offset += len(line)
                    # Saved after delivery: a crash can repeat an alert, not lose one.
                    self.offsets[path.name] = offset
            self.save()


def main():
    if "--test" in sys.argv:
        send({"content": "ทดสอบ: ระบบข้อมูลล่อเชื่อมกับ Discord แล้ว"})
        print("Test message sent" if WEBHOOK_URL else "DISCORD_WEBHOOK_URL is not set")
        return
    if not WEBHOOK_URL:
        print("DISCORD_WEBHOOK_URL is not set; alerts are only printed here", file=sys.stderr)
    reader = LogReader()
    notifier = Notifier()
    print("Watching for bait access")
    while True:
        reader.poll(notifier.handle)
        notifier.flush()
        time.sleep(POLL_SECONDS)


if __name__ == "__main__":
    main()
