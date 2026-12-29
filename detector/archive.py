"""Copy every alert to the evidence store on Neon.

Runs apart from the Discord detector and keeps its own log position, so an
outage of one service never delays or loses the alerts of the other.
"""
import hashlib
import json
import os
import sys
import time
from pathlib import Path

import psycopg

from detector import LogReader

NEON_URL = os.environ.get("NEON_ALERTS_URL", "")
STATE_FILE = Path("/state/archive.json")
POLL_SECONDS = 2
COLUMNS = ("logged_at", "severity", "title", "db_user", "source", "program", "statement")
# Without a conflict target this needs no SELECT privilege.
INSERT = f"""INSERT INTO alerts (event_id, {', '.join(COLUMNS)})
VALUES (%s, %s, %s, %s, %s, %s, %s, %s) ON CONFLICT DO NOTHING"""


def to_row(alert):
    """The event_id is a fingerprint: storing the same alert twice adds one row."""
    fingerprint = hashlib.sha256(json.dumps(alert, sort_keys=True).encode()).hexdigest()
    return (fingerprint, alert["time"], alert["severity"], alert["title"],
            alert["user"], alert["source"], alert["program"], alert["statement"])


def connect():
    # verify-full: refuse to send evidence to a server that only pretends to be Neon.
    return psycopg.connect(NEON_URL, sslmode="verify-full", connect_timeout=15,
                           sslrootcert="/etc/ssl/certs/ca-certificates.crt")


def store(alert):
    """Save one alert, retrying until Neon has it."""
    wait = 2
    while True:
        try:
            with connect() as connection:
                connection.execute(INSERT, to_row(alert))
            print(f"Stored {alert['severity']} alert from {alert['time']}")
            return
        except psycopg.Error as error:
            print(f"Cannot store in Neon ({type(error).__name__}); retry in {wait}s", file=sys.stderr)
        time.sleep(wait)
        wait = min(wait * 2, 60)


def main():
    if not NEON_URL:
        print("NEON_ALERTS_URL is not set; alerts are not archived", file=sys.stderr)
        while True:
            time.sleep(3600)
    reader = LogReader(state_file=STATE_FILE)
    print("Archiving alerts to Neon")
    while True:
        reader.poll(store)
        time.sleep(POLL_SECONDS)


if __name__ == "__main__":
    main()
