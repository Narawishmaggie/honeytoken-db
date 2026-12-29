"""Run five data-theft scenarios against the running stack and measure detection.

Usage: python attacks/run.py [--rounds 3] [--without-discord]
Only attacks the containers of this project. Writes docs/results.md, except
with --without-discord, which checks detection only (used on GitHub Actions).
"""
import argparse
import json
import statistics
import subprocess
import sys
import time
from datetime import datetime, timezone
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT / "leakcheck"))
from leakcheck import DECOYS, find_decoys

TIME_FORMAT = "%Y-%m-%d %H:%M:%S.%f UTC"
ALERT_TIMEOUT = 15   # seconds to wait for an alert
QUIET_CHECK = 5      # seconds to be sure that no alert comes
ROUND_GAP = 75       # the detector groups identical events within 60 seconds
AS_APP = "PGPASSWORD=$APP_DB_PASSWORD {tool} -h db -U shop_app"

# name, ATT&CK technique, container, command, expected severity, text the alert must contain
LIVE_SCENARIOS = [
    ("Read the decoy table", "T1213.006", "attacker",
     AS_APP.format(tool="psql") + " -d shop -c 'SELECT * FROM customer_cards_backup /* {tag} */'",
     "HIGH", "{tag}"),
    ("Export the decoy table with COPY", "T1213.006", "attacker",
     AS_APP.format(tool="psql") + " -d shop -c 'COPY customer_cards_backup TO STDOUT /* {tag} */'",
     "HIGH", "{tag}"),
    ("Dump the whole database with pg_dump", "T1213.006", "attacker",
     AS_APP.format(tool="pg_dump") + " shop",
     "HIGH", "pg_dump"),
    ("Log in with the planted password", "T1078", "app",
     ". $HOME/old-backup.conf; PGPASSWORD=$DB_PASS psql -h db -U $DB_USER -d shop -c 'SELECT 1'",
     "CRITICAL", "legacy_admin"),
]
STEAL_REAL_TABLE = AS_APP.format(tool="psql") + " -d shop -c 'COPY customers TO STDOUT WITH CSV'"


def docker(*args, check=True):
    result = subprocess.run(["docker", *args], cwd=ROOT, capture_output=True)
    if check and result.returncode:
        sys.exit(f"docker {args[0]} failed: {result.stderr.decode(errors='replace')}")
    return result.stdout


def run_in(service, command):
    return docker("compose", "exec", "-T", service, "sh", "-c", command, check=False)


def alerts():
    output = docker("compose", "logs", "--no-log-prefix", "--no-color", "detector").decode("utf-8")
    return [json.loads(line) for line in output.splitlines() if line.startswith("{")]


def wait_for_alert(already_seen, severity, text):
    deadline = time.monotonic() + ALERT_TIMEOUT
    while time.monotonic() < deadline:
        for alert in alerts()[already_seen:]:
            if alert["severity"] == severity and text in json.dumps(alert, ensure_ascii=False):
                return alert
        time.sleep(0.5)
    return None


def delay(alert):
    logged = datetime.strptime(alert["time"], TIME_FORMAT)
    return (datetime.strptime(alert["handled_at"], TIME_FORMAT) - logged).total_seconds()


def normal_traffic():
    """Queries, minutes and alerts since the shop app started."""
    container = docker("compose", "ps", "-q", "app").decode().strip()
    started = docker("inspect", "-f", "{{.State.StartedAt}}", container).decode().strip()
    log = docker("compose", "logs", "--no-log-prefix", "--no-color", "--since", started, "app").decode()
    counts = [int(line.split(": ")[1]) for line in log.splitlines() if line.startswith("normal queries")]
    failed = sum(line.startswith("query failed") for line in log.splitlines())
    since = datetime.fromisoformat(started[:19]).replace(tzinfo=timezone.utc)
    minutes = (datetime.now(timezone.utc) - since).total_seconds() / 60
    raised = [a for a in alerts()
              if datetime.strptime(a["time"], TIME_FORMAT).replace(tzinfo=timezone.utc) >= since]
    return {"queries": counts[-1] if counts else 0, "failed": failed,
            "minutes": minutes, "alerts": len(raised)}


def outsider_is_blocked():
    container = docker("compose", "ps", "-q", "db").decode().strip()
    address = docker("inspect", "-f", "{{range .NetworkSettings.Networks}}{{.IPAddress}}{{end}}",
                     container).decode().strip()
    inside = run_in("attacker", f"pg_isready -h {address} -t 3")
    # The second address is how a container reaches ports published on Windows.
    outside = (run_in("outsider", f"pg_isready -h {address} -t 3")
               + run_in("outsider", "pg_isready -h host.docker.internal -p 5435 -t 3"))
    if b"accepting connections" not in inside:
        sys.exit("The database is not reachable even from the shop network; check docker compose ps")
    return b"accepting connections" not in outside


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--rounds", type=int, default=3)
    parser.add_argument("--without-discord", action="store_true")
    options = parser.parse_args()
    rounds = options.rounds
    accepted = {"delivered", "printed only"} if options.without_discord else {"delivered"}

    normal = normal_traffic()
    print(f"Normal traffic: {normal['queries']} queries in {normal['minutes']:.0f} min, "
          f"{normal['failed']} failed, {normal['alerts']} alerts")
    docker("compose", "--profile", "attack", "up", "-d", "attacker", "outsider")
    blocked = outsider_is_blocked()
    print(f"Outsider on another network: {'blocked' if blocked else 'CAN REACH the database'}")

    delays = {scenario[0]: [] for scenario in LIVE_SCENARIOS}
    missed = 0
    leaks = []
    for number in range(1, rounds + 1):
        round_started = time.monotonic()
        for name, _, service, command, severity, text in LIVE_SCENARIOS:
            tag = f"run-{int(time.time())}"
            seen = len(alerts())
            run_in(service, command.replace("{tag}", tag))
            alert = wait_for_alert(seen, severity, text.replace("{tag}", tag))
            if alert and alert["status"] in accepted:
                delays[name].append(delay(alert))
                print(f"Round {number}: {name}: alert after {delays[name][-1]:.2f} s")
            else:
                missed += 1
                print(f"Round {number}: {name}: {'not delivered' if alert else 'MISSED'}")

        seen = len(alerts())
        stolen = run_in("attacker", STEAL_REAL_TABLE)
        time.sleep(QUIET_CHECK)
        leaks.append((len(find_decoys(stolen)), len(alerts()) - seen))
        print(f"Round {number}: Steal only the real customers table: "
              f"{leaks[-1][1]} live alerts, {leaks[-1][0]}/{len(DECOYS)} decoys in the stolen file")
        if number < rounds:
            time.sleep(max(0, ROUND_GAP - (time.monotonic() - round_started)))

    if not options.without_discord:
        write_results(rounds, normal, blocked, delays, leaks)
        print("Wrote docs/results.md")
    # Start a clean window, so these attacks are not counted as false alerts next time.
    docker("compose", "stop", "attacker", "outsider")
    docker("compose", "restart", "app")
    leak_missed = any(decoys == 0 for decoys, _ in leaks)
    sys.exit(1 if missed or leak_missed or not blocked else 0)


def write_results(rounds, normal, blocked, delays, leaks):
    everything = [value for values in delays.values() for value in values]
    rows = []
    for name, technique, *_ in LIVE_SCENARIOS:
        values = delays[name]
        speed = f"{statistics.median(values):.2f} s" if values else "-"
        rows.append(f"| {name} | {technique} | Live alert | {len(values)}/{rounds} | {speed} |")
    found = sum(decoys > 0 for decoys, _ in leaks)
    live = sum(count > 0 for _, count in leaks)
    rows.append(f"| Steal only the real customers table | T1213.006 | Leak check on the file | {found}/{rounds} | - |")
    summary = (f"Alert delay: median {statistics.median(everything):.2f} s, "
               f"slowest {max(everything):.2f} s, over {len(everything)} alerts."
               if everything else "No alert was delivered.")
    text = f"""# Detection results

Measured on {datetime.now().strftime('%Y-%m-%d %H:%M')} with `python attacks/run.py --rounds {rounds}`.

| Theft scenario | ATT&CK | Found by | Detected | Median delay |
| --- | --- | --- | --- | --- |
{chr(10).join(rows)}

{summary} The delay runs from the database log entry until Discord accepted the message.

- **False alerts:** {normal['alerts']} during {normal['queries']} normal queries ({normal['failed']} failed) over {normal['minutes']:.0f} minutes.
- **Network separation:** a container outside the shop network {'could not' if blocked else 'COULD'} reach the database.
- **Known gap:** a thief who avoids the bait and copies only the real customers table raised a live alert in {live} of {rounds} rounds. The theft shows only when the file surfaces and the leak check finds the decoy customers.
"""
    (ROOT / "docs").mkdir(exist_ok=True)
    (ROOT / "docs" / "results.md").write_text(text, encoding="utf-8", newline="\n")


if __name__ == "__main__":
    main()
