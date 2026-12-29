# honeytoken-db

[![Tests](https://github.com/Narawishmaggie/honeytoken-db/actions/workflows/tests.yml/badge.svg)](https://github.com/Narawishmaggie/honeytoken-db/actions/workflows/tests.yml)

A small shop database that catches data thieves with decoys. Nothing in the shop uses the decoy data, so anyone who touches it is suspicious. An alert reaches Discord in about a second, and a copy of the evidence goes to a cloud database that the thief cannot erase.

![Discord alert raised when pg_dump copied the decoy table](docs/discord-alert.png)

*A real alert from the simulated `pg_dump` theft. It shows who, from which IP address, when, with which program and the SQL. The alert text is in Thai.*

**Demo (2:30, Thai captions):** a replay of real output from the runs on 29 December 2026.

https://github.com/user-attachments/assets/e9f25c00-1357-404b-90a0-29fc720fe2b2

## Results

Five theft scenarios, three rounds each, against the running system:

| Theft scenario | MITRE ATT&CK | Found by | Detected | Median delay |
| --- | --- | --- | --- | --- |
| Read the decoy table | T1213.006 | Live alert | 3/3 | 0.97 s |
| Export the decoy table with `COPY` | T1213.006 | Live alert | 3/3 | 0.66 s |
| Dump the whole database with `pg_dump` | T1213.006 | Live alert | 3/3 | 1.04 s |
| Log in with a planted password | T1078 | Live alert | 3/3 | 0.69 s |
| Steal only the real customers table | T1213.006 | Leak check on the stolen file | 3/3 | - |

- The slowest alert took 1.43 s, from the database log entry until Discord accepted the message.
- 2,700 simulated normal queries over 92 minutes raised 0 false alerts.
- The last scenario raises no live alert. See [Known limits](#known-limits).

The full output is in [docs/results.md](docs/results.md).

### The evidence survives a log wipe

I read the decoy table as the thief, then emptied the database log on this machine to hide the traces. The alert was already in Neon (first row):

![Alerts stored in Neon after the local log was emptied](docs/neon-evidence.png)

## How it works

```mermaid
flowchart LR
    thief([Thief with the app password]) -->|SQL| db
    subgraph shop [shop network, no internet]
        app[app: normal queries] --> db[(PostgreSQL 18 + pgAudit)]
    end
    db -->|JSON log, read-only| detector
    db -->|JSON log, read-only| archiver
    subgraph alerts [alerts network, no database access]
        detector
        archiver
    end
    detector -->|webhook| discord[Discord]
    archiver -->|insert only, TLS| neon[(Neon)]
```

There are three kinds of decoy:

1. **A decoy table**, `customer_cards_backup`. Its card numbers fail the Luhn check, so none can be a real card.
2. **A decoy login**, `legacy_admin`, whose password sits in an old-looking config file on the app server. The role is not allowed to log in, so the password gives a thief nothing and still leaves a log entry.
3. **Five decoy customers** in the real table. If one of their emails turns up in a leaked file, the file came from this database.

## Design choices

- **pgAudit instead of a trigger.** PostgreSQL has no trigger for `SELECT`, so a trigger cannot see someone reading. pgAudit logs reads, `COPY` and `pg_dump`, and here it watches only the decoy table.
- **The detector reads logs, not the database.** It has no database password and no network route to the database, so it gives a thief no new way in.
- **The evidence store is insert-only.** The login on this machine can add alerts to Neon but is refused `SELECT`, `UPDATE` and `DELETE`. A thief who takes over the machine cannot use it to erase what was already sent.
- **Discord and Neon are separate programs.** Each keeps its own position in the log and retries by itself, so an outage of one does not delay the other.
- **The database is not published on the host.** Binding a port to `127.0.0.1` still let containers on other networks reach it through `host.docker.internal`, so the port was removed.

## Try it

You need Docker Desktop and Python 3. The commands are for PowerShell.

```powershell
git clone https://github.com/Narawishmaggie/honeytoken-db.git
cd honeytoken-db
copy .env.example .env
notepad .env                                      # choose three passwords
docker compose up -d --build --wait
python attacks/run.py --rounds 1 --without-discord
```

To get real alerts, put a Discord webhook URL in `.env` and run `docker compose up -d` again. To keep evidence in the cloud, create a free Neon project, run `python cloud/setup.py`, and then run `docker compose up -d`.

To check a file that you suspect was leaked:

```powershell
python leakcheck/leakcheck.py stolen.csv
```

## Tests

On every push, GitHub Actions installs the system from scratch, runs the unit tests and simulates the five thefts. The unit tests also run inside the detector image on your own machine:

```powershell
docker run --rm -v "${PWD}:/repo:ro" -w /repo honeytoken-detector python -m unittest discover -s tests
```

## Known limits

- A thief who avoids every decoy raises no live alert. The decoy customers show the theft only if the stolen file surfaces.
- A legitimate backup of the whole database also reads the decoy table and raises an alert.
- pgAudit cannot reliably audit superusers, because a superuser can turn it off.
- The attacks and the normal traffic are simulated on one machine, and all customer data is made up.

## Layout

| Path | Contents |
| --- | --- |
| `db/`, `postgres/` | Schema, sample data, roles, decoys, and the image with pgAudit |
| `detector/` | `detector.py` sends alerts to Discord, `archive.py` copies them to Neon |
| `app/` | Simulated normal users |
| `attacks/` | The five theft scenarios and the measurements |
| `leakcheck/` | Checks whether a file contains the decoy customers |
| `cloud/` | Schema and setup for the evidence store on Neon |
| `tests/` | Unit tests |
