# Detection results

Measured on 2026-12-29 12:30 with `python attacks/run.py --rounds 3`.

| Theft scenario | ATT&CK | Found by | Detected | Median delay |
| --- | --- | --- | --- | --- |
| Read the decoy table | T1213.006 | Live alert | 3/3 | 0.97 s |
| Export the decoy table with COPY | T1213.006 | Live alert | 3/3 | 0.66 s |
| Dump the whole database with pg_dump | T1213.006 | Live alert | 3/3 | 1.04 s |
| Log in with the planted password | T1078 | Live alert | 3/3 | 0.69 s |
| Steal only the real customers table | T1213.006 | Leak check on the file | 3/3 | - |

Alert delay: median 0.88 s, slowest 1.43 s, over 12 alerts. The delay runs from the database log entry until Discord accepted the message.

- **False alerts:** 0 during 2700 normal queries (0 failed) over 92 minutes.
- **Network separation:** a container outside the shop network could not reach the database.
- **Known gap:** a thief who avoids the bait and copies only the real customers table raised a live alert in 0 of 3 rounds. The theft shows only when the file surfaces and the leak check finds the decoy customers.
