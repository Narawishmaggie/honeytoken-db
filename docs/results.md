# Detection results

Measured on 2026-12-29 10:54 with `python attacks/run.py --rounds 1`.

| Theft scenario | ATT&CK | Found by | Detected | Median delay |
| --- | --- | --- | --- | --- |
| Read the decoy table | T1213.006 | Live alert | 1/1 | 1.28 s |
| Export the decoy table with COPY | T1213.006 | Live alert | 1/1 | 1.38 s |
| Dump the whole database with pg_dump | T1213.006 | Live alert | 1/1 | 1.55 s |
| Log in with the planted password | T1078 | Live alert | 1/1 | 0.66 s |
| Steal only the real customers table | T1213.006 | Leak check on the file | 1/1 | - |

Alert delay: median 1.33 s, slowest 1.55 s, over 4 alerts. The delay runs from the database log entry until Discord accepted the message.

- **False alerts:** 0 during 50 normal queries (0 failed) over 2 minutes.
- **Network separation:** a container outside the shop network could not reach the database.
- **Known gap:** a thief who avoids the bait and copies only the real customers table raised a live alert in 0 of 1 rounds. The theft shows only when the file surfaces and the leak check finds the decoy customers.
