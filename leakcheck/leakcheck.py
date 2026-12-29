"""Check whether a leaked file came from this database.

Usage: python leakcheck/leakcheck.py FILE [FILE ...]
"""
import gzip
import sys
from pathlib import Path

DECOYS = Path(__file__).with_name("decoys.txt").read_text().split()


def find_decoys(data):
    """Return the decoy emails that appear in the file contents (bytes)."""
    if data[:2] == b"\x1f\x8b":
        data = gzip.decompress(data)
    # Windows PowerShell saves output as UTF-16, which adds a zero byte per letter.
    text = data.replace(b"\0", b"").decode("utf-8", errors="ignore").lower()
    return [email for email in DECOYS if email in text]


def main(paths):
    if not paths:
        sys.exit(__doc__)
    for path in paths:
        found = find_decoys(Path(path).read_bytes())
        verdict = "came from our database" if found else "no decoy found"
        print(f"{path}: {verdict} ({len(found)}/{len(DECOYS)} decoys)")
        for email in found:
            print(f"  {email}")


if __name__ == "__main__":
    main(sys.argv[1:])
