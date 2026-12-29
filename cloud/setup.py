"""Prepare the Neon evidence store and save the writer's address in .env.

Usage: python cloud/setup.py
Asks for the owner connection string from the Neon console. It is used once
and never saved: only the insert-only alert_writer login goes into .env.
"""
import getpass
import os
import re
import secrets
import string
import subprocess
import sys
from pathlib import Path
from urllib.parse import urlsplit

ROOT = Path(__file__).resolve().parent.parent
SETTING = "NEON_ALERTS_URL"


def owner_url(pasted):
    """Accept the bare URL or the full psql command that Neon shows."""
    match = re.search(r"postgres(?:ql)?://[^\s'\"]+", pasted)
    if not match:
        sys.exit("That is not a Neon connection string. It starts with postgresql://")
    url = urlsplit(match.group())
    if not (url.hostname or "").endswith(".neon.tech") or not url.password or "*" in url.password:
        sys.exit("The address must end with .neon.tech and include the password (press Show password in Neon first).")
    return url


def writer_url(url, password):
    host = url.hostname.replace("-pooler.", ".")
    return f"postgresql://alert_writer:{password}@{host}{url.path}"


def new_password():
    alphabet = string.ascii_letters + string.digits
    # Neon asks for lower case, upper case, digits and a symbol.
    return "".join(secrets.choice(alphabet) for _ in range(28)) + "-aZ9"


def save_setting(env_file, value):
    lines = [line for line in env_file.read_text(encoding="ascii").splitlines()
             if not line.startswith(SETTING + "=")]
    env_file.write_text("\n".join([*lines, f"{SETTING}={value}"]) + "\n", encoding="ascii")


def main():
    url = owner_url(getpass.getpass("Paste the Neon connection string (it stays invisible), then press Enter: "))
    password = new_password()
    result = subprocess.run(
        ["docker", "run", "--rm", "-i", "-e", "OWNER_URL", "-e", "WRITER_PASSWORD", "postgres:18",
         "sh", "-c", 'psql -q "$OWNER_URL"'],
        input=(ROOT / "cloud" / "schema.sql").read_bytes(),
        env=os.environ | {"OWNER_URL": url.geturl(), "WRITER_PASSWORD": password},
        capture_output=True,
    )
    if result.returncode:
        error = result.stderr.decode(errors="replace").replace(password, "***").replace(url.password, "***")
        sys.exit(f"Neon setup failed:\n{error}")
    save_setting(ROOT / ".env", writer_url(url, password))
    print("Neon is ready. Saved the insert-only login in .env")


if __name__ == "__main__":
    main()
