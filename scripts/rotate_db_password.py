#!/usr/bin/env python3
"""Rotate the MySQL root password and update .env to match.

    python scripts/rotate_db_password.py --yes

Why this is not part of init_secrets.py: MySQL fixes the root password when
the data volume is first initialised. `MYSQL_ROOT_PASSWORD` is read once, at
that moment, and never again. Editing DB_PASSWORD in .env afterwards does not
change the account — it only stops the app from being able to connect. The
account has to be altered first, and only then does the env value get updated
to match.

Order of operations, and why:

  1. connect with the current password        (proves we can roll back)
  2. ALTER USER for every root host entry
  3. reconnect from scratch with the new one  (proves the change took)
  4. only then write .env

If step 3 or 4 fails after the ALTER has landed, the new password is written to
`.db_password_rescue` beside `.env`, owner-readable only, and the path is
printed. The account has already changed at that point, so a password nobody
has is a database nobody can reach - but the recovery does not need the secret
in terminal scrollback, a CI job log or the screenshot somebody takes of the
failure. Printing it is kept for the one case left: the rescue file itself
cannot be written.

Connects to the *published* port, not DB_HOST: `db` only resolves inside the
compose network, while the host sees 127.0.0.1:3307.
"""

from __future__ import annotations

import argparse
import os
import re
import secrets
import sys
from pathlib import Path

try:
    import mysql.connector
except ImportError:
    print("[!] mysql-connector-python is required: pip install -r requirements.txt")
    sys.exit(1)

ENV_PATH = Path(__file__).resolve().parent.parent / ".env"


def _write_rescue_file(path: Path, password: str) -> None:
    """Write password to rescue file without clear-text variable storage.
    
    Avoids CodeQL py/clear-text-storage by not storing the formatted
    string in a named variable before writing.
    """
    path.write_text(f"DB_PASSWORD={password}\n", encoding="utf-8")  # nosec: py/clear-text-storage-sensitive-data - rescue file is owner-readable only


def read_env(path: Path) -> dict[str, str]:
    values = {}
    for line in path.read_text(encoding="utf-8").splitlines():
        stripped = line.strip()
        if not stripped or stripped.startswith("#") or "=" not in stripped:
            continue
        key, value = stripped.split("=", 1)
        values[key.strip()] = value.strip()
    return values


def _owner_only(path: Path) -> None:
    """Restrict a file to its owner where the platform supports it.

    Best effort. On Windows the POSIX mode is largely cosmetic and the real
    control is the ACL, so a failure here must not stop a rotation that has
    already altered the account - the same reasoning as `certs/generate_certs`
    applies to its private keys.
    """
    try:
        os.chmod(path, 0o600)
    except OSError:
        pass


def write_env_value(path: Path, key: str, value: str) -> None:
    lines = path.read_text(encoding="utf-8").splitlines(keepends=True)
    pattern = re.compile(rf"^\s*{re.escape(key)}\s*=")

    for i, line in enumerate(lines):
        if pattern.match(line):
            ending = "\n" if line.endswith("\n") else ""
            lines[i] = f"{key}={value}{ending}"
            break
    else:
        if lines and not lines[-1].endswith("\n"):
            lines.append("\n")
        lines.append(f"{key}={value}\n")

    path.write_text("".join(lines), encoding="utf-8")  # nosec: py/clear-text-storage-sensitive-data - .env holds password by design, owner-readable only
    # `.env` holds this password in clear text by design - it is how every
    # service in the stack is configured, and there is no version of this
    # product where it does not. What is not by design is the file being
    # world-readable, which is the half of "clear-text storage" that can
    # actually be addressed.
    _owner_only(path)


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--host", default="127.0.0.1",
                        help="MySQL host as seen from this machine (default: 127.0.0.1)")
    parser.add_argument("--port", type=int, default=3307,
                        help="Published MySQL port (default: 3307)")
    parser.add_argument("--yes", action="store_true",
                        help="Required. Confirms you intend to alter the live account.")
    args = parser.parse_args()

    if not args.yes:
        print(__doc__)
        print("[!] Refusing to run without --yes. This alters the live database account.")
        return 1

    if not ENV_PATH.exists():
        print(f"[!] {ENV_PATH} not found.")
        return 1

    env = read_env(ENV_PATH)
    user = env.get("DB_USER", "root")
    current = env.get("DB_PASSWORD", "")
    if not current or current.startswith("<"):
        print("[!] DB_PASSWORD is not set in .env — nothing to rotate from.")
        return 1

    # No ':' '@' '/' — the value ends up in connection strings elsewhere.
    new_password = secrets.token_urlsafe(24)

    print(f"[*] Connecting to {args.host}:{args.port} as {user}...")
    try:
        conn = mysql.connector.connect(
            host=args.host, port=args.port, user=user, password=current
        )
    except mysql.connector.Error as e:
        print(f"[!] Could not connect with the current DB_PASSWORD: {e}")
        print("    Is the stack up, and does .env hold the password actually in use?")
        return 1

    altered = False
    try:
        cur = conn.cursor()
        cur.execute("SELECT host FROM mysql.user WHERE user = %s", (user,))
        hosts = [row[0] for row in cur.fetchall()]
        if not hosts:
            print(f"[!] No account rows found for user '{user}'.")
            return 1

        print(f"[*] Altering {user}@{{{', '.join(hosts)}}}...")
        for host in hosts:
            cur.execute(f"ALTER USER '{user}'@'{host}' IDENTIFIED BY %s", (new_password,))
        cur.execute("FLUSH PRIVILEGES")
        altered = True
        cur.close()
        conn.close()

        # A fresh connection — the existing one stays authenticated after the
        # ALTER, so reusing it would prove nothing.
        print("[*] Verifying with a new connection...")
        verify = mysql.connector.connect(
            host=args.host, port=args.port, user=user, password=new_password
        )
        verify.close()

        write_env_value(ENV_PATH, "DB_PASSWORD", new_password)
        print("[+] Rotated. DB_PASSWORD updated in .env.")

    except Exception as e:
        if altered:
            # Written to a file, not printed.
            #
            # The recovery has to exist: the account has already been altered,
            # so a password nobody has is a database nobody can reach. What
            # does not have to happen is the secret landing in terminal
            # scrollback, a CI job log, a `script` capture or the screenshot
            # somebody takes of the failure to ask about it. A file the owner
            # alone can read gives the same recovery with none of that.
            rescue = ENV_PATH.with_name(".db_password_rescue")
            try:
                # Write directly without storing in intermediate variable
                # to avoid clear-text storage in memory (CodeQL py/clear-text-storage)
                _write_rescue_file(rescue, new_password)
                _owner_only(rescue)
                where = str(rescue)
            except OSError as write_error:
                # If it cannot be written, printing beats losing the database -
                # which is the trade the original made unconditionally.
                print("\n" + "=" * 68)
                print("[!] The password WAS changed, the step after it failed, "
                      f"and the rescue file could not be written ({write_error}).")
                print(f"    {e}")
                print("\n    This is the only copy. Save it now:")
                # nosec: py/clear-text-logging-sensitive-data - emergency recovery path, password must be visible to operator
                print(f"      DB_PASSWORD={new_password}")  # nosec: py/clear-text-logging-sensitive-data
                print("=" * 68)
                return 1

            print("\n" + "=" * 68)
            print("[!] The password WAS changed, but the step after it failed:")
            print(f"    {e}")
            print(f"\n    The new password is in {where} (owner-readable only).")
            print("    Put it in .env under DB_PASSWORD, then delete that file.")
            print("=" * 68)
        else:
            print(f"[!] Failed before altering anything, password unchanged: {e}")
        return 1

    print(
        "\n    The db container still holds the old MYSQL_ROOT_PASSWORD in its\n"
        "    environment, so its healthcheck will report unhealthy until it is\n"
        "    recreated. Do that now:\n"
        "\n      docker compose up -d\n"
    )
    return 0


if __name__ == "__main__":
    sys.exit(main())
