"""Take and verify local SQLite backups of the Vault Zeta production databases."""

import hashlib
import os
import shutil
import sqlite3
import tempfile
from contextlib import closing
from datetime import UTC, datetime
from pathlib import Path

ROOT = Path("/var/backups/vault-zeta-production/daily")
SOURCES = {
    "vault.db": Path("/var/lib/private/vault-zeta-mcp-staging/vault.db"),
    "issuer.db": Path("/var/lib/private/vault-zeta-oauth-issuer/oauth.db"),
}


def readonly(path):
    return sqlite3.connect(f"{path.as_uri()}?mode=ro", uri=True, timeout=15)


def check(database):
    if database.execute("PRAGMA integrity_check").fetchall() != [("ok",)]:
        raise RuntimeError("SQLite integrity check failed")
    if database.execute("PRAGMA foreign_key_check").fetchone() is not None:
        raise RuntimeError("SQLite foreign key check failed")


def backup_one(source, snapshot, restore_path):
    with closing(readonly(source)) as live, closing(sqlite3.connect(snapshot)) as saved:
        live.backup(saved)
        check(saved)

    with closing(readonly(snapshot)) as saved, closing(sqlite3.connect(restore_path)) as restored:
        saved.backup(restored)
        check(restored)
        if any(before != after for before, after in zip(saved.iterdump(), restored.iterdump(), strict=True)):
            raise RuntimeError(f"Restored content differs from {snapshot.name}")

    with snapshot.open("rb") as data:
        return hashlib.file_digest(data, "sha256").hexdigest()


def main():
    os.umask(0o077)
    if shutil.disk_usage(ROOT).free < 2 * 1024 ** 3:
        raise RuntimeError("Vault Zeta backup requires at least 2 GiB of free storage")

    now = datetime.now(UTC).strftime("%Y%m%dT%H%M%S.%fZ")
    with tempfile.TemporaryDirectory(dir=ROOT, prefix=".snapshot-") as temp:
        snapshot = Path(temp, "verified")
        snapshot.mkdir(mode=0o700)
        manifest = []
        for name, source in SOURCES.items():
            digest = backup_one(source, snapshot / name, Path(temp, f"restored-{name}"))
            manifest.append(f"{digest}  {name}\n")
        (snapshot / "SHA256SUMS").write_text("".join(manifest))
        destination = ROOT / now
        snapshot.rename(destination)
    print(f"Backup and restore comparison passed for vault.db and issuer.db: {destination}")


if __name__ == "__main__":
    main()
