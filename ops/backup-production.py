"""Publish verified SQLite snapshots or rehearse recovery from a copied snapshot."""

import argparse
import hashlib
import json
import os
import re
import shutil
import sqlite3
import sys
import tempfile
from contextlib import closing
from datetime import UTC, datetime
from itertools import zip_longest
from pathlib import Path

ROOT = Path("/var/backups/vault-zeta-production/daily")
SOURCES = {
    "vault.db": Path("/var/lib/private/vault-zeta-mcp-staging/vault.db"),
    "issuer.db": Path("/var/lib/private/vault-zeta-oauth-issuer/oauth.db"),
}


class BackupError(RuntimeError):
    """A fixed diagnostic safe to include in the operator log."""


def readonly(path):
    return sqlite3.connect(f"{path.as_uri()}?mode=ro", uri=True, timeout=15)


def check(database):
    if database.execute("PRAGMA integrity_check").fetchall() != [("ok",)]:
        raise BackupError("sqlite_integrity_failed")
    if database.execute("PRAGMA foreign_key_check").fetchone() is not None:
        raise BackupError("foreign_key_check_failed")


def check_json_rows(db, query, expected=dict):
    # Decode one row at a time. SQLite can report "ok" even for unreadable application data.
    for row in db.execute(query):
        try:
            if not all(isinstance(json.loads(value), expected) for value in row):
                raise BackupError("invalid_record_json")
        except (TypeError, ValueError, RecursionError):
            raise BackupError("invalid_record_json") from None


def check_role(db, name):
    try:
        if name == "issuer.db":
            db.execute("SELECT model, id, expires_at FROM artifacts LIMIT 0")
            check_json_rows(db, "SELECT payload FROM artifacts")
            return
        if name != "vault.db":
            raise BackupError("unknown_database_role")
        db.execute("SELECT id, content, scope FROM memories LIMIT 0")
        db.execute("SELECT memory_id, content, scope FROM memories_fts LIMIT 0")
        db.execute("SELECT mission_id, status, updated_at FROM mission_snapshots LIMIT 0")
        db.execute("SELECT mission_id, task_id, status FROM mission_tasks LIMIT 0")
        db.execute("SELECT mission_id, task_id, depends_on_task_id FROM mission_task_deps LIMIT 0")
        db.execute("SELECT mission_id, seq, event_type FROM mission_events LIMIT 0")
        invalid = db.execute(
            "SELECT 1 FROM mission_snapshots WHERE typeof(revision) != 'integer' OR revision < 1 LIMIT 1"
        ).fetchone()
        if invalid:
            raise BackupError("invalid_checkpoint_revision")
        check_json_rows(db, "SELECT snapshot_json FROM mission_snapshots")
        check_json_rows(db, "SELECT payload_json, result_json FROM mission_tasks")
        check_json_rows(db, "SELECT payload_json FROM mission_events")
        check_json_rows(db, "SELECT metadata_json FROM memories")
        check_json_rows(db, "SELECT metadata_json FROM entities")
        if any(column[1] == "tags_json" for column in db.execute("PRAGMA table_info(memories)")):
            check_json_rows(db, "SELECT tags_json FROM memories", list)
        if db.execute("SELECT 1 FROM sqlite_schema WHERE name = 'vault_operations'").fetchone():
            check_json_rows(db, "SELECT result_json FROM vault_operations")
    except sqlite3.OperationalError as exc:
        if getattr(exc, "sqlite_errorcode", None) == sqlite3.SQLITE_ERROR:
            raise BackupError("unexpected_database_schema") from None
        raise
    # SQLite's integrity_check alone cannot detect an internally valid search index
    # whose documents no longer match the canonical memories. Work only on the restore.
    db.execute("INSERT INTO memories_fts(memories_fts) VALUES ('integrity-check')")
    missing = db.execute("""
        SELECT id, content, scope FROM memories
        EXCEPT SELECT memory_id, content, scope FROM memories_fts LIMIT 1
    """).fetchone()
    counts = db.execute(
        "SELECT (SELECT count(*) FROM memories), (SELECT count(*) FROM memories_fts)"
    ).fetchone()
    if missing is not None or counts[0] != counts[1]:
        raise BackupError("search_index_mismatch")


def restore_and_compare(snapshot, restore_path, name):
    with closing(readonly(snapshot)) as saved, closing(sqlite3.connect(restore_path)) as restored:
        saved.backup(restored)
        check(restored)
        if any(a != b for a, b in zip_longest(saved.iterdump(), restored.iterdump())):
            raise BackupError("restore_content_mismatch")
        if name is not None:
            check_role(restored, name)


def digest(path):
    with path.open("rb") as data:
        return hashlib.file_digest(data, "sha256").hexdigest()


def backup_one(source, snapshot, restore_path, *, name=None):
    with closing(readonly(source)) as live, closing(sqlite3.connect(snapshot)) as saved:
        live.backup(saved)
        # A published file must be recoverable on its own, including committed WAL data.
        saved.execute("PRAGMA journal_mode = DELETE")
        check(saved)
    restore_and_compare(snapshot, restore_path, name)
    return digest(snapshot)


def publish(root, sources):
    if sources.keys() != SOURCES.keys():
        raise BackupError("incomplete_database_set")
    if shutil.disk_usage(root).free < 2 * 1024**3:
        raise BackupError("insufficient_free_space")
    now = datetime.now(UTC).strftime("%Y%m%dT%H%M%S.%fZ")
    with tempfile.TemporaryDirectory(dir=root, prefix=".snapshot-") as temp:
        snapshot = Path(temp, "verified")
        snapshot.mkdir(mode=0o700)
        manifest = []
        for name, source in sources.items():
            checksum = backup_one(source, snapshot / name, Path(temp, f"restored-{name}"), name=name)
            manifest.append(f"{checksum}  {name}\n")
        (snapshot / "SHA256SUMS").write_text("".join(manifest), encoding="ascii")
        snapshot.rename(root / now)
    return now


def verify(snapshot):
    manifest = snapshot / "SHA256SUMS"
    if manifest.is_symlink() or not manifest.is_file():
        raise BackupError("invalid_manifest")
    with manifest.open("rb") as stream:
        data = stream.read(1025)
    if len(data) > 1024:
        raise BackupError("invalid_manifest")
    checksums = {}
    for line in data.splitlines():
        match = re.fullmatch(rb"([0-9a-f]{64})  (vault\.db|issuer\.db)", line)
        if not match:
            raise BackupError("invalid_manifest")
        checksum, name = (part.decode("ascii") for part in match.groups())
        if name in checksums:
            raise BackupError("invalid_manifest")
        checksums[name] = checksum
    if checksums.keys() != SOURCES.keys():
        raise BackupError("invalid_manifest")

    with tempfile.TemporaryDirectory(prefix="vault-zeta-verify-") as temp:
        for name, expected in checksums.items():
            source = snapshot / name
            if source.is_symlink() or not source.is_file():
                raise BackupError("invalid_snapshot_file")
            for suffix in ("-wal", "-journal"):
                sidecar = snapshot / (name + suffix)
                if sidecar.is_symlink() or (sidecar.exists() and sidecar.stat().st_size):
                    raise BackupError("snapshot_has_sidecar")
            copy = Path(temp, name)
            shutil.copyfile(source, copy)
            if digest(copy) != expected:
                raise BackupError("checksum_mismatch")
            restore_and_compare(copy, Path(temp, f"restored-{name}"), name)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument(
        "--verify",
        metavar="DIRECTORY",
        type=Path,
        help="check both archived databases through a disposable restore",
    )
    args = parser.parse_args()
    os.umask(0o077)
    operation = "backup_verify" if args.verify is not None else "backup_create"
    try:
        result = {}
        if args.verify is not None:
            verify(args.verify)
        else:
            result["snapshot"] = publish(ROOT, SOURCES)
    except (BackupError, OSError, sqlite3.DatabaseError) as exc:
        reason = str(exc) if isinstance(exc, BackupError) else type(exc).__name__
        print(json.dumps({"event": operation, "ok": False, "reason": reason}), file=sys.stderr)
        return 1
    print(json.dumps({"event": operation, "ok": True, "databases": list(SOURCES), **result}))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
