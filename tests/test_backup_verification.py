"""Operator acceptance tests for published and transported SQLite snapshot sets."""

import hashlib
import importlib.util
import json
import shutil
import sqlite3
import subprocess
import sys
from contextlib import closing
from pathlib import Path

import pytest

from vault_zeta.store import VaultZetaStore

SCRIPT = Path(__file__).resolve().parents[1] / "ops" / "backup-production.py"
spec = importlib.util.spec_from_file_location("backup_production", SCRIPT)
backup = importlib.util.module_from_spec(spec)
spec.loader.exec_module(backup)


@pytest.fixture
def databases(tmp_path):
    sources = {name: tmp_path / name for name in ("vault.db", "issuer.db")}
    with (
        VaultZetaStore(sources["vault.db"]) as vault,
        closing(sqlite3.connect(sources["issuer.db"])) as issuer,
    ):
        # Keep connections open so the online backup must include committed WAL frames.
        issuer.execute("PRAGMA journal_mode=WAL")
        issuer.execute("CREATE TABLE artifacts(model TEXT,id TEXT,payload TEXT,expires_at INTEGER)")
        issuer.execute("INSERT INTO artifacts VALUES ('Grant','fixture','{}',123)")
        issuer.commit()
        vault.add_memory(kind="semantic", content="recoverable marker", source="fixture", verified=True)
        vault.save_mission("quality", status="planned", snapshot={"objective": "restore me"})
        yield sources


def verify_cli(directory):
    return subprocess.run(
        [sys.executable, str(SCRIPT), "--verify", str(directory)], capture_output=True, text=True, timeout=20
    )


def test_transport_and_restore_both_live_databases(tmp_path, databases):
    root = tmp_path / "daily"
    root.mkdir()
    snapshot = root / backup.publish(root, databases)
    copy = tmp_path / "copied"
    shutil.copytree(snapshot, copy)
    original = {p.name: p.read_bytes() for p in copy.iterdir()}
    assert set(original) == {"issuer.db", "vault.db", "SHA256SUMS"}
    result = verify_cli(copy)
    assert result.returncode == 0, result.stderr
    assert json.loads(result.stdout) == {
        "event": "backup_verify",
        "ok": True,
        "databases": ["vault.db", "issuer.db"],
    }
    assert {p.name: p.read_bytes() for p in copy.iterdir()} == original
    with VaultZetaStore(copy / "vault.db", read_only=True) as recovered:
        assert recovered.load_mission("quality").revision == 1
        assert recovered.search("recoverable")[0].content == "recoverable marker"
    with closing(backup.readonly(copy / "issuer.db")) as issuer:
        assert issuer.execute("SELECT id FROM artifacts").fetchone() == ("fixture",)


@pytest.mark.parametrize(
    "fault,reason",
    [
        ("changed_bytes", "checksum_mismatch"),
        ("wrong_role", "unexpected_database_schema"),
        ("missing_role", "invalid_manifest"),
        ("duplicate_role", "invalid_manifest"),
        ("unlisted_path", "invalid_manifest"),
        ("missing_file", "invalid_snapshot_file"),
        ("external_file", "invalid_snapshot_file"),
        ("pending_wal", "snapshot_has_sidecar"),
    ],
)
def test_copied_set_failure_returns_safe_diagnostic(tmp_path, databases, fault, reason):
    root = tmp_path / "daily"
    root.mkdir()
    snapshot = root / backup.publish(root, databases)
    manifest = snapshot / "SHA256SUMS"
    vault = snapshot / "vault.db"
    if fault == "changed_bytes":
        with vault.open("ab") as f:
            f.write(b"bad copy")
    elif fault == "wrong_role":
        shutil.copyfile(snapshot / "issuer.db", vault)
        manifest.write_text(
            "".join(f"{hashlib.sha256((snapshot / n).read_bytes()).hexdigest()}  {n}\n" for n in databases)
        )
    elif fault in {"missing_role", "duplicate_role", "unlisted_path"}:
        line = manifest.read_text().splitlines(keepends=True)[0]
        manifest.write_text(
            {
                "missing_role": line,
                "duplicate_role": line + line,
                "unlisted_path": line.replace("vault.db", "../sensitive-marker"),
            }[fault]
        )
    elif fault in {"missing_file", "external_file"}:
        vault.unlink()
        if fault == "external_file":
            vault.symlink_to(databases["vault.db"])
    else:
        (snapshot / "issuer.db-wal").write_bytes(b"pending")
    result = verify_cli(snapshot)
    assert result.returncode == 1 and not result.stdout
    assert json.loads(result.stderr) == {"event": "backup_verify", "ok": False, "reason": reason}


@pytest.mark.parametrize("fault", ["missing", "duplicate", "stale", "foreign_key", "issuer_unavailable"])
def test_invalid_backup_is_never_published(tmp_path, databases, fault):
    root = tmp_path / "daily"
    root.mkdir()
    if fault == "issuer_unavailable":
        databases["issuer.db"] = tmp_path / "no-issuer"
    else:
        sql = {
            "missing": "DELETE FROM memories_fts",
            "duplicate": "INSERT INTO memories_fts(memory_id, content, scope) SELECT id, content, scope FROM memories",
            "stale": "UPDATE memories_fts SET scope='obsolete-scope'",
            "foreign_key": "UPDATE memories SET supersedes_id='missing-id'",
        }[fault]
        with closing(sqlite3.connect(databases["vault.db"])) as db:
            db.execute("PRAGMA foreign_keys=OFF")
            db.execute(sql)
            db.commit()
    with pytest.raises((backup.BackupError, sqlite3.DatabaseError)):
        backup.publish(root, databases)
    assert list(root.iterdir()) == []


@pytest.mark.parametrize(
    "name,statement,reason",
    [
        ("vault.db", "UPDATE mission_snapshots SET snapshot_json='{'", "invalid_record_json"),
        ("vault.db", "UPDATE mission_snapshots SET snapshot_json='[]'", "invalid_record_json"),
        ("vault.db", "UPDATE mission_snapshots SET revision=0", "invalid_checkpoint_revision"),
        ("vault.db", "UPDATE memories SET metadata_json='broken'", "invalid_record_json"),
        ("vault.db", "UPDATE memories SET tags_json='{}'", "invalid_record_json"),
        ("issuer.db", "UPDATE artifacts SET payload='null'", "invalid_record_json"),
    ],
)
def test_application_corruption_with_matching_checksum(tmp_path, databases, name, statement, reason):
    root = tmp_path / "daily"
    root.mkdir()
    snapshot = root / backup.publish(root, databases)
    with closing(sqlite3.connect(snapshot / name)) as db:
        db.execute(statement)
        db.commit()
        assert db.execute("PRAGMA integrity_check").fetchall() == [("ok",)]
    # A fresh digest models bad application data already present at backup time.
    (snapshot / "SHA256SUMS").write_text(
        "".join(f"{hashlib.sha256((snapshot / n).read_bytes()).hexdigest()}  {n}\n" for n in databases)
    )
    result = verify_cli(snapshot)
    assert result.returncode == 1
    assert json.loads(result.stderr)["reason"] == reason
