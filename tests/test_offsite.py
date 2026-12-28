"""Recovery tests run against a disposable vault and synthetic OAuth artifacts only."""

import importlib.util
import json
import time
from pathlib import Path

import pytest
from cryptography.fernet import Fernet, InvalidToken
from test_backup_verification import databases  # noqa: F401
from vault_zeta import VaultZetaStore, history
from vault_zeta.access import AccessDirectory

script = Path(__file__).resolve().parents[1] / "ops" / "offsite.py"
spec = importlib.util.spec_from_file_location("offsite", script)
offsite = importlib.util.module_from_spec(spec)
spec.loader.exec_module(offsite)
DENIED = "oauth-" + "e" * 64


@pytest.fixture
def site(tmp_path, request, monkeypatch):
    sources = request.getfixturevalue("databases")
    root = tmp_path / "source"
    root.mkdir()
    for name in ("daily", "policies", "agents", "activity", "oauth", "revoked"):
        (root / name).mkdir(mode=0o700)
    history.initialize(root / "history")
    monkeypatch.setenv("VAULT_ZETA_HISTORY_DIR", str(root / "history"))
    monkeypatch.setenv("VAULT_ZETA_REQUIRE_APPROVAL", "1")
    monkeypatch.setenv("VAULT_ZETA_AGENT_NAME", "Fixture")
    (root / "oauth/connections.json").write_text("[]")
    access = AccessDirectory(root)
    access.revoke(DENIED)
    key = access.register(b"synthetic-token" * 4, None, "demo", None)
    access.approve(access.inventory()[key], ["memory.read"], "demo", int(time.time()) + 3600)
    offsite.backup["publish"](root / "daily", sources)
    return root


def export(site):
    return offsite.package("drill", site / "daily", site, site / "history")[0]


def test_offline_restore_preserves_denials_without_reactivating_grants(site, tmp_path):
    box = Fernet(Fernet.generate_key())
    folder = tmp_path / "archive"
    folder.mkdir(mode=0o700)
    payload = export(site)
    name, meta = offsite.retain(payload, "drill", box, folder)
    copy = folder / name
    assert not copy.stat().st_mode & 0o077
    assert b"recoverable marker" not in copy.read_bytes()
    assert b"synthetic-token" not in payload
    assert offsite.recover(copy, "drill", box) == meta
    with pytest.raises(InvalidToken):
        offsite.recover(copy, "drill", Fernet(Fernet.generate_key()))
    with pytest.raises(ValueError):
        offsite.recover(copy, "other", box)
    later = "token-" + "2" * 64
    (site / "revoked" / later).touch()
    offsite.retain(export(site), "drill", box, folder)
    dest = folder / "restored"
    offsite.recover(copy, "drill", box, dest)
    assert (dest / "revoked" / DENIED).is_file()
    assert (dest / "revoked" / later).is_file()
    assert not list((dest / "policies").iterdir())
    assert len(json.loads((dest / "quarantined-approvals.json").read_text())) == 1
    assert (dest / "owner.db").is_file() and (dest / "listener.db").is_file()
    with VaultZetaStore(dest / "vault.db", read_only=True) as v:
        assert v.search("recoverable")[0].source == "fixture"
        assert v.load_mission("quality").revision == 1
    with pytest.raises(ValueError):
        offsite.recover(copy, "drill", box, dest)
    copy.write_bytes(copy.read_bytes()[:-50])
    with pytest.raises(InvalidToken):
        offsite.recover(copy, "drill", box, folder / "partial")
    assert not (folder / "partial").exists()


def test_security_rollback_and_invalid_source_rejected(site, tmp_path):
    box = Fernet(Fernet.generate_key())
    folder = tmp_path / "archive"
    folder.mkdir(mode=0o700)
    first, _ = offsite.retain(export(site), "drill", box, folder)
    (site / "revoked" / DENIED).unlink()
    with pytest.raises(ValueError):
        offsite.retain(export(site), "drill", box, folder)
    assert [f.name for f in folder.iterdir()] == [first]
    (site / "revoked" / DENIED).symlink_to(site / "oauth/connections.json")
    with pytest.raises(ValueError):
        export(site)
    (site / "revoked" / DENIED).unlink()
    next((site / "policies").iterdir()).write_bytes(b"{}")
    with pytest.raises(ValueError):
        export(site)


def test_no_stale_snapshot_or_insecure_key(site, tmp_path):
    key = tmp_path / "key"
    key.write_bytes(Fernet.generate_key())
    key.chmod(0o644)
    with pytest.raises(ValueError):
        offsite.cipher(key)
    key.chmod(0o600)
    box = offsite.cipher(key)
    folder = tmp_path / "archive"
    folder.mkdir(mode=0o700)
    next((site / "daily").iterdir()).rename(site / "daily/20200101T010101.000000Z")
    with pytest.raises(ValueError):
        offsite.retain(export(site), "drill", box, folder)
    assert not list(folder.iterdir())


def test_missing_restore_ack_never_reports_success(site):
    import subprocess
    import sys

    status = site / "receipt"
    status.write_text('{"ok": true}')
    proc = subprocess.run(
        [
            sys.executable,
            str(script),
            "serve",
            "--vault",
            "drill",
            "--daily",
            str(site / "daily"),
            "--access",
            str(site),
            "--receipt",
            str(status),
            "--history",
            str(site / "history"),
        ],
        input=b"",
        capture_output=True,
        timeout=15,
        env={**offsite.os.environ, "PYTHONPATH": str(script.parents[1] / "src")},
    )
    assert proc.returncode != 0 and proc.stdout[:8] == (len(proc.stdout) - 8).to_bytes(8, "big")
    assert json.loads(status.read_text()) == {"ok": False}
    assert b"recoverable marker" not in proc.stderr
