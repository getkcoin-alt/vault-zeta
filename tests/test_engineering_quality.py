import json
import os
import secrets
import sqlite3
import subprocess
import sys
from contextlib import closing
from pathlib import Path

import pytest

from test_foundation import call, client
from test_mcp_http_auth import running_server
from vault_zeta.intelligence_tools import storage_error
from vault_zeta.mcp_server import create_server
from vault_zeta.store import VaultZetaStore


def test_published_owner_schemas_match_registry():
    root = Path(__file__).resolve().parents[1]
    actual = subprocess.check_output([sys.executable, str(root / "examples/export_mcp_schemas.py")])
    assert json.loads(actual) == json.loads((root / "docs/mcp-tool-schemas.json").read_bytes())


@pytest.mark.asyncio
async def test_health_and_legacy_failures_over_http(tmp_path):
    token = secrets.token_urlsafe(32)
    private_marker = "unpublished-fixture-value"
    with running_server(tmp_path, "streamable-http", token) as port:
        async with client(port, token) as session:
            healthy = await call(session, "vault_health")
            assert healthy["ready"] and healthy["mission_schema"] and healthy["fts5"]
            with closing(sqlite3.connect(tmp_path / "vault.db")) as db:
                db.execute("ALTER TABLE mission_snapshots RENAME COLUMN revision TO missing_revision")
                db.execute(f"""CREATE TRIGGER fixture_failure BEFORE INSERT ON memories
                               BEGIN SELECT RAISE(ABORT, '{private_marker}'); END""")
                db.commit()
            degraded = await call(session, "vault_health")
            assert not degraded["ready"] and not degraded["ok"]
            assert degraded["error"] == "storage_error"
            assert "missing_revision" not in str(degraded)
            failed = await call(session, "memory_save", content="synthetic")
            assert not failed["saved"] and failed["error"] == "storage_error"
            assert private_marker not in str(failed)
            with closing(sqlite3.connect(tmp_path / "vault.db")) as db:
                db.execute("ALTER TABLE mission_snapshots RENAME COLUMN missing_revision TO revision")
            assert (await call(session, "vault_health"))["ready"]
    log = (tmp_path / "server.log").read_text()
    assert private_marker not in log
    events = [json.loads(line) for line in log.splitlines() if line.startswith('{"event":')]
    assert {"event": "tool_failed", "tool": "memory_save", "reason": "storage_error"} in events
    assert any(e.get("event") == "tool_rejected" and e.get("tool") == "vault_health" for e in events)


def test_locked_database_reports_retryable_error(tmp_path):
    path = tmp_path / "busy.db"
    with closing(sqlite3.connect(path)) as writer, closing(sqlite3.connect(path, timeout=0)) as second:
        writer.execute("BEGIN IMMEDIATE")
        with pytest.raises(sqlite3.OperationalError) as info:
            second.execute("BEGIN IMMEDIATE")
        code, message = storage_error(info.value)
        assert code == "busy" and "request_id" in message


@pytest.mark.asyncio
async def test_blank_provenance_and_mission_are_rejected_before_writing(tmp_path):
    db = tmp_path / "vault.db"
    server = create_server(str(db))
    response = await call(server, "mission_create", mission_id="   ", objective="review", request_id="m")
    assert not response["ok"] and response["error"] == "invalid_input"
    base = {"content": "observation", "scope": "project", "source": "fixture"}
    for field in ("source_session", "source_mission"):
        invalid = {**base, field: "  "}
        assert not (await call(server, "memory_validate", memory=invalid))["ok"]
        assert (await call(server, "memory_store", memory=invalid, request_id="retry"))[
            "error"
        ] == "invalid_input"
    with closing(sqlite3.connect(db)) as conn:
        for table in ("memories", "mission_snapshots", "vault_operations"):
            assert conn.execute(f"SELECT count(*) FROM {table}").fetchone()[0] == 0
    assert (await call(server, "memory_store", memory=base, request_id="retry"))["ok"]


@pytest.mark.parametrize("case", ["blank_db", "host", "mixed_auth", "malformed_key", "private_key", "bad_db"])
def test_startup_rejects_bad_configuration_without_exposing_values(tmp_path, case):
    path = tmp_path / "private-path-canary.db"
    key = tmp_path / "key"
    env = {k: v for k, v in os.environ.items() if not k.startswith("VAULT_ZETA_")}
    env["VAULT_ZETA_DB"] = str(path)
    args = ["--transport", "streamable-http"]
    marker = "operator-private-canary"
    if case == "blank_db":
        env["VAULT_ZETA_DB"] = " "
    elif case == "host":
        args += ["--host", " "]
    elif case == "bad_db":
        path.write_bytes(marker.encode())
        args = ["--transport", "stdio"]
    else:
        args += [
            "--oauth-issuer",
            "https://vault.example",
            "--oauth-resource",
            "https://vault.example/mcp/oauth",
            "--oauth-public-key",
            str(key),
        ]
        if case == "mixed_auth":
            env["VAULT_ZETA_HTTP_TOKEN"] = secrets.token_urlsafe(40)
        elif case == "private_key":
            key.write_text(json.dumps({"kty": "RSA", "d": marker, "n": "eA", "e": "AQAB"}))
        else:
            key.write_text(json.dumps({"unexpected": marker}))
    response = subprocess.run(
        [sys.executable, "-m", "vault_zeta.mcp_server", *args],
        env=env,
        input="",
        capture_output=True,
        text=True,
        timeout=8,
    )
    assert not response.stdout and "Traceback" not in response.stderr
    assert marker not in response.stderr and path.name not in response.stderr
    if case == "bad_db":
        assert response.returncode == 1
        assert '{"event":"startup_failed","reason":"storage_error"}' in response.stderr
        assert path.read_bytes() == marker.encode()
    else:
        assert response.returncode == 2
        assert not path.exists()
        if case == "mixed_auth":
            assert "separate listeners" in response.stderr


@pytest.mark.asyncio
async def test_unreadable_checkpoint_is_a_storage_failure(tmp_path):
    path = tmp_path / "vault.db"
    server = create_server(str(path))
    await call(server, "mission_create", mission_id="fixture", objective="resume", request_id="init")
    with closing(sqlite3.connect(path)) as db:
        db.execute("UPDATE mission_snapshots SET snapshot_json='private-invalid-value'")
        db.commit()
    for tool in ("mission_load", "mission_resume"):
        result = await call(server, tool, mission_id="fixture")
        assert result["error"] == "storage_error"
        assert "private-invalid-value" not in str(result)


def test_invalid_checkpoint_inputs_leave_the_previous_revision_intact(tmp_path):
    with VaultZetaStore(tmp_path / "vault.db") as store:
        store.save_mission("fixture", status="planned", snapshot={"step": 1})
        for fields in (
            {"snapshot": []},
            {"snapshot": {"x": float("nan")}},
            {"snapshot": {}, "forced_revision": 0},
        ):
            with pytest.raises(ValueError):
                store.save_mission("fixture", status="running", expected_revision=1, **fields)
        snap = store.load_mission("fixture")
        assert snap.revision == 1 and snap.snapshot == {"step": 1}


@pytest.mark.asyncio
async def test_invalid_legacy_inputs_do_not_echo_private_values(tmp_path):
    server = create_server(str(tmp_path / "vault.db"))
    marker = "private-marker"
    result = await call(server, "memory_save", content="fixture", kind=marker)
    assert result["error"] == "invalid_input" and not result["saved"]
    assert marker not in str(result)
    result = await call(server, "bundle_import", input_dir=str(tmp_path / marker))
    assert not result["imported"] and marker not in str(result)


def test_bundle_revision_validation_is_atomic_and_accepts_legacy_integer_strings(tmp_path):
    bundle = tmp_path / "bundle"
    with VaultZetaStore(tmp_path / "source.db") as source:
        source.add_memory(kind="semantic", content="pending fixture")
        source.save_mission("fixture", status="planned", snapshot={"step": 1})
        source.export_bundle(bundle)
    snapshots = bundle / "snapshots.jsonl"
    record = json.loads(snapshots.read_text())
    with VaultZetaStore(tmp_path / "destination.db") as target:
        for invalid in (False, True, 1.5, 0):
            snapshots.write_text(json.dumps({**record, "revision": invalid}) + "\n")
            with pytest.raises(ValueError, match="positive integer"):
                target.import_bundle(bundle)
            assert target.load_mission("fixture") is None
            assert target.db.execute("SELECT count(*) FROM memories").fetchone()[0] == 0
        snapshots.write_text(json.dumps({**record, "revision": "2"}) + "\n")
        assert target.import_bundle(bundle)["snapshots_added"] == 1
        assert target.load_mission("fixture").revision == 2
