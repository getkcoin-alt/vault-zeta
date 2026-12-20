import asyncio
import hashlib
import json
import secrets
import sqlite3
from contextlib import asynccontextmanager
from datetime import UTC, datetime, timedelta

import httpx2
import pytest
from mcp.server.mcpserver.exceptions import ToolError
from mcp import ClientSession
from mcp.client.streamable_http import streamable_http_client

from test_mcp_http_auth import request, running_server
from vault_zeta.agent_policy import AgentPolicy
from vault_zeta.intelligence import MemoryInput, VaultIntelligence
from vault_zeta.mcp_server import create_server
from vault_zeta.store import VaultZetaStore


def grant(tmp, who, actions):
    token = secrets.token_urlsafe(35)
    path = tmp / (who + ".json")
    policy = {
        "agent": who,
        "scope": "project",
        "mission": "one",
        "actions": actions,
        "expires_at": (datetime.now(UTC) + timedelta(hours=1)).isoformat(),
        "token_sha256": hashlib.sha256(token.encode()).hexdigest(),
    }
    path.write_text(json.dumps(policy))
    path.chmod(0o600)
    return path, token, policy


@asynccontextmanager
async def client(port, token):
    async with httpx2.AsyncClient(headers={"Authorization": "Bearer " + token}) as http:
        async with streamable_http_client(f"http://127.0.0.1:{port}/mcp", http_client=http) as (r, w):
            async with ClientSession(r, w) as session:
                await session.initialize()
                yield session


async def call(session, name, **params):
    response = await session.call_tool(name, params)
    assert not response.is_error, name
    return json.loads(response.content[0].text)


@pytest.mark.asyncio
async def test_named_agents_over_http(tmp_path):
    writer, wt, wg = grant(tmp_path, "author", ["memory.write", "mission.checkpoint", "memory.read"])
    reader, rt, _ = grant(tmp_path, "reviewer", ["memory.read", "mission.read"])
    db = tmp_path / "vault.db"
    with VaultZetaStore(db) as store:
        verified = store.add_memory(
            kind="semantic",
            scope="project",
            content="Source dataset",
            verified=True,
            source="report.csv",
            source_fingerprint="v1",
        )
        other = store.add_memory(kind="semantic", scope="private", content="Other dataset", verified=True)
        store.save_mission("one", status="planned", snapshot={"objective": "reconcile"})
        store.create_task(mission_id="one", task_id="review", title="Review comparison")
        store.save_mission("private", status="planned", snapshot={"objective": "private"})
    args = ["--agent-grant"]
    with (
        running_server(tmp_path, "streamable-http", None, *args, str(writer)) as wp,
        running_server(tmp_path, "streamable-http", None, *args, str(reader)) as rp,
    ):
        async with client(wp, wt) as author, client(rp, rt) as reviewer:
            assert (await call(author, "agent_identity"))["agent"] == "author"
            available = {t.name for t in (await reviewer.list_tools()).tools}
            assert {"mission_resume", "task_list", "memory_get"} <= available
            assert (
                not {"memory_store", "memory_update", "memory_delete", "mission_checkpoint", "bundle_import"}
                & available
            )
            assert (await reviewer.call_tool("memory_store", {})).is_error
            mem = {
                "content": "Named observation",
                "source": "experiment",
                "scope": "project",
                "claim_type": "hypothesis",
                "source_session": "trial-2",
            }
            saved = await call(author, "memory_store", memory=mem, request_id="key")
            assert saved["ok"]
            assert (await call(author, "memory_store", memory=mem, request_id="key"))["replayed"]
            assert (
                await call(author, "memory_store", memory={**mem, "content": "different"}, request_id="key")
            )["error"] == "idempotency_conflict"
            assert (
                await call(author, "memory_store", memory={**mem, "verified": True}, request_id="verify")
            )["error"] == "forbidden_verification"
            assert (await call(reviewer, "memory_get", memory_id=saved["id"], scope="project"))[
                "provenance"
            ] == {
                "principal": "agent/author",
                "reported_session": "trial-2",
                "mission_id": "one",
                "claim_type": "hypothesis",
            }
            assert not (await call(reviewer, "memory_get", memory_id=other.id, scope="project"))["ok"]
            cp = {
                "mission_id": "one",
                "progress": {"step": 2},
                "decisions": ["compare rows"],
                "expected_revision": 1,
            }
            bad = await call(
                author,
                "mission_checkpoint",
                **cp,
                handoff={"verified_memory_ids": [other.id]},
                request_id="bad",
            )
            assert bad["error"] == "unavailable_evidence"
            accepted = await call(
                author,
                "mission_checkpoint",
                **cp,
                handoff={
                    "verified_memory_ids": [verified.id],
                    "next_actions": ["review"],
                    "rationale": ["new input"],
                },
                request_id="checkpoint",
            )
            assert accepted["revision"] == 2
            assert (await call(author, "mission_checkpoint", **cp, request_id="stale"))[
                "error"
            ] == "revision_conflict"
            assert (await call(reviewer, "mission_resume", mission_id="private"))[
                "error"
            ] == "forbidden_mission"
            resumed = await call(reviewer, "mission_resume", mission_id="one")
            assert resumed["plan"]["ready_task_ids"] == ["review"]
            assert resumed["verified_memories"][0]["source"] == "report.csv"
            assert len((await call(reviewer, "task_list", mission_id="one"))["tasks"]) == 1
            assert (await call(reviewer, "task_list", mission_id="private"))["error"]
            with VaultZetaStore(db) as owner:
                assert owner.mark_source_stale("report.csv", current_fingerprint="v2") == 1
            assert (await call(reviewer, "mission_resume", mission_id="one"))["verified_memories"] == []
        for change in (
            {"revoked": True},
            {"expires_at": "2000-01-01T00:00:00+00:00"},
            {"agent": "different"},
            {"actions": [*wg["actions"], "memory.delete"]},
        ):
            writer.write_text(json.dumps({**wg, **change}))
            assert request(wp, "GET", "/mcp", headers={"Authorization": "Bearer " + wt})[0] == 401
        writer.unlink()
        assert request(wp, "GET", "/mcp", headers={"Authorization": "Bearer " + wt})[0] == 401
        assert request(rp, "GET", "/mcp", headers={"Authorization": "Bearer " + wt})[0] == 401


def test_claim_history_and_atomic_receipts(tmp_path):
    with VaultZetaStore(tmp_path / "vault.db") as store:
        api = VaultIntelligence(store, None)
        first = MemoryInput(content="A", scope="project", source="human", claim_type="user_claim")
        original = api.run("memory_store", "one", first.receipt_payload(), lambda: api.store_one(first))
        replacement = MemoryInput(content="B", scope="project", source="model", claim_type="inference")
        result = api.run(
            "memory_update",
            "two",
            {},
            lambda: api.version([store.get_memory(original["id"])], "observed", replacement),
        )
        assert api.provenance(store.get_memory(original["id"]))["claim_type"] == "user_claim"
        assert api.provenance(store.get_memory(result["id"]))["claim_type"] == "inference"
        store.db.execute(
            "CREATE TEMP TRIGGER abort_provenance BEFORE INSERT ON memory_version_provenance "
            "BEGIN SELECT RAISE(ABORT, 'fixture'); END"
        )
        with pytest.raises(sqlite3.IntegrityError):
            api.run("memory_store", "three", {}, lambda: api.store_one(first))
        assert store.db.execute("SELECT count(*) FROM memories").fetchone()[0] == 2
        assert store.db.execute("SELECT count(*) FROM vault_operations").fetchone()[0] == 2


def test_old_row_migration_and_invalid_grant(tmp_path):
    db = tmp_path / "vault.db"
    with VaultZetaStore(db) as store:
        old = store.add_memory(content="Legacy", kind="semantic")
        store.db.execute("DROP TABLE memory_version_provenance")
    with VaultZetaStore(db) as store:
        assert VaultIntelligence(store, None).provenance(store.get_memory(old.id))["principal"] is None
    path, token, policy = grant(tmp_path, "reader", ["memory.read"])
    path.write_text(json.dumps({**policy, "expires_at": "2000-01-01T00:00:00Z"}))
    assert not AgentPolicy(path).accepts(token)
    path.write_text(json.dumps({**policy, "actions": ["execute", "delegate"]}))
    with pytest.raises(ValueError):
        AgentPolicy(path)
    path.chmod(0o666)
    with pytest.raises(ValueError):
        AgentPolicy(path)


def test_independent_receipts_and_granular_invalidation(tmp_path):
    async def run():
        one, _, _ = grant(tmp_path, "first", ["memory.write"])
        two, _, _ = grant(tmp_path, "second", ["memory.write", "memory.update", "memory.delete"])
        db = str(tmp_path / "vault.db")
        a, b = (create_server(db, agent_policy=AgentPolicy(path)) for path in (one, two))
        mem = {"content": "one", "source": "note", "scope": "project"}
        first = await call(a, "memory_store", memory=mem, request_id="same")
        second = await call(b, "memory_store", memory={**mem, "content": "two"}, request_id="same")
        assert first["id"] != second["id"]
        with pytest.raises(ToolError, match="Unknown tool"):
            await a.call_tool("memory_update", {})
        with pytest.raises(ToolError, match="Unknown tool"):
            await a.call_tool("memory_delete", {})
        updated = await call(
            b,
            "memory_update",
            memory_id=second["id"],
            replacement={**mem, "content": "three"},
            reason="corrected",
            request_id="update",
        )
        assert updated["ok"]
        assert not (await call(b, "memory_delete", memory_id=updated["id"]))["deleted"]
        assert (
            await call(b, "memory_delete", memory_id=updated["id"], scope="project", request_id="remove")
        )["deleted"]

    asyncio.run(run())


def test_physical_and_portable_provenance(tmp_path):
    with VaultZetaStore(tmp_path / "source.db") as source:
        path, _, _ = grant(tmp_path, "analyst", ["memory.write"])
        api = VaultIntelligence(source, "project", AgentPolicy(path).grant)
        body = MemoryInput(content="Row count", scope="project", source="log", claim_type="inference")
        mid = api.run("memory_store", "one", body.receipt_payload(), lambda: api.store_one(body))["id"]
        source.export_bundle(tmp_path / "bundle")
        with sqlite3.connect(tmp_path / "copy.db") as physical:
            source.db.backup(physical)
    with VaultZetaStore(tmp_path / "copy.db") as copy:
        assert VaultIntelligence(copy, None).provenance(copy.get_memory(mid))["principal"] == "agent/analyst"
    with VaultZetaStore(tmp_path / "destination.db") as restored:
        restored.import_bundle(tmp_path / "bundle")
        fields = VaultIntelligence(restored, None).provenance(restored.get_memory(mid))
        assert fields["principal"] is None and fields["reported_principal"] == "agent/analyst"
        assert fields["claim_type"] == "inference" and fields["origin"] == "portable_bundle"


def test_existing_http_session_loses_authority_on_revocation(tmp_path):
    from test_mcp_http_auth import rpc, rpc_result

    path, token, config = grant(tmp_path, "observer", ["memory.read"])
    headers = {"Authorization": "Bearer " + token}
    with running_server(tmp_path, "streamable-http", None, "--agent-grant", str(path)) as port:
        opened = rpc(
            port,
            {
                "id": 1,
                "method": "initialize",
                "params": {
                    "protocolVersion": "2025-06-18",
                    "capabilities": {},
                    "clientInfo": {"name": "fixture", "version": "1"},
                },
            },
            headers,
        )
        session = {
            **headers,
            "Mcp-Session-Id": opened[1]["Mcp-Session-Id"],
            "Mcp-Protocol-Version": rpc_result(opened)["protocolVersion"],
        }
        assert rpc(port, {"method": "notifications/initialized"}, session)[0] == 202
        identity = {"method": "tools/call", "params": {"name": "agent_identity", "arguments": {}}}
        assert rpc(port, {"id": 2, **identity}, session)[0] == 200
        path.write_text(json.dumps({**config, "revoked": True}))
        assert rpc(port, {"id": 3, **identity}, session)[0] == 401


def test_legacy_retry_and_authorship_fields(tmp_path):
    from pydantic import ValidationError

    with VaultZetaStore(tmp_path / "vault.db") as store:
        api = VaultIntelligence(store, None)
        mem = MemoryInput(content="legacy", scope="project", source="fixture")
        old = mem.model_dump(mode="json", exclude={"claim_type", "source_mission", "source_session"})
        previous = api.run("memory_store", "original", old, lambda: api.store_one(mem))
        retried = api.run("memory_store", "original", mem.receipt_payload(), lambda: api.store_one(mem))
        assert retried["replayed"] and retried["id"] == previous["id"]
        with pytest.raises(ValidationError):
            MemoryInput(**old, source_agent="another principal")


def test_changed_grant_cannot_replay_out_of_scope_receipt(tmp_path):
    path, _, config = grant(tmp_path, "same-agent", ["memory.write"])
    with VaultZetaStore(tmp_path / "vault.db") as store:
        mem = MemoryInput(content="Scoped", source="fixture", scope="project")
        initial = VaultIntelligence(store, "project", AgentPolicy(path).grant)
        initial.run("memory_store", "key", mem.receipt_payload(), lambda: initial.store_one(mem))
        path.write_text(json.dumps({**config, "scope": "different"}))
        moved = VaultIntelligence(store, "different", AgentPolicy(path).grant)
        from vault_zeta.intelligence import OperationError

        with pytest.raises(OperationError, match="outside"):
            moved.run("memory_store", "key", mem.receipt_payload(), lambda: moved.store_one(mem))
