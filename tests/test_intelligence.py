import asyncio
import json
import sqlite3
from concurrent.futures import ThreadPoolExecutor
from datetime import datetime, timedelta, timezone

import pytest

from mcp.server.mcpserver.exceptions import ToolError

from vault_zeta import VaultZetaStore
from vault_zeta.mcp_server import create_server


async def call(server, tool_name, **arguments):
    result = await server.call_tool(tool_name, arguments)
    assert not result.is_error, result.content
    return json.loads(result.content[0].text)


def memory(content, **fields):
    return {"content": content, "scope": "project/a", "source": "docs/decision.md", **fields}


@pytest.mark.asyncio
async def test_conflicts_lineage_deletion_and_bundle(tmp_path):
    source = tmp_path / "source.db"
    server = create_server(str(source))
    key = {"scope": "project/a", "fact_key": "build/runtime"}
    first = await call(
        server,
        "memory_store",
        request_id="1",
        memory=memory(
            "Project runtime is CPython.",
            fact_key=key["fact_key"],
            verified=True,
            tags=["build"],
        ),
    )
    same = await call(
        server,
        "memory_store",
        request_id="2",
        memory=memory(
            "Project runtime is CPython.",
            fact_key=key["fact_key"],
        ),
    )
    assert same["duplicate"] and same["id"] == first["id"]
    rejected_scope = await call(server, "memory_get", memory_id=first["id"], scope="project/b")
    assert rejected_scope["error"] == "not_found"
    second = await call(
        server,
        "memory_store",
        request_id="3",
        memory=memory(
            "Project runtime is PyPy.",
            fact_key=key["fact_key"],
        ),
    )
    conflict = await call(server, "memory_conflict_detect", **key, limit=1)
    assert conflict["conflicting"] and conflict["truncated"]
    hits = await call(server, "memory_search", query="project runtime", scope=key["scope"])
    assert {hit["state"] for hit in hits["memories"]} == {"conflicting"}
    assert all(hit["content_is_untrusted"] for hit in hits["memories"])
    edited = await call(
        server,
        "memory_update",
        memory_id=first["id"],
        request_id="4",
        reason="Clarify the supported target",
        replacement=memory("Project runtime is CPython 3.12.", fact_key=key["fact_key"]),
    )
    assert edited["supersedes"] == [first["id"]]
    combined = await call(
        server,
        "memory_consolidate",
        memory_ids=[edited["id"], second["id"]],
        request_id="5",
        reason="Confirmed the selected runtime from the build",
        replacement=memory("Project runtime is CPython 3.12.", fact_key=key["fact_key"], verified=True),
    )
    assert (await call(server, "memory_conflict_detect", **key))["conflicting"] is False
    lineage = await call(server, "memory_lineage", memory_id=combined["id"])
    assert {entry["id"] for entry in lineage["lineage"]} == {
        first["id"],
        second["id"],
        edited["id"],
        combined["id"],
    }
    assert lineage["lineage"][-1]["state"] == "current"
    assert (
        await call(server, "memory_archive", memory_id=combined["id"], scope=key["scope"], request_id="a")
    )["ok"]
    assert (await call(server, "memory_list", scope=key["scope"]))["count"] == 0
    assert (
        await call(server, "memory_delete", memory_id=combined["id"], scope=key["scope"], request_id="d")
    )["deleted"]
    deleted = await call(
        server, "memory_get", memory_id=combined["id"], scope=key["scope"], include_history=True
    )
    assert deleted["memory"]["state"] == "deleted"
    with VaultZetaStore(source) as db:
        # Current bundles preserve distinct IDs even for older duplicate rows.
        one = db.add_memory(kind="semantic", content="legacy duplicate", importance=0.1)
        two = db.add_memory(kind="semantic", content="legacy duplicate", importance=0.9)
        db.export_bundle(tmp_path / "bundle")
    with VaultZetaStore(tmp_path / "restored.db") as restored:
        restored.import_bundle(tmp_path / "bundle")
        assert restored.get_memory(one.id).importance == 0.1
        assert restored.get_memory(two.id).importance == 0.9
        assert restored.get_memory(combined["id"]).lifecycle == "deleted"
        assert restored.get_memory(first["id"]).tags == ("build",)
        assert len(restored.get_lineage(combined["id"])) == 4
    assert (
        await call(server, "memory_restore", memory_id=combined["id"], scope=key["scope"], request_id="r")
    )["ok"]
    assert (await call(server, "memory_search", query="runtime", scope=key["scope"]))["count"] == 1


@pytest.mark.asyncio
async def test_scope_enforcement_and_validation(tmp_path):
    filename = str(tmp_path / "scoped.db")
    owner = create_server(filename)
    other = await call(
        owner, "memory_store", request_id="1", memory=memory("private unicorn", scope="project/b")
    )
    await call(
        owner, "memory_store", request_id="sibling", memory=memory("private unicorn", scope="project/a-extra")
    )
    agent = create_server(filename, allowed_scope="project/a")
    exposed = {tool.name for tool in await agent.list_tools()}
    assert {"memory_store", "memory_update", "memory_search", "vault_capabilities"} <= exposed
    assert exposed.isdisjoint(
        {
            "memory_save",
            "memory_delete",
            "memory_lineage",
            "entity_link",
            "mission_load",
            "vault_statistics",
            "bundle_export",
            "bundle_import",
            "memory_restore",
        }
    )
    cap = await call(agent, "vault_capabilities")
    assert cap["scope"] == "project/a" and set(cap["tools"]) == exposed
    assert (await call(agent, "memory_search", query="unicorn"))["count"] == 0
    assert (await call(agent, "memory_search", query="unicorn", scope="project/b"))[
        "error"
    ] == "forbidden_scope"
    assert (await call(agent, "memory_search", query="", include_stale=True))["error"] == "forbidden_history"
    assert (await call(agent, "memory_get", memory_id=other["id"], scope="project/a"))["error"] == "not_found"
    replacement = memory("Agent must not change this", scope="project/a")
    assert (
        await call(
            agent,
            "memory_update",
            memory_id=other["id"],
            replacement=replacement,
            reason="cross-scope",
            request_id="outside",
        )
    )["error"] == "not_found"
    assert (await call(agent, "memory_validate", memory=memory("report", verified=True)))[
        "error"
    ] == "forbidden_verification"
    assert (await call(agent, "memory_validate", memory=memory("report", kind="working")))[
        "error"
    ] == "invalid_input"
    assert (
        await call(agent, "memory_store", request_id="foreign", memory=memory("secret", scope="project/b"))
    )["error"] == "forbidden_scope"
    assert (await call(agent, "memory_validate", memory=memory("sk-1234567890abcdef123456789")))[
        "error"
    ] == "secret_rejected"
    assert (await call(agent, "memory_validate", memory=memory("valid")))["valid"]
    assert (await call(agent, "vault_health"))["ready"]


@pytest.mark.asyncio
async def test_atomic_batch_receipts_and_invalid_payload(tmp_path):
    path = tmp_path / "vault.db"
    server = create_server(str(path))
    invalid = [memory("A valid row"), memory("   ")]
    assert (await call(server, "memory_batch_store", request_id="batch", memories=invalid))[
        "error"
    ] == "invalid_input"
    assert (await call(server, "memory_list"))["count"] == 0
    payload = [memory("One accepted row"), memory("Another accepted row", kind="relational")]
    first = await call(server, "memory_batch_store", request_id="batch", memories=payload)
    second = await call(server, "memory_batch_store", request_id="batch", memories=payload)
    assert first["memories"] == second["memories"] and second["replayed"]
    assert (await call(server, "memory_batch_store", request_id="batch", memories=payload[:1]))[
        "error"
    ] == "idempotency_conflict"
    with pytest.raises(ToolError, match="memory.confidence"):
        await server.call_tool("memory_store", {"request_id": "invalid", "memory": memory("x", confidence=2)})
    with VaultZetaStore(path) as store:
        assert len(store.search("")) == 2
        rows = list(store.db.execute("SELECT request_key, result_json FROM vault_operations"))
        assert len(rows) == 1 and len(rows[0]["request_key"]) == 64
        assert "accepted row" not in rows[0]["result_json"]


def test_concurrent_retries_and_competing_versions(tmp_path):
    path = str(tmp_path / "vault.db")
    first, second = create_server(path), create_server(path)
    with ThreadPoolExecutor(max_workers=2) as pool:
        requests = [
            pool.submit(asyncio.run, call(s, "memory_store", request_id="same", memory=memory("Commit once")))
            for s in (first, second)
        ]
        saved = [request.result(timeout=8) for request in requests]
        assert saved[0]["id"] == saved[1]["id"]
        assert sum(result["replayed"] for result in saved) == 1
        requests = [
            pool.submit(
                asyncio.run,
                call(
                    s,
                    "memory_update",
                    memory_id=saved[0]["id"],
                    request_id=f"replace-{i}",
                    replacement=memory(f"New revision {i}"),
                    reason="new evidence",
                ),
            )
            for i, s in enumerate((first, second))
        ]
        changes = [request.result(timeout=8) for request in requests]
        assert sum(result["ok"] for result in changes) == 1
        assert {result.get("error") for result in changes} == {None, "revision_conflict"}
    with VaultZetaStore(path) as store:
        assert len(store.get_lineage(saved[0]["id"])) == 2
        assert len(store.search("")) == 1


@pytest.mark.asyncio
async def test_entities_working_memory_and_explainable_unicode_search(tmp_path):
    path = tmp_path / "entities.db"
    server = create_server(str(path))
    key = {"scope": "project/a"}
    a = await call(server, "memory_store", request_id="a", memory=memory("京都 build", importance=1))
    b = await call(server, "memory_store", request_id="b", memory=memory("京都 test", importance=0))
    upsert = await call(
        server,
        "entity_upsert",
        name="release",
        entity_type="project",
        request_id="u",
        metadata={"track": "stable"},
    )
    for item in (a, b):
        linked = await call(
            server,
            "entity_link",
            memory_id=item["id"],
            entity_name="release",
            entity_type="project",
            request_id=item["id"],
        )
        assert linked["linked"] and linked["entity_id"] == upsert["id"]
    got = await call(server, "memory_related", memory_id=a["id"], **key)
    assert got["results"][0]["memory"]["id"] == b["id"] and got["results"][0]["shared_entities"] == 1
    ranked = await call(server, "memory_search_explain", query="京都", entity="release", **key)
    assert ranked["results"][0]["memory"]["id"] == a["id"]
    assert ranked["results"][0]["importance_weight"] == ranked["results"][0]["entity_weight"] == 1
    working = await call(
        server,
        "memory_store",
        request_id="w",
        memory=memory(
            "temporary checkpoint",
            kind="working",
            expires_at=(datetime.now(timezone.utc) + timedelta(hours=1)).isoformat(),
        ),
    )
    with VaultZetaStore(path) as store, store.write_transaction():
        store.db.execute(
            "UPDATE memories SET expires_at = ? WHERE id = ?", ("2000-01-01T00:00:00+00:00", working["id"])
        )
    assert (await call(server, "memory_search", query="temporary", **key))["count"] == 0
    past = await call(server, "memory_search", query="temporary", include_stale=True, **key)
    assert past["memories"][0]["state"] == "expired"


@pytest.mark.asyncio
async def test_mission_checkpoint_completion_replay_and_restart(tmp_path):
    path = str(tmp_path / "mission.db")
    server = create_server(path)
    mission = {"mission_id": "release-a"}
    created = await call(
        server, "mission_create", request_id="mission", objective="Deliver release", **mission
    )
    assert created["status"] == "planned"
    assert (
        await call(
            server, "mission_update", request_id="skip", status="completed", expected_revision=1, **mission
        )
    )["error"] == "invalid_transition"
    started = await call(
        server, "mission_update", request_id="start", status="running", expected_revision=1, **mission
    )
    assert started["revision"] == 2
    saved = await call(
        server,
        "mission_checkpoint",
        request_id="checkpoint",
        expected_revision=2,
        progress={"step": "test"},
        decisions=["Use staged rollout"],
        **mission,
    )
    assert saved["revision"] == 3
    restarted = create_server(path)
    assert (await call(restarted, "mission_resume", **mission))["plan"]["snapshot"][
        "objective"
    ] == "Deliver release"
    assert (await call(restarted, "mission_resume", **mission))["plan"]["snapshot"]["decisions"] == [
        "Use staged rollout"
    ]
    stale = await call(
        restarted,
        "mission_checkpoint",
        request_id="stale",
        expected_revision=2,
        progress={},
        decisions=[],
        **mission,
    )
    assert stale["error"] == "revision_conflict"
    await call(restarted, "task_create", task_id="smoke", title="Run smoke test", **mission)
    incomplete = await call(
        restarted,
        "mission_update",
        request_id="finish",
        status="completed",
        expected_revision=3,
        completion_evidence="staging smoke test passed",
        **mission,
    )
    assert incomplete["error"] == "completion_unverified"
    await call(restarted, "task_update", task_id="smoke", status="completed", **mission)
    completed = await call(
        restarted,
        "mission_update",
        request_id="finish",
        status="completed",
        expected_revision=3,
        completion_evidence="staging smoke test passed",
        **mission,
    )
    assert completed["revision"] == 4
    report = await call(restarted, "mission_replay_events", **mission)
    assert report["is_consistent"] and report["checkpoint_matches_current"]
    forged = await call(restarted, "event_append", event_type="mission_checkpoint", payload={}, **mission)
    assert forged["error"] == "reserved_event_type"


def test_old_database_migration_and_atomic_bundle_abort(tmp_path):
    path = tmp_path / "old.db"
    with sqlite3.connect(path) as db:
        db.executescript("""
            CREATE TABLE memories (
                id TEXT PRIMARY KEY, kind TEXT NOT NULL, content TEXT NOT NULL, scope TEXT NOT NULL,
                source TEXT, source_fingerprint TEXT, confidence REAL NOT NULL, metadata_json TEXT NOT NULL,
                stale INTEGER NOT NULL DEFAULT 0, created_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP,
                updated_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP, supersedes_id TEXT, superseded_by TEXT
            );
            CREATE VIRTUAL TABLE memories_fts USING fts5(memory_id UNINDEXED, content, scope);
            INSERT INTO memories(id, kind, content, scope, confidence, metadata_json)
            VALUES ('old-id', 'semantic', 'historic row', 'global', 1, '{}');
            INSERT INTO memories_fts VALUES ('old-id', 'historic row', 'global');
        """)
    with VaultZetaStore(path, read_only=True) as reader:
        assert reader.search("historic")[0].state == "unverified"
        with VaultZetaStore(path) as store:
            assert store.search("historic")[0].id == "old-id"
            assert store.get_memory("old-id").importance == 0.5
            with store.write_transaction():
                store.db.execute("UPDATE memories SET lifecycle = 'archived' WHERE id = 'old-id'")
            assert reader.search("historic") == []
            assert reader.search("historic", include_stale=True)[0].state == "archived"
            with store.write_transaction():
                store.db.execute("UPDATE memories SET lifecycle = 'active' WHERE id = 'old-id'")
    bundle = tmp_path / "bundle"
    with VaultZetaStore(tmp_path / "source.db") as store:
        store.add_memory(kind="semantic", content="new from bundle")
        store.export_bundle(bundle)
    (bundle / "snapshots.jsonl").write_text("{invalid")
    with VaultZetaStore(path) as store:
        with pytest.raises(ValueError):
            store.import_bundle(bundle)
        assert store.search("new") == []
        assert store.search("historic")[0].id == "old-id"


def test_failed_supersession_rolls_back_new_row_and_index(tmp_path):
    with VaultZetaStore(tmp_path / "rollback.db") as store:
        previous = store.add_memory(kind="semantic", content="original marker")
        store.db.execute("""
            CREATE TRIGGER fail_old_version BEFORE UPDATE OF superseded_by ON memories
            BEGIN SELECT RAISE(ABORT, 'forced supersession failure'); END
        """)
        with pytest.raises(sqlite3.IntegrityError, match="forced supersession failure"):
            store.supersede_memory(previous.id, "replacement marker")
        assert store.get_memory(previous.id).superseded_by is None
        assert store.search("replacement") == []
        assert store.db.execute("SELECT count(*) FROM memories_fts").fetchone()[0] == 1
