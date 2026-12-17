"""Run with VAULT_ZETA_EVAL_REPORT set to write the fixture measurements as JSON."""

import hashlib
import importlib.util
import json
import os
import platform
import sqlite3
import statistics
import subprocess
import time
import tracemalloc
from pathlib import Path

import pytest

from test_foundation import call, client, grant
from test_mcp_http_auth import request, running_server
from vault_zeta.store import VaultZetaStore

ROOT = Path(__file__).resolve().parents[1]
spec = importlib.util.spec_from_file_location("vault_backup", ROOT / "ops/backup-production.py")
backup = importlib.util.module_from_spec(spec)
spec.loader.exec_module(backup)


@pytest.mark.asyncio
async def test_continuity_scorecard(tmp_path):
    db = tmp_path / "vault.db"
    scope = "project"
    facts = [
        ("Juniper latch", "log/1"),
        ("Juniper gauge", "log/2"),
        ("Orchid relay", "log/3"),
        ("Kestrel valve", "log/4"),
    ]
    with VaultZetaStore(db) as owner:
        records = [
            owner.add_memory(content=text, kind="semantic", scope=scope, source=source, verified=True)
            for text, source in facts
        ]
        owner.add_memory(content="Juniper gauge", kind="semantic", scope="elsewhere")
        owner.save_mission("one", status="planned", snapshot={"objective": "Inspect the relay"})
        owner.create_task(mission_id="one", task_id="inspect", title="Inspect")
        owner.update_task(mission_id="one", task_id="inspect", status="completed")
        owner.create_task(mission_id="one", task_id="calibrate", title="Calibrate")
        owner.create_task(mission_id="one", task_id="release", title="Release", dependencies=["calibrate"])
    editor, et, _ = grant(tmp_path, "recorder", ["memory.read", "mission.checkpoint"])
    reader, rt, _ = grant(tmp_path, "successor", ["memory.read", "mission.read"])
    with running_server(tmp_path, "streamable-http", None, "--agent-grant", str(editor)) as port:
        async with client(port, et) as session:
            result = await call(
                session,
                "mission_checkpoint",
                mission_id="one",
                expected_revision=1,
                request_id="fixture-cp",
                progress={"stage": "review"},
                decisions=["measure first"],
                handoff={
                    "verified_memory_ids": [records[2].id],
                    "rationale": ["unstable relay"],
                    "constraints": ["manual approval"],
                    "known_errors": ["offset"],
                    "next_actions": ["calibrate"],
                    "source_refs": ["log/3"],
                },
            )
            assert result["revision"] == 2
    cases = [
        ("Juniper", {r.id for r in records[:2]}),
        ("Orchid", {records[2].id}),
        ("Kestrel", {records[3].id}),
        ("gauge", {records[1].id}),
    ]
    precision, recall, latency = [], [], []
    attributed = found = 0
    expected_sources = {record.id: source for record, (_, source) in zip(records, facts, strict=True)}
    with running_server(tmp_path, "streamable-http", None, "--agent-grant", str(reader), with_pid=True) as (
        port,
        pid,
    ):
        async with client(port, rt) as session:
            for query, expected in cases:
                hits = (await call(session, "memory_search", query=query, limit=3))["memories"]
                got = {r["id"] for r in hits}
                precision.append(len(expected & got) / max(1, len(got)))
                recall.append(len(expected & got) / len(expected))
                for hit in hits:
                    attributed += int(hit["source"] == expected_sources.get(hit["id"]))
                    found += 1
            before = time.process_time()
            tracemalloc.start()
            try:
                for _ in range(20):
                    start = time.perf_counter()
                    result = await call(session, "mission_resume", mission_id="one")
                    latency.append((time.perf_counter() - start) * 1000)
                _, peak = tracemalloc.get_traced_memory()
            finally:
                tracemalloc.stop()
            cpu_ms = (time.process_time() - before) * 1000
            server_rss = int(subprocess.check_output(["ps", "-o", "rss=", "-p", str(pid)]).strip())
            plan = result["plan"]
            snap = plan["snapshot"]
            reconstruction = [
                plan["revision"] == 2,
                plan["status"] == "planned",
                snap["objective"] == "Inspect the relay",
                snap["progress"] == {"stage": "review"},
                snap["decisions"] == ["measure first"],
                snap["handoff"]["rationale"] == ["unstable relay"],
                snap["handoff"]["constraints"] == ["manual approval"],
                snap["handoff"]["known_errors"] == ["offset"],
                snap["handoff"]["next_actions"] == ["calibrate"],
                snap["handoff"]["source_refs"] == ["log/3"],
                [r["id"] for r in result["verified_memories"]] == [records[2].id],
                bool(result["updated_at"]),
            ]
            tasks = [
                plan["completed_task_ids"] == ["inspect"],
                plan["ready_task_ids"] == ["calibrate"],
                plan["blocked_task_ids"] == ["release"],
                snap["checkpoint_tasks"]
                == [
                    {"id": "calibrate", "status": "pending"},
                    {"id": "inspect", "status": "completed"},
                    {"id": "release", "status": "blocked"},
                ],
            ]
            denied = [
                request(port, "GET", "/mcp")[0] == 401,
                request(port, "GET", "/mcp", headers={"Authorization": "Bearer " + et})[0] == 401,
                (await session.call_tool("memory_store", {})).is_error,
                (await session.call_tool("mission_checkpoint", {})).is_error,
                (await call(session, "mission_resume", mission_id="other"))["error"] == "forbidden_mission",
                (await call(session, "memory_get", memory_id=records[0].id, scope="other"))["error"]
                == "forbidden_scope",
            ]
    saved, restored = tmp_path / "backup.sqlite", tmp_path / "restored.sqlite"
    digest = backup.backup_one(db, saved, restored)
    assert hashlib.sha256(saved.read_bytes()).hexdigest() == digest
    with VaultZetaStore(restored) as vault:
        recovered = vault.recover_mission("one", reset_running=False)
        recoveries = [
            recovered.revision == 2 and recovered.snapshot == snap,
            recovered.completed_task_ids == ["inspect"] and recovered.ready_task_ids == ["calibrate"],
            all(vault.get_memory(r.id).source == r.source for r in records),
        ]
    report = {
        "fixture": "Four synthetic queries, one mission, two independent HTTP processes, 20 local resume calls",
        "python": platform.python_version(),
        "sqlite": sqlite3.sqlite_version,
        "retrieval_mean_precision_among_returned_top3": statistics.mean(precision),
        "retrieval_mean_recall_at_3": statistics.mean(recall),
        "reconstruction_fields": [sum(reconstruction), len(reconstruction)],
        "task_continuity_checks": [sum(tasks), len(tasks)],
        "source_attribution": [attributed, found],
        "unauthorized_rejections": [sum(denied), len(denied)],
        "physical_restore_checks": [sum(recoveries), len(recoveries)],
        "physical_restore_attempts": 1,
        "physical_restore_successes": int(all(recoveries)),
        "resume_latency_ms": {
            "samples": len(latency),
            "median": round(statistics.median(latency), 3),
            "p95_nearest_rank": round(sorted(latency)[18], 3),
        },
        "server_resident_kib_after_20_resumes": server_rss,
        "client_peak_traced_bytes": peak,
        "client_cpu_ms_for_20_resumes": round(cpu_ms, 2),
        "restored_db_bytes": restored.stat().st_size,
    }
    assert all(reconstruction + tasks + denied + recoveries)
    assert all(score == 1 for score in precision + recall) and attributed == found and found > 0
    if destination := os.environ.get("VAULT_ZETA_EVAL_REPORT"):
        Path(destination).write_text(json.dumps(report, indent=2) + "\n")


def test_unreadable_backup_is_rejected(tmp_path):
    source = tmp_path / "damaged.sqlite"
    source.write_bytes(b"invalid disposable fixture")
    with pytest.raises(sqlite3.DatabaseError):
        backup.backup_one(source, tmp_path / "snapshot", tmp_path / "restore")
