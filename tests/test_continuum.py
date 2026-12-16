import asyncio
import html
import json
import sys
from concurrent.futures import ThreadPoolExecutor

import pytest
from mcp import ClientSession, StdioServerParameters
from mcp.client.stdio import stdio_client

from vault_zeta import VaultZetaStore
from vault_zeta.mcp_server import create_server


async def call(server, name, **args):
    response = await server.call_tool(name, args)
    return json.loads(response.content[0].text)


async def prepare(path, *, linked=True):
    server = create_server(str(path))
    saved = await call(
        server,
        "memory_store",
        request_id="basis",
        memory={
            "scope": "orchard",
            "fact_key": "sample/profile",
            "kind": "procedural",
            "content": "Cedar samples use profile A.",
            "source": "runbook",
            "verified": True,
        },
    )
    mission = {"mission_id": "private-trial"}
    await call(server, "mission_create", **mission, request_id="start", objective="Classify samples")
    checkpoint = await call(
        server,
        "mission_checkpoint",
        **mission,
        expected_revision=1,
        request_id="cp",
        decisions=["private decision text"],
        progress={},
        **({"decision_memory_ids": [saved["id"]]} if linked else {}),
    )
    await call(server, "task_create", **mission, task_id="private-task", title="Process a sample")
    await call(
        server,
        "task_update",
        **mission,
        task_id="private-task",
        status="completed",
        result={"details": "private task result"},
    )
    action = (await call(server, "event_list", **mission))["events"][-1]
    return server, dict(
        **mission,
        memory_id=saved["id"],
        scope="orchard",
        checkpoint_seq=checkpoint["event_seq"],
        decision_index=0,
        action_seq=action["seq"],
        result="failed",
        observation="The sample lost a row.",
        source="report/1",
    )


async def pack(server, **args):
    raw = (await call(server, "context_pack", query="Cedar", **args))["context"]
    return [
        json.loads(html.unescape(line))
        for line in raw.split("<vault_memories>\n")[1].removesuffix("</vault_memories>").splitlines()
    ]


@pytest.mark.asyncio
async def test_owner_and_scoped_agent_over_independent_stdio_sessions(tmp_path):
    path = tmp_path / "transport.db"
    _, args = await prepare(path)

    async def session_call(flags, name, arguments):
        parameters = StdioServerParameters(
            command=sys.executable,
            args=["-m", "vault_zeta.mcp_server", *flags],
            env={"VAULT_ZETA_DB": str(path)},
        )
        async with stdio_client(parameters) as streams, ClientSession(*streams) as session:
            await session.initialize()
            names = {tool.name for tool in (await session.list_tools()).tools}
            reply = await session.call_tool(name, arguments)
            assert not reply.is_error
            return names, json.loads(reply.content[0].text)

    owner_tools, report = await session_call([], "mission_record_outcome", {**args, "request_id": "owner"})
    assert "mission_record_outcome" in owner_tools and report["ok"]
    agent_tools, result = await session_call(
        ["--memory-scope", "orchard"], "context_pack", {"query": "Cedar"}
    )
    assert "mission_record_outcome" not in agent_tools and report["evidence_id"] in result["context"]
    assert "review_before_reuse" in result["context"] and "private decision text" not in result["context"]


@pytest.mark.asyncio
async def test_delayed_reports_across_sessions_and_reconciliation(tmp_path):
    path = tmp_path / "vault.db"
    owner, args = await prepare(path)
    reader = create_server(str(path), allowed_scope="orchard")
    assert "mission_record_outcome" not in {t.name for t in await reader.list_tools()}
    assert "observed_outcomes" not in (await pack(reader))[0]
    first = await call(owner, "mission_record_outcome", **args, request_id="review")
    assert (
        first["ok"] and (await call(owner, "mission_record_outcome", **args, request_id="review"))["replayed"]
    )
    assert (
        await call(owner, "mission_record_outcome", **{**args, "result": "succeeded"}, request_id="review")
    )["error"] == "idempotency_conflict"
    second = await call(
        owner,
        "mission_record_outcome",
        **{
            **args,
            "result": "succeeded",
            "source": "report/2",
            "observation": "All flat rows were preserved.",
        },
        request_id="flat",
    )
    assert second["evidence_id"] != first["evidence_id"]
    (entry,) = await pack(reader)
    assert entry["id"] == args["memory_id"] and entry["state"] == "current" and entry["confidence"] == 0.9
    assert entry["reuse"] == "reconcile_mixed_outcomes"
    failed = entry["observed_outcomes"]["failed"]
    assert (
        failed["reports"] == 1
        and failed["source"] == "report/1"
        and failed["basis_attribution"] == "checkpoint"
    )
    assert "private" not in json.dumps(entry) and failed["evidence_id"] == first["evidence_id"]
    (short,) = await pack(reader, max_chars=850)
    assert short["outcome_examples_omitted"] and short["reuse"] == entry["reuse"]
    outside = create_server(str(path), allowed_scope="other")
    assert await pack(outside) == []

    # Existing keyed conflict suppression also withholds outcome text.
    conflict = await call(
        owner,
        "memory_store",
        request_id="disagree",
        memory={
            "scope": "orchard",
            "kind": "procedural",
            "fact_key": "sample/profile",
            "source": "runbook/2",
            "content": "Cedar samples use profile B.",
        },
    )
    assert all(r["state"] == "conflicting" and "observed_outcomes" not in r for r in await pack(reader))
    reconciled = await call(
        owner,
        "memory_consolidate",
        memory_ids=[args["memory_id"], conflict["id"]],
        reason="Evidence from " + first["evidence_id"],
        request_id="resolve",
        replacement={
            "scope": "orchard",
            "kind": "procedural",
            "fact_key": "sample/profile",
            "source": "report/3",
            "content": "Cedar profile depends on layout.",
            "verified": True,
        },
    )
    (current,) = await pack(reader)
    assert current["id"] == reconciled["id"] and "observed_outcomes" not in current
    history = await call(owner, "event_list", mission_id=args["mission_id"])
    by_seq = {e["seq"]: e for e in history["events"]}
    audit = by_seq[first["event_seq"]]["payload"]
    assert audit["memory_id"] == args["memory_id"] and audit["decision"]["text"] == "private decision text"
    assert audit["decision"]["event_sha256"] == by_seq[args["checkpoint_seq"]]["event_sha256"]
    assert audit["action"]["event_sha256"] == by_seq[args["action_seq"]]["event_sha256"]
    assert audit["action"]["event_type"] == "task_completed" and audit["result"] == "failed"


@pytest.mark.asyncio
async def test_incorrect_links_leave_no_evidence(tmp_path):
    path = tmp_path / "v.db"
    owner, args = await prepare(path)
    extra = await call(
        owner,
        "memory_store",
        request_id="extra",
        memory={"scope": "orchard", "source": "extra", "content": "Different basis"},
    )
    for changes in (
        {"checkpoint_seq": args["action_seq"]},
        {"action_seq": args["action_seq"] - 1},
        {"decision_index": 1},
        {"scope": "other"},
        {"mission_id": "other"},
        {"memory_id": extra["id"]},
        {"source": " "},
        {"observation": "sk-1234567890abcdef123456789"},
    ):
        assert not (await call(owner, "mission_record_outcome", **{**args, **changes}, request_id="retry"))[
            "ok"
        ]
    for changes in (
        {"event_type": "continuum_outcome_v1"},
        {"event_type": "observation", "idempotency_key": "continuum:v1:reserved"},
    ):
        assert (await call(owner, "event_append", mission_id=args["mission_id"], **changes))[
            "error"
        ] == "reserved_event_type"
    assert "observed_outcomes" not in (await pack(owner))[0]
    assert (await call(owner, "mission_record_outcome", **args, request_id="retry"))["ok"]
    for ids in ([], ["missing"]):
        bad = await call(
            owner,
            "mission_checkpoint",
            mission_id=args["mission_id"],
            expected_revision=2,
            decisions=["new decision"],
            decision_memory_ids=ids,
            request_id="bad",
            progress={},
        )
        assert not bad["ok"]
    new = await call(
        owner,
        "mission_checkpoint",
        mission_id=args["mission_id"],
        expected_revision=2,
        decisions=["new decision"],
        request_id="new",
        progress={},
    )
    audit = (await call(owner, "event_list", mission_id=args["mission_id"]))["events"][-1]
    assert new["ok"] and "decision_memory_ids" not in audit["payload"]["snapshot"]


def test_retries_and_portable_legacy_attribution(tmp_path):
    path = tmp_path / "v.db"
    _, args = asyncio.run(prepare(path, linked=False))
    servers = [create_server(str(path)) for _ in range(2)]
    with ThreadPoolExecutor(2) as pool:
        calls = [
            pool.submit(asyncio.run, call(server, "mission_record_outcome", **args, request_id=str(i)))
            for i, server in enumerate(servers)
        ]
        results = [f.result() for f in calls]
    assert results[0]["event_seq"] == results[1]["event_seq"]
    with VaultZetaStore(path) as original, VaultZetaStore(tmp_path / "restore.db") as restored:
        bundle = original.export_bundle(tmp_path / "bundle")
        restored.append_event(mission_id="unrelated", event_type="note")
        restored.import_bundle(bundle)
        restored.import_bundle(bundle)
        before = original.context_pack("Cedar")["context"]
        assert restored.context_pack("Cedar")["context"] == before
        assert '"basis_attribution":"retrospective_owner"' in before and '"reports":1' in before
        assert restored.events(args["mission_id"])[-1].seq != results[0]["event_seq"]

    events_file = bundle / "events.jsonl"
    memories_file = bundle / "memories.jsonl"
    original_rows = memories_file.read_text()
    record = json.loads(original_rows)
    memories_file.write_text(json.dumps({**record, "source": "substituted-runbook"}) + "\n")
    with VaultZetaStore(tmp_path / "substituted.db") as target:
        with pytest.raises(ValueError, match="differs from its journal evidence"):
            target.import_bundle(bundle)
        assert target.search("") == []
    memories_file.write_text(original_rows)
    events = [json.loads(line) for line in events_file.read_text().splitlines()]
    # The linked task result is part of the evidence, even though it is private to mission readers.
    next(e for e in events if e["event_type"] == "task_completed")["payload"]["result"] = {"changed": True}
    events_file.write_text("".join(json.dumps(e) + "\n" for e in events))
    with VaultZetaStore(tmp_path / "tampered.db") as target:
        with pytest.raises(ValueError, match="outcome evidence"):
            target.import_bundle(bundle)
        assert target.search("") == [] and target.events(args["mission_id"]) == []
