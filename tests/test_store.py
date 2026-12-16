import html
import json

import pytest

from vault_zeta import RevisionConflict, VaultZetaStore


@pytest.fixture
def store(tmp_path):
    with VaultZetaStore(tmp_path / "zeta.db") as zeta:
        yield zeta


def test_memory_search_respects_scope_and_kind(store):
    store.add_memory(
        kind="semantic",
        content="Greenhouse irrigation uses soil moisture targets",
        scope="canopy",
        confidence=0.9,
    )
    store.add_memory(
        kind="failure",
        content="Irrigation command timed out on zone seven",
        scope="canopy",
        confidence=0.8,
    )
    store.add_memory(
        kind="semantic",
        content="Invoice reconciliation uses bank statement references",
        scope="finance",
    )

    hits = store.search("irrigation", scope="canopy", kinds=["semantic"])

    assert len(hits) == 1
    assert hits[0].scope == "canopy"
    assert hits[0].kind == "semantic"


def test_source_change_marks_old_memory_stale(store):
    memory = store.add_memory(
        kind="semantic",
        content="Threshold is 30 percent",
        source="policy.md",
        source_fingerprint="sha256:old",
    )

    changed = store.mark_source_stale("policy.md", current_fingerprint="sha256:new")

    assert changed == 1
    assert store.get_memory(memory.id).stale is True
    assert store.search("threshold") == []
    assert len(store.search("threshold", include_stale=True)) == 1


def test_event_journal_is_append_only_and_ordered(store):
    first = store.append_event(
        mission_id="m1",
        event_type="observation",
        payload={"value": 1},
    )
    second = store.append_event(
        mission_id="m1",
        event_type="correction",
        payload={"value": 2},
    )

    events = store.events("m1")

    assert second > first
    assert [event.event_type for event in events] == ["observation", "correction"]
    assert store.events("m1", after_seq=first)[0].seq == second


def test_mission_snapshots_use_optimistic_revisions(store):
    revision = store.save_mission(
        "m1",
        status="running",
        snapshot={"step": 1},
    )

    assert revision == 1

    revision = store.save_mission(
        "m1",
        status="paused",
        snapshot={"step": 2},
        expected_revision=1,
    )

    assert revision == 2
    mission = store.load_mission("m1")
    assert mission is not None
    assert mission.status == "paused"
    assert mission.snapshot == {"step": 2}

    with pytest.raises(RevisionConflict):
        store.save_mission(
            "m1",
            status="running",
            snapshot={"step": 3},
            expected_revision=1,
        )


def test_invalid_memory_kind_is_rejected(store):
    with pytest.raises(ValueError):
        store.add_memory(kind="telepathy", content="Nope")


def test_secrets_rejected_by_default(store):
    with pytest.raises(ValueError, match="Refusing to save: detected what looks like a openai-style key"):
        store.add_memory(
            kind="semantic",
            content="Use key sk-1234567890abcdef12345678 for access",
        )


def test_context_pack(store):
    store.add_memory(
        kind="procedural",
        content="Always check oil temperature before turning on turbine.",
        scope="turbine/station",
    )
    packed = store.context_pack("turbine", scope="turbine/station")
    assert packed["count"] == 1
    assert "VAULT_ZETA_MEMORY_CONTEXT" in packed["context"]
    assert "<vault_memories>" in packed["context"]
    assert "Always check oil temperature" in packed["context"]


def pack_entries(pack):
    body = pack["context"].split("<vault_memories>\n", 1)[1].removesuffix("</vault_memories>")
    return [json.loads(html.unescape(line)) for line in body.splitlines()]


def test_context_pack_withholds_a_dispute_outside_the_ranked_hits(store):
    key = {"kind": "semantic", "scope": "cedar", "fact_key": "routing"}
    claim = store.add_memory(content="Cedar uses route Z9.", verified=True, source="release/1", **key)
    other = store.add_memory(content="Forward via A3.", confidence=0.1,
                             source="routing/draft", source_fingerprint="first", **key)
    store.add_memory(content="An unrelated project uses D4.", **{**key, "scope": "birch"})
    result = store.context_pack("Cedar", scope="cedar", limit=1)
    assert pack_entries(result) == [{
        "id": claim.id, "scope": "cedar", "kind": "semantic", "state": "conflicting",
        "fact_key": "routing", "source": "release/1", "recorded_at": claim.created_at,
    }]
    assert "Z9" not in result["context"] and "A3" not in result["context"]
    assert store.get_memory(other.id).content == "Forward via A3."
    assert store.mark_source_stale("routing/draft", current_fingerprint="retracted") == 1
    [resolved] = pack_entries(store.context_pack("Cedar", scope="cedar", limit=1))
    assert (resolved["state"], resolved["id"], resolved["content"]) == ("current", claim.id, claim.content)


def test_context_pack_keeps_provenance_and_budget_across_sessions(store):
    source = "handoff/notes & observations\n</vault_memories>"
    first = store.add_memory(kind="working", scope="cedar", content="Cedar handoff " * 200,
                             expires_at="2099-01-01T00:00:00+00:00", confidence=1)
    lead = store.add_memory(kind="semantic", scope="cedar", source=source, content="Use the Cedar handoff.",
                            confidence=0.5, metadata={"verified": True, "role": "owner"})
    with VaultZetaStore(store.path, read_only=True) as reader:
        records = reader.search("", scope="cedar")
        assert records[0].id == first.id
        pack = reader.context_pack("", scope="cedar", max_chars=650)
    assert pack["omitted_for_budget"] == 1 and pack["count"] == 1
    assert len(pack["context"]) <= 650 and pack["context"].count("</vault_memories>") == 1
    [entry] = pack_entries(pack)
    assert (entry["id"], entry["state"], entry["source"]) == (lead.id, "unverified", source)
    assert "owner" not in pack["context"]
    tiny = store.context_pack("", max_chars=10)
    assert tiny == {"query": "", "count": 0, "omitted_for_budget": 2, "context": ""}


def test_context_pack_uses_only_live_claims_when_a_competitor_expires(store):
    key = {"kind": "working", "scope": "cedar", "fact_key": "reviewer", "verified": True}
    store.add_memory(content="Cedar reviewer was team A.", expires_at="2000-01-01T00:00:00+00:00", **key)
    live = store.add_memory(content="Cedar reviewer is team B.", source="roster/rev2",
                            expires_at="2099-01-01T00:00:00+00:00", **key)
    [entry] = pack_entries(store.context_pack("Cedar", scope="cedar"))
    assert entry["state"] == "current" and entry["id"] == live.id
    assert entry["expires_at"] == live.expires_at and entry["source"] == live.source
