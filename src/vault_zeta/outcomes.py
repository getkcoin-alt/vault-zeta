"""Owner-attributed observations attached to one memory version through the mission journal."""

from __future__ import annotations

import hashlib
import json
from typing import Literal

Result = Literal["succeeded", "failed", "inconclusive"]
EVENT_TYPE = "continuum_outcome_v1"
KEY_PREFIX = "continuum:v1:"
PARENT_EVENTS = {"mission_checkpoint", "task_completed", "task_failed"}


def _digest(value):
    encoded = json.dumps(value, sort_keys=True, separators=(",", ":"), allow_nan=False).encode()
    return hashlib.sha256(encoded).hexdigest()


def journal_reference(mission_id, event_type, payload, created_at, idempotency_key):
    """Identify an immutable journal entry independently of its database-local sequence."""
    return _digest([mission_id, event_type, payload, created_at, idempotency_key])


def _journal_entry(store, mission_id, seq):
    row = store.db.execute(
        "SELECT event_type, payload_json, created_at, idempotency_key FROM mission_events "
        "WHERE mission_id = ? AND seq = ?",
        (mission_id, seq),
    ).fetchone()
    if row is None:
        raise ValueError("Expected a matching journal event from this mission")
    payload = json.loads(row["payload_json"])
    # Bundle imports assign local sequence numbers. Keep a portable reference to the original event.
    reference = journal_reference(
        mission_id, row["event_type"], payload, row["created_at"], row["idempotency_key"]
    )
    return row["event_type"], payload, reference


def _outcome_payload(memory, checkpoint_entry, action_entry, decision_index, result, observation, source):
    if not all(isinstance(text, str) and text.strip() and len(text) <= 500 for text in (observation, source)):
        raise ValueError("An observation and evidence source of 1 to 500 characters each are required")
    if result not in ("succeeded", "failed", "inconclusive"):
        raise ValueError("Unknown outcome")
    kind, checkpoint, checkpoint_ref = checkpoint_entry
    if kind != "mission_checkpoint":
        raise ValueError("Expected a mission checkpoint")
    decisions = checkpoint["snapshot"]["decisions"]
    if not 0 <= decision_index < len(decisions):
        raise ValueError("No such decision in the selected checkpoint")
    bases = checkpoint["snapshot"].get("decision_memory_ids")
    basis = bases[decision_index] if bases is not None else None
    if basis is not None and basis != memory.id:
        raise ValueError("The checkpoint cites a different memory version")
    event, action, action_ref = action_entry
    if event not in ("task_completed", "task_failed"):
        raise ValueError("A terminal task event is required")
    return {
        "memory_id": memory.id,
        "scope": memory.scope,
        "memory_sha256": _digest(
            [
                memory.id,
                memory.scope,
                memory.kind,
                memory.content,
                memory.source,
                memory.source_fingerprint,
                memory.created_at,
            ]
        ),
        "basis_attribution": "checkpoint" if basis is not None else "retrospective_owner",
        "decision": {
            "revision": checkpoint["revision"],
            "index": decision_index,
            "text": decisions[decision_index],
            "event_sha256": checkpoint_ref,
        },
        "action": {"task_id": action["task_id"], "event_type": event, "event_sha256": action_ref},
        "result": result,
        "observation": observation.strip(),
        "source": source.strip(),
    }


def record_outcome(
    store,
    *,
    scope,
    memory_id,
    mission_id,
    checkpoint_seq,
    decision_index,
    action_seq,
    result,
    observation,
    source,
):
    """Append an attributed observation atomically, including when called through the library."""
    if action_seq <= checkpoint_seq:
        raise ValueError("The terminal action must follow the recorded decision")
    with store.write_transaction():
        memory = store.get_memory(memory_id)
        if memory.scope != scope or memory.lifecycle == "deleted":
            raise KeyError(memory_id)
        checkpoint = _journal_entry(store, mission_id, checkpoint_seq)
        action = _journal_entry(store, mission_id, action_seq)
        payload = _outcome_payload(memory, checkpoint, action, decision_index, result, observation, source)
        evidence_id = KEY_PREFIX + _digest([mission_id, payload])
        seq = store.append_event(
            mission_id=mission_id, event_type=EVENT_TYPE, payload=payload, idempotency_key=evidence_id
        )
        stored = store.db.execute(
            "SELECT event_type, payload_json FROM mission_events WHERE seq = ?", (seq,)
        ).fetchone()
        if stored["event_type"] != EVENT_TYPE or json.loads(stored["payload_json"]) != payload:
            raise ValueError("The evidence key already identifies a different journal entry")
        return {"evidence_id": evidence_id, "event_seq": seq, "memory_id": memory.id}


def validate_imported_outcomes(store, mission_id, imported):
    """Check links after event deduplication and sequence reassignment, inside the bundle transaction."""
    parents = {}
    outcomes = {}
    for event in store.events(mission_id):
        if event.event_type == EVENT_TYPE:
            outcomes[event.idempotency_key] = event
        elif event.event_type in PARENT_EVENTS:
            ref = journal_reference(
                mission_id, event.event_type, event.payload, event.created_at, event.idempotency_key
            )
            parents[ref] = (event.seq, (event.event_type, event.payload, ref))
    for row in imported:
        try:
            data = row["payload"]
            key = KEY_PREFIX + _digest([mission_id, data])
            checkpoint_seq, checkpoint = parents[data["decision"]["event_sha256"]]
            action_seq, action = parents[data["action"]["event_sha256"]]
            report = outcomes[key]
            if not checkpoint_seq < action_seq < report.seq:
                raise ValueError("Restore would invert the decision, action and outcome journal order")
            canonical = _outcome_payload(
                store.get_memory(data["memory_id"]),
                checkpoint,
                action,
                data["decision"]["index"],
                data["result"],
                data["observation"],
                data["source"],
            )
            if data != canonical or row["idempotency_key"] != key or report.payload != canonical:
                raise ValueError("Outcome differs from its journal evidence")
        except (KeyError, IndexError, TypeError) as exc:
            raise ValueError("Incomplete outcome evidence in bundle") from exc


def recall_outcomes(db, memory_ids):
    """Keep one cited example per result while counting the complete history of each exact version."""
    if not memory_ids:
        return {}
    slots = ",".join("?" for _ in memory_ids)
    rows = db.execute(
        f"""SELECT json_extract(payload_json, '$.memory_id') AS memory_id,
                   json_extract(payload_json, '$.scope') AS scope,
                   json_extract(payload_json, '$.result') AS result, count(*) AS reports,
                   MAX(seq) AS latest, idempotency_key, payload_json, created_at
            FROM mission_events WHERE event_type = 'continuum_outcome_v1'
              AND json_extract(payload_json, '$.memory_id') IN ({slots})
              AND json_extract(payload_json, '$.result') IN ('succeeded', 'failed', 'inconclusive')
              AND idempotency_key GLOB 'continuum:v1:*'
            GROUP BY memory_id, scope, result ORDER BY result""",
        memory_ids,
    )
    summaries = {}
    for row in rows:
        # In SQLite the single MAX(seq) selects the example fields from that same, unique journal row.
        payload = json.loads(row["payload_json"])
        summary = summaries.setdefault((row["scope"], row["memory_id"]), {})
        summary[row["result"]] = {
            "reports": row["reports"],
            "evidence_id": row["idempotency_key"],
            "basis_attribution": payload["basis_attribution"],
            "observation": payload["observation"],
            "source": payload["source"],
            "recorded_at": row["created_at"],
        }
    return summaries
