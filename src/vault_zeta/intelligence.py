"""Transactional memory operations used by the MCP adapters."""

from __future__ import annotations

import hashlib
import json
import sqlite3
from dataclasses import asdict
from datetime import datetime, timezone
from typing import Any, Literal

from pydantic import BaseModel, ConfigDict, Field

from .agent_policy import AgentGrant
from .permissions import current
from .models import MemoryRecord
from .redact import assert_clean_structure
from .store import RevisionConflict, VaultZetaStore


class OperationError(ValueError):
    def __init__(self, code: str, message: str):
        super().__init__(message)
        self.code = code


class MemoryInput(BaseModel):
    model_config = ConfigDict(extra="forbid", hide_input_in_errors=True)
    content: str = Field(min_length=1, max_length=100_000)
    scope: str = Field(min_length=1, max_length=200)
    kind: Literal[
        "episodic", "semantic", "procedural", "working", "relational", "entity", "failure", "preference"
    ] = "semantic"
    source: str = Field(min_length=1, max_length=2000)
    source_fingerprint: str | None = Field(None, max_length=256)
    confidence: float = Field(0.9, ge=0, le=1)
    importance: float = Field(0.5, ge=0, le=1)
    tags: list[str] = Field(default_factory=list, max_length=32)
    expires_at: datetime | None = None
    fact_key: str | None = Field(None, min_length=1, max_length=200)
    verified: bool = False
    metadata: dict[str, Any] = Field(default_factory=dict)
    claim_type: Literal["user_claim", "inference", "hypothesis"] | None = None
    source_session: str | None = Field(None, min_length=1, max_length=200)
    source_mission: str | None = Field(None, min_length=1, max_length=200)

    def receipt_payload(self):
        # Old requests retain their canonical hashes after an upgrade.
        new_fields = ("claim_type", "source_session", "source_mission")
        return self.model_dump(mode="json", exclude={k for k in new_fields if getattr(self, k) is None})


def memory_result(record: MemoryRecord) -> dict[str, Any]:
    data = asdict(record)
    data.pop("has_conflict")
    data["state"] = record.state
    data["tags"] = list(record.tags)
    data["content_is_untrusted"] = True
    return data


class VaultIntelligence:
    def __init__(self, store: VaultZetaStore, allowed_scope: str | None, grant: AgentGrant | None = None):
        self.grant = grant
        self.store = store
        self._scope = allowed_scope
        self._principal = "owner" if allowed_scope is None else "scope/" + allowed_scope

        self._receipt_principal = self.principal
        if grant is not None:
            self._principal = "agent/" + grant.agent
            authority = {"scope": grant.scope, "mission": grant.mission, "actions": sorted(grant.actions)}
            domain = hashlib.sha256(self.encode_json(authority).encode()).hexdigest()
            self._receipt_principal = self.principal + "@" + domain

    @property
    def principal(self):
        caller = current.get()
        return caller.principal if caller else self._principal

    @property
    def allowed_scope(self):
        caller = current.get()
        return caller.project if caller else self._scope

    @property
    def receipt_principal(self):
        caller = current.get()
        if not caller or self.grant is not None:
            return self._receipt_principal
        # Preserve retries across access-token renewal and permission edits.
        # Each tool is authorized again before any cached response is read.
        domain = self.encode_json({"scope": caller.project, "mission": caller.mission})
        return caller.principal + "@" + hashlib.sha256(domain.encode()).hexdigest()

    def check_mission(self, mission_id):
        if self.grant is not None and self.grant.mission != mission_id:
            raise OperationError("forbidden_mission", "The mission is outside this listener's grant.")

    def provenance(self, record):
        row = self.store.db.execute(
            "SELECT principal, reported_session, mission_id, claim_type, imported FROM memory_version_provenance "
            "WHERE memory_id = ?", (record.id,)
        ).fetchone()
        if row:
            data = dict(row)
            if data.pop("imported"):
                data["reported_principal"] = data["principal"]
                data["principal"] = None
                data["origin"] = "portable_bundle"
            if self.grant is not None and data["mission_id"] != self.grant.mission:
                data["mission_id"] = None
            return data
        return {"principal": None, "reported_session": None, "mission_id": None,
                "claim_type": "verified_fact" if record.verified else "unspecified"}

    def attribute(self, record, memory):
        mission = memory.source_mission or (self.grant.mission if self.grant else None)
        self.store.db.execute(
            "INSERT INTO memory_version_provenance(memory_id, principal, reported_session, mission_id, claim_type) "
            "VALUES (?, ?, ?, ?, ?)",
            (record.id, self.principal, memory.source_session, mission,
             "verified_fact" if memory.verified else memory.claim_type or "unspecified"),
        )

    @staticmethod
    def encode_json(value: dict) -> str:
        return json.dumps(value, sort_keys=True, separators=(",", ":"), allow_nan=False)

    def present(self, record: MemoryRecord) -> dict:
        data = memory_result(record)
        if self.allowed_scope is not None:
            data.pop("supersedes_id")
            data.pop("superseded_by")
        return data

    def scope(self, scope: str | None) -> str | None:
        if self.allowed_scope is not None:
            if scope is not None and scope != self.allowed_scope:
                if caller := current.get():
                    caller.note("Scope denied")
                raise OperationError("forbidden_scope", "The requested scope is outside this server's grant. "
                                     "Select the reader for cross-project recall or check agent_identity.")
            return self.allowed_scope
        if scope is not None and (not scope.strip() or scope != scope.strip() or len(scope) > 200):
            raise ValueError(
                "Scope must be nonempty, at most 200 characters and have no surrounding whitespace."
            )
        return scope

    def record(self, memory_id: str, scope: str, *, include_history: bool = False) -> MemoryRecord:
        scope = self.scope(scope)
        record = self.store.get_memory(memory_id)
        if record.scope != scope or (
            not include_history
            and record.state in {"archived", "deleted", "superseded", "historical", "expired"}
        ):
            raise KeyError(memory_id)
        return record

    def run(self, operation: str, key: str, arguments: dict, write):
        """Persist the receipt in the same SQLite transaction as the mutation."""
        if not key.strip() or len(key) > 128:
            raise ValueError("request_id must be nonempty and at most 128 characters")
        key_hash = hashlib.sha256(key.encode()).hexdigest()
        payload = json.dumps(arguments, sort_keys=True, separators=(",", ":"), allow_nan=False)
        if len(payload.encode()) > 1_000_000:
            raise ValueError("Request exceeds the 1 MB write limit")
        request_hash = hashlib.sha256(payload.encode()).hexdigest()
        key_fields = (self.receipt_principal, operation, key_hash)
        with self.store.write_transaction():
            previous = self.store.db.execute(
                """SELECT request_hash, result_json FROM vault_operations
                   WHERE principal = ? AND operation = ? AND request_key = ?""",
                key_fields,
            ).fetchone()
            if previous is not None:
                if previous["request_hash"] != request_hash:
                    raise OperationError(
                        "idempotency_conflict", "This request_id already identifies a different payload."
                    )
                return {**json.loads(previous["result_json"]), "replayed": True}
            result = write()
            self.store.db.execute(
                """INSERT INTO vault_operations(principal, operation, request_key, request_hash, result_json)
                   VALUES (?, ?, ?, ?, ?)""",
                (*key_fields, request_hash, json.dumps(result, separators=(",", ":"))),
            )
            return {**result, "replayed": False}

    def validate(self, memory: MemoryInput) -> dict:
        self.scope(memory.scope)
        if not memory.content.strip() or not memory.source.strip():
            raise ValueError("Content and source must be nonempty")
        if memory.fact_key is not None and (
            not memory.fact_key.strip() or memory.fact_key.strip() != memory.fact_key
        ):
            raise ValueError("fact_key must be nonempty and have no surrounding whitespace")
        if any(not tag.strip() or len(tag) > 80 for tag in memory.tags):
            raise ValueError("Tags must contain 1 to 80 characters")
        if memory.kind == "working" and memory.expires_at is None:
            raise ValueError("Working memory requires expires_at")
        if memory.expires_at is not None and (
            memory.expires_at.utcoffset() is None or memory.expires_at <= datetime.now(timezone.utc)
        ):
            raise ValueError("expires_at must be a future timestamp with a time zone")
        if self.allowed_scope is not None and memory.verified:
            raise OperationError("forbidden_verification", "Only an owner can mark a fact verified.")
        if memory.verified and memory.claim_type:
            raise ValueError("A verified fact cannot also have an unverified claim type")
        for field in (memory.source_session, memory.source_mission):
            if field is not None and not field.strip():
                raise ValueError("Source session and mission IDs must contain a non-whitespace character")
        if memory.source_mission:
            self.check_mission(memory.source_mission)
        assert_clean_structure(memory.receipt_payload(), "memory input")
        data = memory.model_dump(mode="json", exclude={"claim_type", "source_session", "source_mission"})
        return data

    def store_one(self, memory: MemoryInput) -> dict:
        data = self.validate(memory)
        found = self.store.db.execute(
            f"""SELECT m.id FROM memories m WHERE m.scope = ? AND m.kind = ? AND m.content = ?
                AND m.source IS ? AND m.source_fingerprint IS ? AND m.fact_key IS ?
                AND m.stale = 0 AND m.superseded_by IS NULL AND {self.store.memory_visibility()}
                ORDER BY m.id LIMIT 1""",
            (
                memory.scope,
                memory.kind,
                memory.content.strip(),
                memory.source,
                memory.source_fingerprint,
                memory.fact_key,
            ),
        ).fetchone()
        if found is not None:
            return {"id": found["id"], "duplicate": True}
        record = self.store.add_memory(**data)
        self.attribute(record, memory)
        return {"id": record.id, "duplicate": False}

    def version_source(self, memory_id: str, scope: str) -> MemoryRecord:
        record = self.record(memory_id, scope, include_history=True)
        if record.lifecycle == "active" and record.superseded_by:
            raise RevisionConflict("Reload the current memory version")
        if record.state in {"archived", "deleted", "expired"}:
            raise KeyError(memory_id)
        if self.allowed_scope is not None and record.stale:
            raise KeyError(memory_id)
        return record

    def version(self, inputs: list[MemoryRecord], reason: str, body: MemoryInput) -> dict:
        data = self.validate(body)
        if len(inputs) > 1 and any(record.fact_key != body.fact_key for record in inputs):
            raise ValueError("Consolidation requires the same fact_key across all versions")
        if any(record.kind != body.kind for record in inputs):
            raise ValueError("All input memories must have the same kind")
        if not reason.strip():
            raise ValueError("A reason is required for a new version")
        data["metadata"] = {**body.metadata, "superseded_reason": reason}
        successor = self.store.add_memory(**data, supersedes_id=inputs[0].id)
        self.attribute(successor, body)
        for record in inputs:
            self.store.db.execute(
                """UPDATE memories SET superseded_by = ?, stale = 1, updated_at = CURRENT_TIMESTAMP
                   WHERE id = ?""",
                (successor.id, record.id),
            )
            self.store.db.execute(
                """INSERT OR IGNORE INTO memory_entities(memory_id, entity_id, relationship)
                   SELECT ?, entity_id, relationship FROM memory_entities WHERE memory_id = ?""",
                (successor.id, record.id),
            )
        return {"id": successor.id, "supersedes": [record.id for record in inputs]}

    def change_lifecycle(self, memory_id: str, scope: str, target: str) -> dict:
        record = self.record(memory_id, scope, include_history=True)
        if target == "active" and record.lifecycle == "active":
            return {"id": record.id, "lifecycle": target}
        if target == "archived" and record.lifecycle == "deleted":
            raise OperationError("invalid_transition", "Restore the deleted memory before archiving.")
        if target == "active" and (
            record.stale
            or record.superseded_by
            or (record.expires_at and datetime.fromisoformat(record.expires_at) <= datetime.now(timezone.utc))
        ):
            raise OperationError(
                "invalid_transition", "Restoring the lifecycle cannot make historical data current."
            )
        self.store.db.execute(
            "UPDATE memories SET lifecycle = ?, updated_at = CURRENT_TIMESTAMP WHERE id = ?",
            (target, memory_id),
        )
        return {"id": record.id, "lifecycle": target}

    def related(self, memory_id: str, scope: str, limit: int) -> list[dict]:
        with self.store.read_transaction():
            self.record(memory_id, scope)
            rows = self.store.db.execute(
                f"""SELECT {self.store.memory_projection}, COUNT(DISTINCT theirs.entity_id) AS shared_entities
                    FROM memory_entities ours JOIN memory_entities theirs USING(entity_id)
                    JOIN memories m ON m.id = theirs.memory_id
                    WHERE ours.memory_id = ? AND m.id != ? AND m.scope = ? AND m.stale = 0
                      AND m.superseded_by IS NULL AND {self.store.memory_visibility()}
                    GROUP BY m.id ORDER BY shared_entities DESC, m.importance DESC, m.confidence DESC, m.id
                    LIMIT ?""",
                (memory_id, memory_id, scope, limit),
            ).fetchall()
            return [
                {"memory": self.present(self.store._memory(row)), "shared_entities": row["shared_entities"]}
                for row in rows
            ]

    def conflicts(self, scope: str, fact_key: str, limit: int) -> dict:
        self.scope(scope)
        with self.store.read_transaction():
            rows = self.store.db.execute(
                f"""SELECT {self.store.memory_projection} FROM memories m
                   WHERE m.scope = ? AND m.fact_key = ? AND m.stale = 0 AND m.superseded_by IS NULL
                     AND {self.store.memory_visibility()}
                   ORDER BY m.id LIMIT ?""",
                (scope, fact_key, limit + 1),
            ).fetchall()
            return {
                "conflicting": any(row["has_conflict"] for row in rows),
                "candidates": [self.present(self.store._memory(row)) for row in rows[:limit]],
                "truncated": len(rows) > limit,
            }

    def maintain_mission(
        self,
        operation: str,
        mission_id: str,
        expected_revision: int,
        status: str | None,
        changes: dict[str, Any],
    ) -> dict:
        if not mission_id.strip() or mission_id.strip() != mission_id:
            raise ValueError("Mission ID must not be blank or have surrounding whitespace")
        assert_clean_structure([mission_id, changes], "mission input")
        current = self.store.load_mission(mission_id)
        if operation != "mission_create" and current is None:
            raise KeyError(mission_id)
        if operation == "mission_create" and current is not None:
            raise RevisionConflict("Mission already exists")
        if current is not None and current.revision != expected_revision:
            raise RevisionConflict("Reload the current mission revision")
        before = current.status if current else "planned"
        after = status or before
        transitions = {
            "planned": {"planned", "running", "paused"},
            "running": {"running", "paused", "completed", "failed"},
            "paused": {"paused", "running", "failed"},
            "completed": set(),
            "failed": set(),
        }
        if after not in transitions.get(before, set()):
            raise OperationError("invalid_transition", "This mission status transition is not allowed.")
        state = {**(current.snapshot if current else {}), **changes}
        if operation == "mission_checkpoint":
            state["checkpoint_tasks"] = [
                {"id": row["task_id"], "status": row["status"]} for row in self.store.db.execute(
                    "SELECT task_id, status FROM mission_tasks WHERE mission_id = ? ORDER BY task_id",
                    (mission_id,),
                )
            ]
        if after == "completed" and (
            not state.get("completion_evidence")
            or any(task.status not in {"completed", "skipped"} for task in self.store.list_tasks(mission_id))
        ):
            raise OperationError(
                "completion_unverified", "Completion requires evidence and no unfinished tasks."
            )
        revision = self.store.save_mission(
            mission_id,
            status=after,
            snapshot=state,
            expected_revision=expected_revision,
        )
        sequence = self.store.append_event(
            mission_id=mission_id,
            event_type=operation,
            payload={"revision": revision, "status": after, "snapshot": state},
        )
        return {"mission_id": mission_id, "status": after, "revision": revision, "event_seq": sequence}

    def statistics(self) -> dict:
        with self.store.read_transaction():
            return {
                table: self.store.db.execute(f"SELECT count(*) FROM {table}").fetchone()[0]
                for table in (
                    "memories",
                    "entities",
                    "mission_snapshots",
                    "mission_tasks",
                    "mission_events",
                    "vault_operations",
                )
            }

    def health(self) -> dict:
        with self.store.read_transaction():
            db = self.store.db
            db.execute(
                "SELECT memory_id, content, scope FROM memories_fts "
                "WHERE memories_fts MATCH 'vaultzetareadiness' LIMIT 1"
            ).fetchone()
            # Preparing these queries catches missing columns even on a new, empty vault.
            for probe in (
                "SELECT id, content, scope, verified, lifecycle FROM memories LIMIT 0",
                "SELECT mission_id, status, revision, snapshot_json, updated_at FROM mission_snapshots LIMIT 0",
                "SELECT mission_id, task_id, status, payload_json, result_json FROM mission_tasks LIMIT 0",
                "SELECT mission_id, task_id, depends_on_task_id FROM mission_task_deps LIMIT 0",
                "SELECT mission_id, seq, payload_json FROM mission_events LIMIT 0",
                "SELECT principal, operation, request_key, request_hash, result_json FROM vault_operations LIMIT 0",
                "SELECT memory_id, principal, claim_type, imported, reported_session, mission_id "
                "FROM memory_version_provenance LIMIT 0",
            ):
                db.execute(probe)
            journal = db.execute("PRAGMA journal_mode").fetchone()[0]
        return {
            "ready": True, "sqlite": sqlite3.sqlite_version, "journal_mode": journal,
            "fts5": True, "provenance_schema": True, "mission_schema": True,
        }
