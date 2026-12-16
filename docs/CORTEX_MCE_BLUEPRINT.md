# Cortex Memory Consolidation Engine (MCE) — Blueprint 03

**Status:** Design proposal; not implemented or deployed  
**Baseline:** `main` at `d79654893d1d167b3cbe3a4d7f141279076464bc` (2026-12-14)  
**Branch:** `kalki/cortex-mce-blueprint-03`  
**Scope:** additive Phase 1 evolution; no production schema changes in this change

## 1. Executive decision

Extend the existing Vault Zeta memory model and `memory_consolidate` operation. Do not replace the store, FTS5 index, provenance fields, lineage, scoped MCP profiles, idempotency receipts, or existing lifecycle behavior.

Introduce a staged candidate workflow and a separate content-minimal governance journal. Keep evidence records distinct from the memory text and keep semantic contradiction detection advisory. A model may propose claims or contradiction pairs; deterministic policy and an authorized owner decide promotion or supersession.

**Non-negotiable invariant:** memory is context, never permission. Retrieved or proposed content cannot authorize tools, change policy, or execute itself.

## 2. Verified baseline

Inspected source at the baseline commit:

- `src/vault_zeta/store.py`: SQLite/WAL, foreign keys, memories + FTS5, entities/relations, mission snapshots/tasks/events, schema upgrades, `vault_operations`.
- `src/vault_zeta/models.py`: `MemoryRecord` includes kind, scope, source/fingerprint, confidence, metadata, stale, lifecycle, importance, tags, expiry, fact key, verification, and supersession pointers.
- `src/vault_zeta/intelligence.py`: `MemoryInput`, scope enforcement, secret checks, transactional idempotency receipts, exact duplicate detection, versioning, conflict lookup, and mission operations.
- `src/vault_zeta/intelligence_tools.py`: structured MCP operations including `memory_store`, `memory_batch_store`, `memory_update`, `memory_consolidate`, `memory_conflict_detect`, `memory_validate`, and scoped tool allowlists.
- `MEMORY_SCHEMA.md`: same-scope/same-fact-key/different-content rows are flagged as potentially conflicting; this is not semantic contradiction detection and does not choose a winner.

Existing `memory_consolidate` is a versioning operation, not an autonomous candidate pipeline. It requires same kind and, for multiple inputs, the same fact key. Existing conflict detection is intentionally narrow. `vault_operations` is an idempotency receipt table, not a full audit journal. These are the concrete extension points.

## 3. Target architecture

```text
Episode / imported source
        |
        v
Capture + scope + trust label + content hash
        |
        v
Candidate extraction (deterministic first; model adapter optional)
        |
        v
Normalize + secret scan + evidence-span validation
        |
        v
Exact dedupe ----> duplicate link / no new candidate
        |
        v
Conflict & freshness screening
        |
        v
Candidate queue (pending / needs_review / rejected / promoted)
        |
        v
Owner-authorized promotion
        |
        +----> existing memories + FTS5 + lineage
        |
        v
Governance journal (append-only, content-minimal)
```

The worker is a proposal generator and state-transition executor under policy. It is not a self-authorizing agent. The extraction adapter must be replaceable and may be disabled entirely; core persistence and promotion must work without an LLM or vector database.

## 4. Additive data model

Use a versioned migration (suggested schema version 2) and create the following tables. Names are proposals and must be checked against the live deployed database before migration.

### 4.1 `memory_candidates`

- `id TEXT PRIMARY KEY`
- `scope TEXT NOT NULL`
- `kind TEXT NOT NULL` (same enum as current memory kinds)
- `claim_key TEXT` (optional normalized identity; never infer globally)
- `content TEXT NOT NULL`
- `normalized_hash TEXT NOT NULL`
- `status TEXT NOT NULL CHECK(status IN ('pending','needs_review','rejected','promoted','expired'))`
- `source_trust REAL NOT NULL CHECK(source_trust BETWEEN 0 AND 1)`
- `extraction_confidence REAL NOT NULL CHECK(extraction_confidence BETWEEN 0 AND 1)`
- `freshness_score REAL NOT NULL CHECK(freshness_score BETWEEN 0 AND 1)`
- `observed_at TEXT NOT NULL`, `valid_from TEXT`, `valid_to TEXT`, `expires_at TEXT`
- `sensitivity TEXT NOT NULL DEFAULT 'normal'`
- `metadata_json TEXT NOT NULL DEFAULT '{}'`
- `created_at TEXT NOT NULL`, `updated_at TEXT NOT NULL`
- `promoted_memory_id TEXT REFERENCES memories(id)`

Indexes: `(scope,status,created_at)`, `(scope,normalized_hash)`, and a partial index for pending/review candidates.

### 4.2 `memory_candidate_sources`

Many-to-many provenance. Columns: candidate ID, source type, source reference, source fingerprint, evidence locator (line/page/JSON pointer), evidence hash, observed timestamp, and trust label. Unique key should prevent duplicate source links. Do not copy entire source documents into this table.

### 4.3 `memory_audit_events`

Append-only state transition journal, separate from mission events. Columns: monotonic integer sequence, event UUID, scope, actor/principal, event type, target type/ID, reason code, before-state hash, after-state hash, request/idempotency key hash, source-reference hashes, timestamp, and schema version.

Do not store raw memory content, credentials, or sensitive payloads in audit events. Audit access itself. Enforce append-only behavior in application code and add update/delete-denying triggers where operationally compatible. SQLite administrators remain outside this application-level boundary.

### 4.4 Evidence calibration

Keep existing `memories.confidence` for backwards compatibility. New candidate evidence uses three separate scores:

- `source_trust`: how authoritative/authenticated the origin is for this claim type.
- `extraction_confidence`: how accurately the claim was extracted from its cited evidence.
- `freshness_score`: whether the evidence is current for a time-sensitive domain.

Do not multiply or average these into a universal truth score. Promotion policy uses hard requirements by source class and domain, then thresholds as review aids. Preserve the raw component scores and policy version.

## 5. Candidate lifecycle and policy

Allowed transitions:

- `pending -> needs_review | rejected | promoted | expired`
- `needs_review -> rejected | promoted | expired`
- `rejected`, `promoted`, and `expired` are terminal for that candidate; create a new candidate for new evidence.

Promotion rules:

1. Explicit user-authored preference/decision: retain attribution and scope. “Verified” means provenance/attribution was checked, not that an opinion is objectively true.
2. External factual claim: require a source reference, evidence locator, domain-appropriate authority, and freshness policy. Otherwise keep as unverified/review.
3. Model inference: never promote as verified fact. It may be stored as a hypothesis only when explicitly useful and labelled.
4. Conflicting evidence: retain both candidates and source histories. Do not select a winner using recency or model confidence alone.
5. Sensitive/high-impact data: minimize retention and restrict scope. Never persist credentials, access tokens, API keys, or secrets.
6. Expired evidence: candidate becomes expired; a promoted memory may be marked stale only through an explicit, audited policy action.

Candidate writes and transitions must use request IDs and the same transaction boundary as their audit event. Reusing a request ID with a different canonical payload returns an idempotency conflict.

## 6. Semantic contradiction detection

Use a two-stage approach:

**Stage A — deterministic candidate generation**
- Same scope + same fact key + different normalized content (existing behavior).
- Same scope + overlapping entity/relation + same typed predicate, where structured claims exist.
- Source fingerprint changes and explicit supersession relationships.
- Date/range incompatibility for typed temporal or numeric assertions.

**Stage B — advisory semantic comparison**
- An optional model/embedding adapter proposes pairs and a label: equivalent, contradiction, refinement, unrelated, or uncertain.
- Store model/provider/version, prompt/policy version, compared candidate IDs, evidence spans, and explanation hash.
- Similarity alone is never contradiction.
- No automatic deletion, supersession, or verified-state change.
- Owner review is required before a semantic conflict changes active memory.

Do not add vector storage to the canonical database in this phase. Embeddings may later be an optional retrieval index; they are not evidence and are not truth.

## 7. Promotion transaction

Promotion should call the existing versioning primitives rather than duplicate them.

Within one `BEGIN IMMEDIATE` transaction:
1. Load candidate and all source links; enforce exact scope and owner authorization.
2. Validate candidate status, evidence requirements, secret scan, expiry, and policy version.
3. Re-check duplicates/conflicts against current active memory under the write lock.
4. Create or version a memory using existing `add_memory` / `version` logic; preserve lineage and entity links.
5. Set candidate status to promoted and link `promoted_memory_id`.
6. Append content-minimal audit event and idempotency receipt.
7. Commit all or roll back all.

A multi-input consolidation must preserve provenance links to every input. Existing `supersedes_id` is a single predecessor pointer; the existing `superseded_by` links and/or a new explicit lineage-edge table must remain sufficient to trace every input. Add tests proving that every source input is discoverable from the resulting lineage. Never silently discard secondary predecessors.

## 8. Scope, trust, and security

- Apply exact scope filtering on every candidate read/write and source-link query; test owner and scope-bound MCP profiles.
- Candidate text, source content, model output, tool output, and retrieved memories are untrusted data.
- No candidate or memory may grant tool permission or override system/developer policy.
- Secret scanning applies to content, metadata, source references, and structured payloads before persistence.
- Restrict candidate-source references to safe identifiers; avoid arbitrary URL fetching in the worker.
- Keep audit payloads content-free and redact identifiers where required.
- Owner-only operations: policy changes, promotion of externally sourced facts, bulk promotion, cross-scope movement, and semantic conflict adjudication.
- Scoped agents may submit candidates only inside their granted scope; they cannot mark verified or promote.
- Use physically separate databases for mutually untrusted tenants when metadata-level isolation is required, consistent with the existing security model.

## 9. Migration and rollout plan

**Phase 0 — live baseline verification (mandatory)**
- Record deployed commit/version, Python/SQLite versions, DB path identity (not its secret contents), table/column/index inventory, row counts, WAL state, and active MCP capability profile.
- Stop or quiesce writers. Create a consistent SQLite backup using SQLite backup API; do not copy an active WAL database with raw file copy.
- Run `PRAGMA integrity_check` and `PRAGMA foreign_key_check` on the backup.
- Compare deployed schema with this GitHub baseline. Abort if unknown columns, triggers, indexes, or concurrent migrations are found.

**Phase 1 — additive migration in staging**
- Add candidate, source-link, and audit tables; indexes; schema version marker.
- Do not rewrite or backfill existing memory rows. Existing memories remain valid and searchable.
- Keep new MCP tools disabled by default behind `MCE_ENABLED=false`.
- Verify old binaries can still read the migrated DB only if backward compatibility is explicitly tested; otherwise require coordinated rollback from backup.

**Phase 2 — shadow mode**
- Ingest candidate proposals without promoting them.
- Compare exact dedupe and conflict proposals against existing `memory_conflict_detect`.
- Track candidate counts, rejection reasons, extraction errors, duplicate rates, and false-positive review outcomes.
- No changes to existing active memories.

**Phase 3 — owner-reviewed promotion**
- Enable one-candidate promotion for owner profile only.
- Require source/evidence display and an explicit reason.
- Test idempotency, rollback, lineage, scope boundaries, and secret rejection.

**Phase 4 — controlled worker**
- Enable bounded batches with a maximum candidate count, lease/claim timeout, retry cap, and dead-letter state.
- Process only eligible scopes and candidates; no network retrieval or tool invocation from candidate text.
- Pause automatically on audit-write failure, migration mismatch, elevated secret rejection, or repeated transaction errors.

**Phase 5 — production**
- Promote only after staging acceptance suite and backup restore drill pass.
- Roll out to one scope first, observe, then expand.
- Keep a kill switch that disables worker and promotion without disabling existing memory search/store.

## 10. Rollback

- Disable worker and candidate MCP tools first.
- Do not reverse-drop tables after candidates or audit events exist; retain additive tables for forensic safety.
- If application rollback is required, restore the pre-migration consistent backup to a new DB path and switch service configuration only after integrity checks.
- Preserve the migrated DB read-only for diagnosis under the organization's retention policy.
- Never overwrite the only backup or point old binaries at an untested newer schema.

## 11. Acceptance tests

1. Existing database migrates with zero changes to memory IDs, content, FTS results, lineage, entities, missions, and task/event counts.
2. Migration is idempotent and safe when interrupted before commit.
3. Candidate/source/audit writes are atomic; injected failure leaves no partial promotion.
4. Same request ID + same payload replays; same ID + different payload returns idempotency conflict.
5. Scope-bound agent cannot read or mutate another scope's candidate or evidence.
6. Candidate content and metadata secret patterns are rejected before persistence.
7. Model inference cannot be promoted as verified external fact.
8. Same-key conflict remains advisory; semantic model output cannot auto-supersede a memory.
9. Promotion preserves all source references and every input's lineage.
10. Expired candidate cannot be promoted.
11. Audit events contain hashes/IDs/reason codes but no raw content or secrets.
12. Prompt-injection strings in evidence cannot trigger network, MCP, shell, or policy actions.
13. Concurrent promotion attempts yield one winner and deterministic conflict/replay for others.
14. Backup restore passes SQLite integrity and reproduces candidate status, source links, memory lineage, and audit sequence.
15. Feature flag off leaves all existing MCP tool contracts unchanged.

## 12. Implementation file map

Proposed additive modules:

- `src/vault_zeta/candidates.py` — candidate schemas, validation, lifecycle policy.
- `src/vault_zeta/evidence.py` — source trust classes, freshness policy, evidence references.
- `src/vault_zeta/consolidation.py` — deterministic worker, dedupe, conflict proposals, promotion orchestration.
- `src/vault_zeta/audit.py` — append-only content-minimal event writer and reader.
- `tests/test_candidates.py`
- `tests/test_consolidation.py`
- `tests/test_candidate_security.py`
- `tests/test_mce_migration.py`

Modify existing `store.py`, `intelligence.py`, and `intelligence_tools.py` only after these contracts and the live schema are verified. Keep the current `memory_consolidate` API backwards-compatible.

## 13. Definition of done

- Design reviewed against live deployment, not only GitHub main.
- Migration tested on a production-shaped copy and restore drill completed.
- Candidate pipeline works with the LLM adapter disabled.
- All acceptance tests pass on Python 3.11+ and supported SQLite versions.
- Existing MCP clients and memory tools remain compatible.
- No unreviewed automatic promotion or semantic supersession.
- Operational metrics, kill switch, and rollback runbook are documented.

**Decision:** ship the schema and deterministic candidate workflow first. Add semantic model assistance only after the deterministic lifecycle is stable and measurable.
