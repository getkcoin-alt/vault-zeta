# Vault Zeta Phase 1 audit

Baseline is GitHub main at `c0b96aefd0e8028c4aace224cd9d2f613771b403`. The complete locked Python 3.12 baseline suite passed 56 tests before implementation.

## Existing architecture

- `src/vault_zeta/store.py` initializes SQLite in WAL mode with foreign keys enabled and creates tables for memories, an FTS5 index, named entities and relationships, mission snapshots, task dependencies, and the append-only event journal. Older SQLite files are upgraded using column introspection. `models.py` exposes the in-process records. `bundle.py` exports and restores portable files.
- Ingestion validates memory kind and confidence, scans common secret formats, writes the record and its FTS entry, and tracks source and optional source fingerprint. Supersession links versions and copies entity relationships. `test_store.py`, `test_supersession.py`, `test_entities.py`, and the bundle tests cover these paths.
- Search tokenizes input into FTS terms and ranks by BM25 with confidence and timestamp tie-breakers. The explain path reranks a limited candidate set with BM25, confidence, and recency. Stale and superseded rows are excluded by default. `context_pack` escapes HTML delimiters and labels retrieved content as untrusted. `test_search_explain.py` and `test_retrieval_benchmarks.py` exercise scoring and retrieval quality.
- Mission snapshots have an optimistic revision check that reserves the SQLite write lock before reading. Task dependencies, event idempotency, crash recovery, and deterministic task-status replay are implemented. See `test_snapshot_concurrency.py`, `test_task_graph.py`, and `test_recovery_and_replay.py`.
- `mcp_server.py` exposes stdio and authenticates each Streamable HTTP or SSE request. `oauth/server.mjs` handles owner login, OAuth approval and PKCE. `oauth.py` validates signed audience-bound owner tokens and grants only read access through the MCP allowlist and a read-only SQLite connection. The dashboard uses its own owner login. Transport, OAuth, and dashboard tests exercise those boundaries.

## Callable tools at baseline

| Profile | Tools |
| --- | --- |
| Hosted OAuth | `memory_search`, `memory_search_explain`, `context_pack`, `memory_list`, `entity_get_memories`, `memory_lineage`, `mission_load`, `task_list`, `event_list`, `mission_replay_events` |
| Local stdio and owner bearer | All of the above plus `memory_save`, `memory_supersede`, `memory_mark_stale`, `memory_delete`, `entity_link`, `task_create`, `task_update`, `mission_resumption_plan`, `mission_compact`, `event_append`, `mission_save`, `vault_status`, `bundle_export`, `bundle_import` |

## Gaps and risks

| Area | Baseline finding |
| --- | --- |
| Permissions | The shared bearer has owner access, including filesystem bundle paths. Optional scope filters select records and grant no isolation. Hosted OAuth grants owner-wide reads and has no write grant. Preserve that boundary while adding a separately configured scoped agent profile. |
| Memory integrity | The existing MCP delete physically removes a row. Nested connection context managers in supersession, task changes, and recovery can commit pieces of a compound operation before the outer call completes. Bundle restore also commits in stages. |
| Reliability | Legacy memory writes lack request idempotency and duplicate checks. A trusted caller can append event types reserved for internal task transitions and disrupt replay. New structured operations need stable errors and content-free audit records. |
| Memory model | Working and relational kinds, lifecycle and expiry, tags, importance and explicit fact identity are absent. Independently stored contradictions have no status. Entity creation and linking exist, but metadata upsert and related/validation APIs are missing. |
| Retrieval | Legacy search accumulates stale FTS entries and the explain candidate count equals the result limit, so confidence and recency cannot promote records outside the initial lexical cut. The current tokenization is ASCII-only and no vector index or provider-neutral embedding evaluation exists. |
| Recoverability | The snapshot row is a latest-state checkpoint and replay verifies tasks. There is no versioned mission checkpoint API for objective, progress, and decisions with validated transitions. |
| Operations | Baseline handlers commonly serialize errors as text and some return raw internal exceptions. The owner status tool exposes the database path. There is no per-operation write audit log. |

## Implementation sequence

1. Add an additive SQLite migration and compose writes with transactions and nested savepoints. Preserve soft-deleted rows and portable lifecycle metadata.
2. Add a typed memory and mission API with explicit idempotency, deterministic conflict signals, validation and content-free write audit. Add a scoped profile with a restricted tool surface.
3. Add explainable retrieval lifecycle signals, importance and entity weighting, and reserve internal replay events. Verify the current owner bearer and OAuth read boundaries with transport tests.
4. Document migration, backup and rollback, actual JSON schemas, client setup, and the remaining hosted OAuth authorization and broader interoperability work.
