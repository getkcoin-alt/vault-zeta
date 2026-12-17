# MCP tool contracts

The [generated MCP schemas](docs/mcp-tool-schemas.json) are the exact owner `tools/list` schemas for the locked SDK. Other profiles filter the catalog. `vault_capabilities` lists tools on the current owner or scope-bound endpoint. Existing OAuth reader clients discover their ten permitted tools via `tools/list`. Regenerate the snapshot with `uv run --frozen --extra mcp python examples/export_mcp_schemas.py > docs/mcp-tool-schemas.json`.

| Tool | Result |
| --- | --- |
| `memory_store` | Memory ID, duplicate flag, and replay flag |
| `memory_batch_store` | One ID and duplicate flag per submitted memory, from an atomic transaction |
| `memory_get` | Scoped record, lifecycle and verification state, and entity relationships |
| `memory_update` | New ID, predecessor ID, and replay flag |
| `memory_archive`, `memory_restore` | Target ID, lifecycle, and replay flag |
| `memory_delete` | Legacy JSON text with `deleted` and `id`. Optional scope and request ID enable checked, retry-safe soft deletion. |
| `memory_related` | Scoped live records ranked by shared entity count |
| `memory_consolidate` | New ID and all predecessor IDs. Same scope, kind and fact key are required. |
| `memory_conflict_detect` | Potential conflict flag, bounded candidate list, and truncation flag |
| `memory_validate` | Validity under the current scope and provenance rules, without writes |
| `entity_upsert` | ID and replay flag after creating an entity or merging its metadata |
| `entity_link` | Existing link result. An optional request ID enables receipt replay. |
| `mission_create`, `mission_update`, `mission_checkpoint` | Mission ID, status, snapshot revision, event sequence, and replay flag |
| `mission_resume` | Latest checkpoint and recovery plan, with no task changes |
| `vault_status` | Existing owner status, path, and counts |
| `vault_statistics`, `vault_capabilities`, `vault_health` | Counts, permission profile and inventory, or dependency readiness |

Request IDs identify one logical write within a principal and tool. Retry with the same ID and arguments after transport loss. A reused ID with different arguments returns `idempotency_conflict`. A competing update to a replaced record returns `revision_conflict`. New structured tools return an object with `ok` and fields listed above, or `ok: false`, a stable `error` code, and a safe `message`. MCP schema failures use the SDK's normal tool-error response before operation logic runs. Legacy JSON-as-text fields remain available to clients that use them.

The default owner profile includes destructive recovery operations. Scope-bound bearer and OAuth writer tools include retrieval, validation, storage, batches, and version updates. Read-only OAuth clients retain search, explain, context, list, entity memories, lineage, mission load, task/event list, and mission replay.

## Foundation contracts

A named listener exposes `agent_identity` with the configured agent, scope, optional mission, action set and UTC-aware expiry. Discover its actual tools through MCP tools/list. The [permission matrix](docs/security/named-agent-operations.md) lists the contract per action. Default owner and existing OAuth clients retain their original authentication methods.

`memory_store`, batch ingestion and versioned updates accept optional claim_type, source_session and source_mission. See [the memory schema](MEMORY_SCHEMA.md). `memory_get` returns a separate provenance object. Current structured writes use the original request hash when all new fields are omitted.

`mission_checkpoint` accepts optional handoff fields verified_memory_ids, rationale, constraints, known_errors, next_actions and source_refs. Each field holds up to 40 entries. It checks the expected revision, snapshots the task statuses and saves a journal event with the checkpoint. The mission’s existing objective and status remain part of that version. `mission_resume` uses one read transaction to return the current task plan, checkpoint-time task statuses, revision, timestamp and still-accessible verified records with source references. A recalled suggestion has no execution authority.
