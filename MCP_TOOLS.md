# MCP tool contracts

The [generated MCP schemas](docs/mcp-tool-schemas.json) are the owner `tools/list` schemas for the locked SDK, with tool description indentation and trailing blank lines normalized across Python versions. Other profiles filter the catalog. `vault_capabilities` lists tools on the current owner or scope-bound endpoint. Existing OAuth reader clients discover their ten permitted tools via `tools/list`. Regenerate the snapshot with `uv run --frozen --extra mcp python examples/export_mcp_schemas.py > docs/mcp-tool-schemas.json`.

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

Mission snapshots must be JSON objects containing finite numbers wherever numeric values are used. Restored revisions must be positive integers. An unreadable stored checkpoint produces `storage_error` on load or resume.

The default owner profile includes destructive recovery operations. Scope-bound bearer and OAuth writer tools include retrieval, validation, storage, batches, and version updates. Read-only OAuth clients retain search, explain, context, list, entity memories, lineage, mission load, task/event list, and mission replay.

## Optional credential discovery

With [credential usage sharing](docs/security/credentials.md) enabled, a managed
project reader can call `credential_hints()` without arguments. It returns
`ok`, `grants_use: false` and `credentials`, a list of entries containing
`id`, `expires` (Unix seconds) and `target` (project, service, environment, kind,
destination and purpose). Only explicitly shared, unexpired entries for the
current approval are visible. An unreadable catalog returns
`credential_hints_unavailable`. There is no MCP operation for storing, resolving
or using passwords or keys. The default owner tool schema is unchanged.

## Foundation contracts

A named listener exposes `agent_identity` with the configured agent, scope, optional mission, action set and UTC-aware expiry. Discover its actual tools through MCP tools/list. The [permission matrix](docs/security/named-agent-operations.md) lists the contract per action. Default owner and existing OAuth clients retain their original authentication methods.

`memory_store`, batch ingestion and versioned updates accept optional claim_type, source_session and source_mission. See [the memory schema](MEMORY_SCHEMA.md). `memory_get` returns a separate provenance object. Current structured writes use the original request hash when all new fields are omitted.

`mission_checkpoint` accepts optional handoff fields verified_memory_ids, rationale, constraints, known_errors, next_actions and source_refs. Each field holds up to 40 entries. It checks the expected revision, snapshots the task statuses and saves a journal event with the checkpoint. The mission’s existing objective and status remain part of that version. `mission_resume` uses one read transaction to return the current task plan, checkpoint-time task statuses, revision, timestamp and still-accessible verified records with source references. A recalled suggestion has no execution authority.

## Readiness and errors

Call `vault_health` with `{}` after MCP initialization. The owner, scoped writer and named agent profiles expose it. For OAuth readers, discover the permitted read operations with `tools/list`. The readiness probe checks an FTS5 query and prepares reads against memory, mission, task, event, receipt and provenance columns in a single SQLite snapshot. It performs no full-table scans or test writes.

A healthy response includes `ok`, `ready`, `fts5`, `provenance_schema` and `mission_schema` set to `true`, plus the SQLite version and journal mode. Require both `ok` and `ready` before routing work. A failed dependency probe can return the following response even when HTTP transport succeeded.

```json
{
  "ok": false,
  "ready": false,
  "error": "storage_error",
  "message": "The vault could not complete the request."
}
```

| Error | Client action |
| --- | --- |
| `busy` | SQLite reported contention. Back off before retrying reads or idempotent writes. Reuse the same request ID and payload for a write. |
| `storage_error` | Stop writes and inspect operator diagnostics. Check the latest [physical backup](docs/security/named-agent-operations.md#verify-a-copied-backup). |
| `io_error` | Check the operator-controlled path and file permissions for the requested file operation. |
| `internal_error` | Report the tool name and time to the operator. Reconcile write results before retrying. |
| `invalid_input` | Correct the input. When present, `source_session` and `source_mission` must each contain a non-whitespace character. |

Legacy tools retain their JSON text and operation-specific fields such as `saved: false`. A failed storage operation returns a code and safe message. Legacy tools now return `invalid_input` or `not_found` for validation and lookup failures that previously returned exception text. The application writes JSON audit events to stderr, including `tool_failed` for legacy storage failures and `tool_rejected` for structured operation failures. Use the `tool` and `reason` fields for diagnosis.

CI compares the generated owner schema with the checked-in snapshot in every Python job via pytest. Include the regenerated file with each contract change.
