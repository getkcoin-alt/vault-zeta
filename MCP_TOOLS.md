# MCP tool contracts

The [generated MCP schemas](docs/mcp-tool-schemas.json) are the exact owner `tools/list` schemas for the locked SDK. Other profiles filter the catalog. `vault_capabilities` lists tools on the current owner or scope-bound endpoint. Existing OAuth reader clients discover their ten permitted tools via `tools/list`. Regenerate the snapshot with `uv run --frozen --extra mcp python examples/export_mcp_schemas.py > docs/mcp-tool-schemas.json`.

| Tool | Result |
| --- | --- |
| `context_pack` | Citable records for a decision. Includes the packed count, the number of retrieved records omitted for the character budget, and a delimited text block. |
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
| `mission_create`, `mission_update`, `mission_checkpoint` | Mission ID, status, snapshot revision, event sequence, and replay flag. A checkpoint can pin one memory version per decision. |
| `mission_record_outcome` | Owner-only. Links a checkpoint decision, a later terminal task event and a cited observation to a memory version. Returns a portable evidence ID and a local journal sequence. |
| `mission_resume` | Latest checkpoint and recovery plan, with no task changes |
| `vault_status` | Existing owner status, path, and counts |
| `vault_statistics`, `vault_capabilities`, `vault_health` | Counts, permission profile and inventory, or dependency readiness |

Request IDs identify one logical write within a principal and tool. Retry with the same ID and arguments after transport loss. A reused ID with different arguments returns `idempotency_conflict`. A competing update to a replaced record returns `revision_conflict`. New structured tools return an object with `ok` and fields listed above, or `ok: false`, a stable `error` code, and a safe `message`. MCP schema failures use the SDK's normal tool-error response before operation logic runs. Legacy JSON-as-text fields remain available to clients that use them.

The default owner profile includes destructive recovery operations. Scope-bound bearer and OAuth writer tools include retrieval, validation, storage, batches, and version updates. Read-only OAuth clients retain search, explain, context, list, entity memories, lineage, mission load, task/event list, and mission replay.

## Reading a context pack

Each entry carries its memory ID, source, scope, lifecycle or verification state, and recording time. An expiry appears when the writer supplied one. Recording time tells you when Vault Zeta stored the version. For time-sensitive decisions, check the underlying source. The writer's confidence is a self-report.

When two live records in the same scope share a fact key but contain different text, the pack returns their matching references and withholds the disputed claim text. This also applies when only one side matches the query. Use `memory_search` or, where available, `memory_conflict_detect` to inspect the evidence. Agreement across differently worded records and contradictions between unkeyed records require independent review.

Unverified records can supply leads. Expired, stale and superseded records stay out of the pack. A handoff can establish who made a decision or what someone previously approved. The receiving session supplies its own identity and current grant.

The [decision evaluation](docs/decision-evaluation.md) compares how two models used the same handoff with and without these cues.

When the owner has recorded subsequent observations, a matching memory also carries their counts, cited examples and guidance for reuse. See the [Continuum workflow and evidence](docs/continuum.md).
