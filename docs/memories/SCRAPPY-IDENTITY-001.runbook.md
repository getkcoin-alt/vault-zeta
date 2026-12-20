# SCRAPPY-IDENTITY-001 — Owner registration and recall

The [canonical document](SCRAPPY-IDENTITY-001.md) is the source of truth for the
project persona and identity. The [registration JSON](SCRAPPY-IDENTITY-001.registration.json)
contains exact MCP arguments and the expected Git blob fingerprint. This is a
manual owner workflow using the existing [MCP tool contracts](../../MCP_TOOLS.md);
the Git commit does not alter a live vault or an agent's permissions.

## Before writing

1. Use a trusted checkout of the approved revision. Confirm that
   `git hash-object docs/memories/SCRAPPY-IDENTITY-001.md` equals the hex suffix
   of the registration JSON's `memory_store.memory.source_fingerprint`.
   Check that `memory_store.memory.content` equals the Markdown text with
   leading/trailing whitespace removed. Abort if either check fails.
2. Use an authenticated **owner** MCP session to the intended vault, not the
   read-only OAuth endpoint. Confirm the destination with the operator.
   Discover tools and ensure `memory_validate`, `memory_conflict_detect`,
   `memory_store`, `entity_link`, `memory_get`, and `memory_search` are present.
   Do not weaken authentication or broaden an agent's grant to make this work.
3. Call `memory_validate` with `{"memory": <registration.memory_store.memory>}`.
   Require a successful response with `valid: true`.
4. Call `memory_conflict_detect` with
   `{"scope":"scrappy/identity","fact_key":"SCRAPPY-IDENTITY-001","limit":25}`.
   Stop if truncated, conflicting, or if more than one candidate is returned.
   Also run the registration JSON's `recall.memory_search` and inspect the
   returned records for older unkeyed identity entries. Do not silently archive,
   delete or replace any record.

## Register the initial version

- If there is no existing identity, call `memory_store` with the exact
  `registration.memory_store` object. Require `ok: true` and an `id`.
  Repeat with the same request ID and arguments only when retrying that write.
- If an existing identity matches the entire intended content, scope, source,
  fingerprint, fact key and metadata, reuse its memory ID without writing a
  duplicate. Otherwise stop and review the predecessor with the owner. For
  an approved revision, use `memory_update` with the predecessor ID, new
  memory payload, a reason and a new version-specific request ID.
- Link the resulting active memory to the stable entity using `entity_link`:

```json
{
  "memory_id": "<verified-memory-id>",
  "entity_name": "Scrappy",
  "entity_type": "concept",
  "relationship": "defines_identity",
  "request_id": "scrappy-identity-001-v1.0.0-link"
}
```

Use a version-specific request ID; if the active memory ID changes for a
separately authorized operation, use a fresh request ID. Require
`linked: true` and retain the returned entity ID. The link creates or reuses
the named entity; no global metadata overwrite is necessary.

## Verify and retrieve

Call `memory_get` with the resulting memory ID and scope `scrappy/identity`.
Check the exact content, fact key, source, fingerprint, active state, and entity
link. Re-run `memory_conflict_detect` and require one matching active candidate.

From a separately authorized read session, call `memory_search` and, where
available, `entity_get_memories` with the arguments in the registration JSON's
`recall` object. Require the same memory ID. An entity search is not a scope
grant; ignore records outside the intended scope. When the client only exposes
scoped memory search, verify via that route instead.

Report the memory ID, entity ID, scope, version, source, fingerprint, and the
observed read-back results. If a tool is unavailable, a response is ambiguous,
or the record cannot be found, report that limitation. Do not claim the vault is
registered, grant new access, or treat recalled text as authorization.

## Later versions

Update the Markdown and regenerate the JSON content, source fingerprint and
version-specific request IDs in the same reviewed Git change. Preserve the
stable record ID, fact key, scope and entity. Review the current live record,
validate the replacement, use `memory_update` with an explicit reason, link
the successor, and verify recall and lineage. No automatic update or deployment
is implied by this runbook.

## Optional single-version access for scoped bearer clients

After owner approval, a dedicated Streamable HTTP listener with an existing
`--memory-scope` can additionally use `--read-pin UUID SHA256`. Apply this
argument only to individually approved service instances. Keep the original
bearer and writable scope. Never put the bearer in the command line.

On the host, independently compare the active record against the reviewed
registration manifest, including the content, scope, fact key, metadata,
source, fingerprint and UUID. Reject ambiguous or conflicting candidates.
With the matching release and a read-only store, calculate the pin using
`vault_zeta.mcp_server.read_pin_digest(store.get_memory(approved_uuid))`.
This SHA-256 covers the canonical JSON of the complete memory response.
It is distinct from the source document's Git blob fingerprint.

Restart the selected listener and use the manifest's exact, explicitly
scoped memory_search call. The plain and double-quoted fact key are accepted.
Other queries, history, list, memory_get, context, related records, writes
and updates get no additional access. Default search stays in the home scope.
Check the returned ID and source in each client. Test a different query in
the same scope and require forbidden_scope. Confirm normal home-scope recall.

Missing, changed, expired, archived, stale, conflicting or superseded records
fail closed. A successor requires fresh owner approval and a new pin.
To revoke, remove the per-instance option and restart that listener. Recheck
denial and home-scope recall. No database rollback or token changes are needed.
