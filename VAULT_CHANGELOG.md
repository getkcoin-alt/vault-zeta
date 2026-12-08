# Vault Zeta Phase 1 changelog

## Phase 1

- Added structured, attributed memory ingestion, atomic batches, idempotent receipts, version updates, conflict candidates, consolidation, related records, validation, and owner entity upsert.
- Added recoverable archive and deletion, timed working memory, labels, importance, and explicit verification and lifecycle states. Legacy `memory_delete` preserves its response shape and uses soft deletion.
- Extended FTS5 ranking with importance, optional entity relevance, Unicode tokenization, and a larger reranking pool. Search output exposes trust and freshness state.
- Added mission creation, transitions, checkpointing, resume, and latest-checkpoint replay verification. Existing legacy mission and task tools remain available to the owner.
- Added a scope-bound agent profile and a separately enabled OAuth writer audience. The existing OAuth reader keeps its read-only tool allowlist.
- Made compound SQLite writes and portable imports atomic. Bundle 1.3 carries lifecycle and memory extension fields. SQL backup remains the way to carry operation receipts.
