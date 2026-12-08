# Memory schema and migration

| Fields | Meaning |
| --- | --- |
| `id`, `content`, `kind`, `scope` | Immutable version identity, untrusted text, memory class, and exact isolation label |
| `source`, `source_fingerprint`, `confidence`, `verified` | Attribution, optional source version, confidence from 0 to 1, and owner-supplied verification status |
| `created_at`, `updated_at`, `importance`, `tags_json`, `metadata_json` | Record timestamps, importance from 0 to 1, labels, and custom untrusted fields |
| `lifecycle`, `stale`, `expires_at` | Active, archived, or deleted state, historical marker, and optional UTC expiry |
| `fact_key` | Caller-chosen key identifying an assertion within its scope |
| `supersedes_id`, `superseded_by` | Primary predecessor and successor. Consolidation links every old version through its `superseded_by` value. |
| `memory_entities` | References to typed named entities and the relationship on each edge |

Use `episodic` for experiences, `semantic` for knowledge, `procedural` for workflows, `working` for temporary active context, and `relational` for entity-linked knowledge. Working records require a timezone-aware expiration on creation. Existing failure, entity, and preference records retain their kinds.

Two visible records with the same scope and fact key and different text are flagged as potentially conflicting. They both remain in the vault. This is deterministic candidate detection. It does not establish semantic contradiction or choose a winner. Different fact keys and older facts without a key are outside automatic conflict detection. Structured ingestion deduplicates exact active text with the same kind, scope, source, fingerprint, and fact key. Use a versioned update to explicitly change evidence, verification, or other attributes.

Opening a database from a writable Phase 1 process adds `lifecycle`, `importance`, `tags_json`, `expires_at`, `fact_key`, `verified`, the scope and fact-key indexes, and `vault_operations`. Existing records have active lifecycle, importance 0.5, empty tags, no new fact identity or expiry, and unverified status. Existing staleness, provenance, IDs, FTS entries, and timestamps are retained. Read-only processes opened against a pre-upgrade vault use the legacy projections. Reopen them after the writable migration.

`vault_operations` stores the logical principal, operation, SHA-256 hashes of the request ID and canonical arguments, an ID-only or similarly minimal result, and a timestamp. A physical SQLite backup preserves these receipts. Portable bundles include lifecycle and version metadata from format 1.3, and omit request receipts and authentication state. A bundle from an older release remains readable by Phase 1. Portable import merges into the destination and preserves records already present under the same ID. Restore into an empty database to reproduce the bundle’s lifecycle metadata exactly. Do not import a 1.3 bundle into an older writer if lifecycle and provenance extensions matter.

Soft deletion preserves the row, FTS entry, and lineage. Search filters the row after joining the index. Owner restore changes lifecycle only if the record is still an eligible version and is neither stale nor expired. A full backup or owner history may still contain deleted content.
