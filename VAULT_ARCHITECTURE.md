# Vault Zeta architecture

Vault Zeta preserves knowledge and mission continuity across agents and sessions. MCP provides the interchange layer. SQLite is authoritative for content, versions, provenance, entity links, tasks, snapshots, and events. The store has no model-provider dependency.

| Component | Responsibility |
| --- | --- |
| `store.py` | SQLite WAL, FTS5, transaction ownership, migrations, lineage, task graph, and event replay |
| `intelligence.py` | Scoped record access, batch writes, versioning, lifecycle, write receipts, validation, and checkpoints |
| `mcp_server.py`, `intelligence_tools.py` | MCP transports, registered tool contracts, legacy response adapters, and permission profiles |
| `oauth/server.mjs`, `oauth.py` | Owner login and consent, client metadata, authorization-code and PKCE flow, and resource-bound JWT verification |
| `bundle.py` | Portable memory and mission data, version history, and all-or-nothing import |
| `dashboard.py` | Owner-only read-only view, including memory states and correction history |

A write transaction reserves SQLite's writer before reading state. Nested operations use savepoints. Memory records and their FTS entries commit together. Structured writes append a hashed request receipt in the same transaction. Mission checkpoints write a revisioned snapshot and an event together. Two writes against the same predecessor cannot silently erase either contribution.

Search builds an FTS5 candidate set using up to 32 deduplicated Unicode tokens. Lexical queries rerank up to `min(500, max(50, 5 × limit))` candidates. Signals and weights follow.

| Signal | Lexical query | Empty query |
| --- | ---: | ---: |
| BM25 magnitude divided by the strongest candidate BM25 magnitude | 0.45 | 0 |
| Recorded confidence | 0.25 | 0.49 |
| Recency, calculated as `1 / (1 + age_in_days / 30)` | 0.12 | 0.26 |
| Importance | 0.13 | 0.20 |
| Explicit entity match | 0.05 | 0.05 |

The candidate limit bounds reranking. For eligible scoped queries, FTS uses the indexed scope to narrow candidates and the relational filter enforces exact equality. The scope term carries zero BM25 weight in that path. A single SQLite FTS index serves the vault, so lexical scores can change as corpus composition changes. An entity boost applies to lexical candidates for nonempty queries. `memory_related` traverses shared entities within the requested scope. Default results exclude superseded, stale, expired, archived, and deleted records. Unverified and conflicting assertions are visible with their explicit state. All content and metadata remain untrusted context.

Mission creation records an objective. Agents use existing task tools and save progress and decisions with revision-checked checkpoints. `mission_resume` reads state without resetting running tasks. `mission_replay_events` reconstructs task status and checks the latest phase checkpoint against the live snapshot. Legacy or filtered event streams can report drift, including when old tools save a revision without a Phase 1 checkpoint event.

Vectors are absent. Any future embedding signal should use a provider-neutral representation and show a measurable improvement against a retrieval evaluation corpus before adding infrastructure.

See [audit](VAULT_AUDIT.md), [schema](MEMORY_SCHEMA.md), [security](SECURITY_MODEL.md), [tools](MCP_TOOLS.md), and [integration and deployment](AGENT_INTEGRATION.md).


## Local retrieval measurement

A warm 12,000-row synthetic vault with six scopes was queried 25 times per case at a result limit of 10. The small-sample 95th percentile was 52 ms for a common scoped query, 3 ms for a selective scoped query, and 12 ms for an empty query. Baseline values were 59 ms, 0.2 ms, and 7 ms respectively. The indexed scope reduced work for common terms. Exact-scope intersection and wider reranking added overhead for selective and empty queries. These local readings omit concurrent load and disk-cold latency.
