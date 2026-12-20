# Project Zeta Continuity Foundation — production baseline

Karnveer, Founder & Chief Architect. This Phase 0 inspection preceded foundation source changes. The baseline is Git main at d796548. The later sections in the implementation plan track local changes separately.

## Production evidence

Read-only inspection compared service entry points with Git and checked authentication, discovery and SQLite integrity. The deployment used multiple releases across listeners. Each listener needs its own version check. The separate Continuum test reader uses an isolated vault and issuer.

Anonymous requests to protected routes returned HTTP 401. OAuth discovery returned HTTP 200. Both database backups passed integrity checks and independent restore comparisons during the audit. The deployment inventory and operational measurements stay in the owner’s private records.

## Software and contracts

The Python package uses SQLite and FTS5 directly. The MCP SDK and Starlette supply stdio, Streamable HTTP and SSE transports. The owner dashboard is a separate Python HTTP application. Node and oidc-provider supply OAuth with PKCE, resource-specific signed access tokens and separate SQLite issuer state. Nginx terminates TLS and proxies to loopback systemd services. The Python core needs no external model or database service. See [the map](system-map.md) for source and tests.

Memory kinds include semantic, episodic, procedural, working, relational, failure, entity and preference. Version IDs are immutable. New versions have predecessor/successor links, archive and deletion preserve rows, stale and expired records are filtered, and fact keys permit deterministic contradiction checks. The structured write interface checks input and deduplicates equivalent active records. A source string describes submitted evidence. Confidence and an explicit verified flag are separate. Historical rows do not establish the authenticating agent.

Mission state spans revisioned JSON snapshots, an append-only event API, task dependencies and task statuses. Structured checkpoints write snapshot and journal in one transaction. A resume plan identifies completed, pending, blocked, failed and interrupted work. Owner recovery can explicitly reset running tasks. Mission history and memory recall are untrusted data.

## Known failure modes

Role- or scope-based receipts cannot distinguish two agents sharing a role. Bearer service tokens have no built-in expiry. OAuth access tokens expire, while already-issued tokens can remain usable until expiry. The reader grant covers the whole vault. Governance relies on trusted owner and OS administrators. Physical loss of the backup host remains a recovery risk. Older and newer listeners can present different tool contracts. A WAL-mode offline copy on a genuinely read-only mount needs compatible SQLite sidecar handling. The free-form checkpoint schema does not guarantee decision rationale, scoped evidence or a recommended next step. See [the threat model](../security/threat-model.md).
