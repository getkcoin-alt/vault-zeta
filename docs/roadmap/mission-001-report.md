# Mission 001 release report

## Executive summary

The production audit preceded implementation. The original foundation candidate was based on main at d796548. The branch adds a named, revocable agent profile, version-specific source attribution and measured checkpoint reconstruction. Production was inspected read-only. No foundation release, credentials, migration or test data were installed on the host.

## Architecture and database changes

The managed MCP listener follows the existing one-listener-per-grant pattern. Tool registration, per-request bearer checks and exact scope and mission checks enforce operator policy. Structured JSON audit events contain stable operation names and principal or denial information. Write receipts persist in the transaction with each structured mutation, scoped to the named agent and its authority. Execute and delegate have no grantable API. Legacy owner, OAuth and scoped bearer contracts remain available.

One additive SQLite migration creates memory_version_provenance. Existing memory IDs and versions are preserved. Unknown historical authors remain unknown. Physical restore preserves authenticated attribution. Portable bundle 1.4 retains claimed provenance and labels it as imported. A portable file cannot authenticate its author's identity to the destination.

Checkpoints capture task state from SQLite alongside explicit rationale, constraints, known errors, recommended actions and references. Resume rereads verified sources and current task state in one transaction. A changed evidence record can disappear from the current handoff while the original journal entry remains available for owner audit.

## Files created

- docs/architecture/current-state.md, docs/architecture/system-map.md and docs/architecture/foundation-evaluation.json
- docs/security/threat-model.md and docs/security/named-agent-operations.md
- docs/roadmap/implementation-plan.md and this report
- src/vault_zeta/agent_policy.py and src/vault_zeta/migrations/001_memory_provenance.sql
- ops/agent-grant.py, ops/vault-zeta-agent@.service, ops/backup-production.py, ops/vault-zeta-production-backup.service and ops/vault-zeta-production-backup.timer
- tests/test_foundation.py and tests/test_foundation_evaluation.py

## Files modified

- src/vault_zeta/mcp_server.py, src/vault_zeta/intelligence.py and src/vault_zeta/intelligence_tools.py for authentication, registration, receipts, source attribution and checkpoint/resume.
- src/vault_zeta/store.py, src/vault_zeta/bundle.py and pyproject.toml for the packaged migration and portable format.
- tests/test_mcp_http_auth.py to reuse the real listener harness for independently provisioned clients.
- README.md, MEMORY_SCHEMA.md, MCP_TOOLS.md and docs/mcp-tool-schemas.json for published contracts.

## Verification

The baseline passed 66 Python tests and two Node issuer tests. The final candidate passed 76 Python tests, two Node issuer tests and Ruff. The wheel built with the migration included. The grant CLI issued a private token, authenticated it, and atomically revoked the policy. The tests cover a live session after revocation, expired credentials, wrong actions and scopes, stale revisions, independent connections, retry collisions after grant changes, failed database writes, invalid backups, version history and recovery.

| Controlled fixture measure | Result |
| --- | --- |
| Retrieval precision among results returned, up to three per query | 1.00 across four queries |
| Retrieval recall at three | 1.00 across four queries |
| Mission reconstruction after the original HTTP process exited | 12/12 fields |
| Task continuity | 4/4 checks |
| Source attribution | 5/5 retrieved results |
| Unauthorized request rejection | 6/6 scenarios in the scorecard |
| Physical restore | 1/1 attempts and 3/3 content checks |

The [machine-readable measurements](../architecture/foundation-evaluation.json) include median and p95 loopback latency, client CPU time and traced allocations, server resident memory and restored database size. The fixture contains one mission and four retrieval queries. Twenty repeated resumes estimate local costs on this machine. This is a protocol and storage test. It does not measure model reasoning or production load.

To reproduce from the repository root, use the locked Python environment and the Node lockfile.

```sh
uv sync --frozen --extra dev
uv run --frozen --extra dev ruff check .
VAULT_ZETA_EVAL_REPORT=/tmp/foundation-evaluation.json uv run --frozen --extra dev pytest -q
npm ci --prefix oauth
node --test oauth/issuer.test.mjs
uv build --wheel
```

## Rollback, remaining risks and next mission

Use the [deployment and rollback procedure](../security/named-agent-operations.md). Stop and withdraw the new listener, return its route to the prior release when applicable, and keep the additive table and subsequent writes. The documented release procedure has not yet been rehearsed on a clean Linux host. Production's current backup and issuer snapshots were independently restored into memory during the audit. A replacement-host recovery with protected credentials and off-host backups remains outstanding.

Existing production grants still include shared bearer and owner-wide OAuth profiles. They cannot establish which individual agent possessed a copied credential. The issuer currently allowlists the registered ChatGPT and Claude clients. No cross-tenant isolation or hosted-client acceptance is claimed for this branch. New evidence, task and mission text remain untrusted. Host administrators retain direct access to SQLite and policy files.

The next mission is to rehearse the pinned release and rollback on an isolated Linux vault, provision one test agent per credential, test native client recall, and recover that vault on a second host using an owner-approved backup destination. PR 19 has a separate staging recall gate. Production rollout of this foundation requires explicit approval.
