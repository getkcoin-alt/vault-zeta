# Runtime and evidence map

| Component and state | Implementation at baseline | Contract and evidence |
| --- | --- | --- |
| TLS and service isolation | Host Nginx sites, systemd units and drop-ins | Public routes authenticate before tool dispatch. Inspect MainPID environment selectively, compare the loaded source to Git and test each route independently. |
| MCP entry and registration | src/vault_zeta/mcp_server.py, intelligence_tools.py | SDK tool discovery is profile-specific. Legacy tools return JSON text. Structured writes carry request_id. tests/test_mcp_http_auth.py, test_mcp_oauth.py, test_mcp_phase1.py |
| OAuth issuer and resource | oauth/server.mjs, src/vault_zeta/oauth.py | PKCE, signed access tokens, audience, scope, consent, reader and scope-bound writer. oauth/issuer.test.mjs, tests/test_mcp_oauth.py |
| Dashboard | src/vault_zeta/dashboard.py, connect.js | Owner login, read-only views and connector instructions. tests/test_dashboard.py |
| Durable knowledge | src/vault_zeta/store.py, intelligence.py, models.py, redact.py | memories, memories_fts, entities, memory_entities. Schema upgrades run on writable open. tests/test_store.py, test_intelligence.py, test_supersession.py, test_redact.py |
| Continuity | store.py, intelligence.py, intelligence_tools.py | mission_snapshots, mission_events, mission_tasks, mission_task_deps and vault_operations. tests/test_snapshot_concurrency.py, test_recovery_and_replay.py, test_task_graph.py |
| Portability and recovery | src/vault_zeta/bundle.py, production backup service | Portable merges and physical backups serve different purposes. tests/test_bundle.py, test_bundle_tasks.py, test_bundle_entities.py |
| Evaluation and CI | src/vault_zeta/eval.py, examples/mcp_acceptance.py, .github/workflows | Retrieval benchmarks, Python matrix, OAuth tests and CodeQL. tests/test_retrieval_benchmarks.py |
| Experimental outcome evidence | PR 19, src/vault_zeta/outcomes.py on f3de3d1 | Exact-version owner observations and scoped recall on isolated staging. Separate from this branch. |

A request travels from a client through TLS and credential checks to a profile-specific tool, then to an exact scope or an owner-wide operation. Scope checks belong in the service. Multiple MCP listeners can open the same vault. Credential state is outside the memory database. The owner filesystem bundle interface crosses a host trust boundary and belongs only on a constrained owner service. There is no host executor or delegation API.
