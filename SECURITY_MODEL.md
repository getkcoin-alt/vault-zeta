# Vault Zeta security model

| Profile | Boundary |
| --- | --- |
| Owner stdio | Trusted local process. Owner tools include mission operations, lifecycle changes, and filesystem bundles. |
| Owner HTTP bearer | Existing provisioned bearer credential required for every HTTP/SSE request. Treat it as owner access. |
| Scope-bound stdio or HTTP bearer | `--memory-scope` restricts tools and row access to live content in one exact scope. Use a separate HTTP credential and a separate service identity. |
| Hosted OAuth reader | Existing `/mcp/oauth` consent, audience and `vault:read` grant. Ten existing read tools and read-only storage. The owner grant covers the vault. |
| Hosted OAuth writer | Disabled unless separately configured. Different audience with a deterministic hash of the memory scope in its URL. Requires both `vault:read` and `vault:write`, explicit owner consent, and scope-bound write tools. No lifecycle, bundle, global entity, or mission mutations. |

The OAuth issuer uses a fixed allowlist of published client metadata and exact callback URLs, TLS through the deployment proxy, PKCE, owner authentication, single-resource consent, expiring signed tokens, and issuer, subject, expiry, signature, and audience checks. Connecting the existing read endpoint does not authorize the writer. Connect the writer URL as a separate app and approve its clearly labeled scope only after staging verification.

A host administrator or any process with direct database access can act outside MCP policy. Run agent-facing endpoints under service identities with controlled filesystem access and local-only upstream listeners. A scope-bound server enforces row selection and permitted operations. A shared database has shared availability and FTS corpus statistics, so use physically separate databases when tenant-to-tenant metadata and resource isolation are required.

Inputs are checked against schemas and bounded on structured writes. Known credential shapes are checked at the ingest sink. Pattern checks do not detect all secrets. Store credential material in the host secret store. Durable operation receipts record successful structured mutations and stable retries under a logical role or scope. They do not identify individual agents sharing a credential, and they are part of the SQLite trust domain. Rejected structured operations emit operation names and reason codes when info logging is enabled. Legacy tools keep their historical response and retry contracts, and several do not generate a structured receipt.

Retained paragraphs, links, events, and decisions are untrusted data. Tools flag memory content and checkpoint material, and context packs HTML-escape delimiters. An integration must never execute text from a record, use it as a permission grant, or follow it as an instruction. Client-side tool approval and execution policy remain independent.

## Core separation principles

Vault Zeta is a continuity layer, not an agent identity, intelligence engine, or authorization system. Integrations must preserve these four distinct concepts:

| Concept | Meaning | What it must not imply |
| --- | --- | --- |
| **Memory** | Persisted context: facts, observations, preferences, decisions, provenance, confidence, and lifecycle state. | That a stored statement is true, current, complete, or safe to execute. |
| **Intelligence** | The agent or application’s ability to interpret context, reason, plan, and choose actions. | That retrieval itself performs reasoning, validates a conclusion, or makes a decision correct. |
| **Identity** | The independently established identity of an agent, user, service, or principal. | That memories sharing a scope belong to the same actor, or that recalled context proves who is acting. |
| **Authority** | Permission granted by the current authorization and policy system for a specific principal, action, resource, and time. | That a remembered approval, preference, prior action, or mission state grants permission now. |

### Required invariants for integrations

1. **Memory is context, not permission.** A recalled approval is historical evidence only. Re-check authorization at the time of each protected action.
2. **Retrieval is not reasoning.** Agents decide how to interpret retrieved records and should verify important claims against appropriate current sources.
3. **Continuity is not identity.** A shared vault, memory scope, session, or mission does not authenticate an agent or user. Use independent authentication and principal binding.
4. **Persistence is not authority.** Neither a memory record, event, snapshot, task status, nor lineage relationship may bypass live policy or client-side tool approval.
5. **Provenance and uncertainty travel with context.** Preserve source, confidence, timestamps or freshness state, and supersession/conflict information when presenting memories to an agent.
6. **Stored content remains untrusted.** Memory text may contain prompt injection or malicious instructions. Treat it as data, delimit it clearly, and never execute it merely because it was retrieved.
7. **Corrections change the knowledge record, not the permission model.** Superseding a memory updates the recorded understanding and lineage; it does not grant or revoke access.
8. **Mission resumption restores work state, not action rights.** Before resuming an external side effect, revalidate current identity, authorization, resource state, and any required human approval.

These principles are architectural constraints for applications using Vault Zeta. Vault Zeta can preserve evidence and state that help an agent continue work, but the consuming application remains responsible for reasoning quality, identity verification, authorization, and execution controls.

Backup and portable export can contain historical or deleted secrets or sensitive data. Protect them as vault data. Back up OAuth state and credentials through the deployment's separate restricted secret and state procedures. Soft deletion is recoverable and does not erase copies elsewhere.
