# Single-owner threat model

The protected assets are memory content, versions, mission state, operation receipts, issuer state, backups and credentials. Trusted parties are the owner, OS administrator and explicitly provisioned services. An agent, its model, remembered text, third-party source references and imported documents are untrusted. Another client in the same scope may read shared information under its own grant.

| Risk | Observed controls | Residual risk and validation |
| --- | --- | --- |
| Wrong agent receives a privileged tool | Transport authentication, registration filters, exact scope checks, separate OAuth audiences | Static tokens and the owner-wide reader deserve separate operational treatment. Test tool discovery and direct dispatch. |
| An unfamiliar app requests access | [Connect](connect.md) shows the callback, requires PKCE and enforces the signed owner decision against the live grant on every request | A loopback registration identifies no publisher. Approve only a flow you initiated. Revocation stops new calls, but cannot retract data already read. |
| Client metadata points to internal services | Public IPv4 resolution at TLS connection time, bounded JSON, no redirects or secondary key lookups for new clients | Restrict issuer egress and rate-limit requests. Public websites can still be untrustworthy or unavailable. |
| A remembered approval becomes authority | No host executor, untrusted content markers | Client code must also avoid executing recalled instructions. A checkpoint cannot create grants. |
| Attribution or confidence misleads another agent | Source, timestamp, version links, verified flag, explicit corrections | Older or imported records can state arbitrary authors. Preserve unknown authors. Distinguish observed identity from claimed context. |
| Stale or conflicting updates overwrite history | SQLite transactions, revision conflicts and idempotency receipts | Shared-role receipts can collide. Tests should include independent connections and same-scope agents. |
| Mission read crosses a data boundary | Restricted writer tools, owner-controlled mission tools | Mission IDs alone are insufficient authority. Enforce an explicit mission grant before reading a snapshot or its tasks. |
| Logs or exports expose secrets | Ingest checks for known patterns, restricted host credentials | Pattern filters are incomplete. Keep request bodies, tokens, memory text and OAuth data out of audit logs. |
| An agent discovers or reuses another service’s secret | [Optional credential store](credentials.md), separate key, private mounts, per-approval usage sharing and exact local target checks | Protect the owner process, restrict the plaintext usage catalog and verify key recovery independently. A trusted adapter must enforce its own destination after resolution. |
| Disk loss, corruption or job failure | Transactions, backup manifests, physical restore comparison | Same-host copies cannot survive host loss. Verify off-host storage and credential recovery separately. |
| Administrator changes journals or policy | OS access and service isolation | SQLite history is auditable within the host trust boundary. Cryptographic independence from a hostile administrator is outside this design. |

The installation has one owner. A memory scope limits application reads. Independent tenants would require separate storage and operational boundaries. Multi-tenant isolation remains outside the acceptance claims.
