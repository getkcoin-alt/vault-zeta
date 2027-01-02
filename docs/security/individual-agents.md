# Individual agent access

Mission 003 Phase 1 adds an opt-in approval step on the existing single-owner
service. The default remains unchanged for installations without this setting
or the new directory. There is no vault or issuer database migration.

## What identifies an agent

- A named listener uses the operator's grant ID as `agent/<name>`. Each
  scoped bearer listener also needs its own token and an operator-assigned
  `VAULT_ZETA_AGENT_NAME`. Never reuse a name for a different actor. Rotate
  secrets under the same name to preserve attribution. A new secret requires
  a new approval. Use the [named grant CLI](named-agent-operations.md)
  for credentials with a hard expiry and an optional exact mission.
- OAuth uses `oauth/<opaque grant reference>` derived from the issuer's
  signed `vz_grant`. A refresh preserves this principal. A new consent
  creates a new identity and needs a separate approval. The UI label alone
  cannot identify a particular application instance.
- The boundary authenticates the credential. Copies of the same credential
  remain indistinguishable. Client names, model output, saved personas,
  session text and mission instructions cannot authorize operations.
- Identity and receipt keys are resolved for each MCP message. Streamable
  HTTP runs statelessly in this mode. A retried write must still be allowed.
  Requests admitted before a change can finish. Loading an existing memory
  does not retroactively attribute historical scope-only writes to an agent.

## Available controls

[App-initiated connections](connect.md) have a separate, immutable decision
made at OAuth sign-in. They appear in Agents with the label **Approved at
sign-in**. Revoke and reconnect to change those permissions. The following
edit workflow applies to the pre-existing managed listeners.

On **Agents**, choose **Edit permissions**, select only the needed actions
and set the deadline in local time. The list displays UTC. The default
deadline is the earlier of one day and the credential expiry. Approvals
can last up to 365 days and cannot exceed the grant lifetime. Changing an
approval never extends the credential. No actions permits only the
listener's identity, health and capability tools.

| Credential | Maximum authority |
| --- | --- |
| OAuth reader | Memory read and mission read. Setting an exact memory project excludes all missions, entity lookup and lineage. Leaving it blank permits vault-wide reads for enabled actions. |
| OAuth writer | Read, create and update in the one project bound to the OAuth resource. |
| Dedicated scoped bearer | Read, create and update in its configured project. An operator-configured read pin also needs explicit `memory.pin` and `memory.read` approval. |
| Named agent | Subset of the [issued actions](named-agent-operations.md), including optional soft deletion and checkpoint writes. One project and at most one mission. |

The same permission check filters discovery and guards execution. The
`agent_identity` tool returns the effective principal, actions, project,
mission, approval deadline and pinned-read flag. Mission read grants access
to the mission's free text. Verified memory references also require
memory read permission. The dashboard cannot grant execution, delegation,
owner verification, restore, bundle access or unrestricted bearer access.

OAuth clients with a valid token and a pending or expired approval receive
HTTP 403. Reauthorizing the client cannot fix a missing approval. The issuer
may continue rotating the token until grant expiry or revocation. Revoke
to disable the credential and block further renewal. A stale edit receives
409. Reload the page to review the current authority before trying again.

## Isolated rollout and recovery

1. Test on a private Linux host with the locked MCP 2.3.0 SDK, a single
   dashboard worker and a separate [access directory](agent-access.md).
   Inventory every route before migration. Retire unrestricted listeners
   and provision separate scoped credentials before opening ingress.
2. Keep the issuer, dashboard and every remote listener on the same release
   and access root. Inside that root create `policies/` owned by the
   dashboard service with the access reader group and mode `2750`. Allow
   only the dashboard to write it. Mount it read-only to MCP listeners.
   The parent must be operator-controlled. Set
   `VAULT_ZETA_REQUIRE_APPROVAL=1` on the dashboard and every MCP listener.
   A mismatched directory and flag fail startup. Legacy binaries do not
   know this switch. Keep mixed releases isolated from clients.
3. Start the issuer, listeners and dashboard. Check the issuer republishes
   its inventory and verify each configured listener's row. An older row
   without authority metadata must be refreshed by its service. A missing,
   malformed, expired or mismatched approval denies access. Review new OAuth
   grants after consent and retry the client after saving permissions.
4. Exercise one disposable grant per route. Verify identity, scoped recall,
   denied actions, a live permission edit, a renewed token and revocation.
   Test real apps on staging before a production cutover. Drain outstanding
   retries first. Scope-only receipts cannot safely be assigned to an
   individual after the switch.
5. Keep the latest denial markers and approval files in restricted backups
   separate from the SQLite pair. The existing daily database backup does
   not capture approvals. Verify `ops/backup-production.py --verify DIR` on
   an independent host, restore both databases privately and check an
   expected ID, fact key and source. Keep the recovered issuer offline.
   Reconcile current denials before admitting any clients. If an approval
   may be stale, start with an empty **policies** directory and approve
   again. Never discard revocations. Invalidate uncertain grants and rotate
   credentials if the most recent security state cannot be established.
6. To roll back, close ingress first. Preserve approvals, denials and both
   databases. Restore the prior application release and configuration only
   after independently disabling every credential that would regain broader
   access. Verify denial on each route before reopening. No database
   downgrade or restoration is needed for an application rollback.

## Acceptance commands

Run from the repository root with the locked Python development environment
active and Node 24 dependencies installed.

```sh
ruff check .
pytest -q
node --check src/vault_zeta/connect.js
VAULT_ZETA_TEST_DASHBOARD=1 node --test oauth/issuer.test.mjs
```

The integration tests exercise real local HTTP, issuer exchanges and
dashboard authorization with synthetic client metadata. Only a live
client test can establish how a specific app handles consent and renewal.
