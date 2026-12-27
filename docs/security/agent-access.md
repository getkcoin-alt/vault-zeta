# Owner-managed agent access

Open **Dashboard → Agents** at `/dashboard/agents`. The browser lists credentials for
the instrumented remote MCP listeners on one host. It never receives a token,
the OAuth database, or the list of memories accessed. The memory database stays
read-only for the dashboard. Local stdio clients have no server credential.

For per-agent permissions and deadlines, see
[Individual agent access](individual-agents.md). The instructions below
describe the base registry and revocation behavior.

## Reading the list

- A row identifies an OAuth consent grant, a dedicated bearer credential, or
  a named agent grant. The short reference distinguishes repeated consents.
  A client can hold several grants. Review all of them to disconnect an entire app.
- Only the issuer identifies OAuth clients. Bearer names come from the operator.
  A shared credential has one row even if several apps use it. Revoke affects
  all copies. Use distinct tokens and labels to manage apps independently.
- Permissions are the maximum approved operations. A pinned read gives one
  extra memory lookup. Named grants show their configured actions and scope.
  Last activity records when the server admitted an authenticated HTTP request,
  including discovery of tools. It cannot establish that a tool completed.
  Activity starts when tracking is enabled. Refresh the page for current data.
- Renewable means the issuer has a live, unconsumed refresh token for this grant.
  The deadline is capped by grant expiry. Last renewed comes from a rotated
  refresh token's issue time. The client must still request renewal. A client
  without renewal may continue using a valid access token. Registry entries
  describe issued access, not service uptime or a count of online agents.
- The owner confirms the credential and scope before revocation. The dashboard
  requires its own login, a same-origin JSON POST and confirmation bound to
  the displayed credential and authority. A changed credential or a dashboard
  restart requires reloading the page. Use one dashboard worker.
- Revocation blocks subsequent authenticated requests, including a signed
  access token already issued for that grant, and denies OAuth renewal.
  It cannot stop work already admitted or erase data copied by clients.
  For new access, complete a new OAuth consent or provision a fresh token.

## Enable on a single Linux host

Leave `VAULT_ZETA_ACCESS_DIR` unset for the previous behavior. To enable, use a
dedicated persistent local directory outside the web and application roots.
Apply these steps to an isolated environment first.

1. Back up the existing issuer state and vault as in the deployment runbook.
   Give the services a dedicated supplementary group, such as `vz-access`.
   Create the root owned by root with group `vz-access` and mode `0750`.
   Provision these four subdirectories under it. Use the actual service
   accounts and the same group. A setgid directory lets readers see new files
   even when the writer uses a restrictive umask.

   | Directory | Writer | Mode | Content |
   | --- | --- | --- | --- |
   | `oauth` | OAuth issuer | 2750 | Atomic connections.json projection |
   | `agents` | Static and named MCP listeners | 2770 | One registration per listener label |
   | `activity` | MCP listeners | 2770 | Empty JSON markers with request times |
   | `revoked` | Dashboard | 2750 | Persistent denial markers |

   Use `ProtectSystem=strict` and restrict systemd `ReadWritePaths` for this
   tree to only each service's writer paths. Keep the rest read-only, especially
   `revoked` on every listener and the issuer. Do not grant the dashboard access
   to signing keys, agent grant files or the issuer database. Restrict all
   subdirectories to the service accounts. Use a separate tree per environment.

2. Deploy the issuer including `oauth/access.mjs` first with
   `VAULT_ZETA_ACCESS_DIR=/var/lib/vault-zeta-access`. It projects existing
   grants at startup and adds a signed opaque grant reference to new JWTs.
   Verify the projection file is readable. On installations without OAuth,
   the operator must initialize `oauth/connections.json` with an empty array.
3. Let all pre-upgrade access tokens expire (600 seconds plus clock skew) while
   the existing listeners still serve requests. Roll out every HTTP listener
   with the same directory and the matching Python code. Set
   `VAULT_ZETA_AGENT_NAME` separately on each scoped bearer unit, for example
   `Codex` or `Scrappy`. The full-access bearer defaults to `Shared token`.
   Named grants use their configured agent identifier. Never reuse a name or
   token across listeners. Restart a named listener after policy edits so
   its registration reflects the new configuration. Remove retired agent JSON
   entries after stopping the corresponding listener.
4. Set the directory on the dashboard last. Configure `--mcp-url` or
   `--mcp-oauth-url` with the public HTTPS origin used by the dashboard.
   Forward the original Origin header and permit POST to
   `/dashboard/agents/revoke` through the reverse proxy. Check one disposable
   request per listener and confirm activity before relying on the controls.
   Verify a revoked disposable grant fails on both resource and renewal while
   a second grant continues to work. Uninstrumented processes cannot enforce
   registry revocations.
5. Back up the denial directory as security state. Missing or unreadable
   required files can block access. Preserve the newest denial markers when
   restoring an older backup. Never replace the denial directory with an
   empty one. If its current contents cannot be recovered, keep the endpoints
   offline and rotate or invalidate affected credentials before reopening.

## Rollback and tests

The feature adds no database migrations. To back out the page alone, roll
back the dashboard while retaining enforcement on listeners and issuer. Before
disabling enforcement, stop incoming traffic and invalidate every previously
denied grant and rotate all denied static credentials independently. Otherwise
older binaries could accept those credentials. Retain the directory for recovery.

Run `pytest -q tests/test_agent_dashboard.py` and `node --test oauth/issuer.test.mjs`
after installing the locked Python development dependencies and running
`npm ci --prefix oauth` under Node 24. The tests use disposable credentials.
To test both services together, activate the Python development environment
and run `VAULT_ZETA_TEST_DASHBOARD=1 node --test oauth/issuer.test.mjs`.
This sends an issuer-generated JWT to a loopback MCP server, revokes it through
the authenticated dashboard route and checks HTTP rejection and renewal denial.
The provider metadata fixtures stand in for the external apps.
