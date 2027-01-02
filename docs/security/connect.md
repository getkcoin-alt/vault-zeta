# Connect a new agent from the app

Use one project URL for compatible clients. No agent-specific server process,
pasted access token or dashboard visit is required. The operator enables the
route once. Existing reader, writer and bearer URLs keep their current rules.

## Owner steps

1. In your AI app, add a remote MCP server named **Vault Zeta**. Select
   **Streamable HTTP** and **OAuth**, and enter `https://<your-host>/mcp/connect`.
2. Sign in on your Vault Zeta origin. Check the return address and project.
   A local app is listed as unverified because any local program could claim
   a familiar name. Cancel if you did not start this request.
3. Select **Read memories**, **Read and create memories**, or **Read, create
   and update memories** and a duration of 1, 7 or 30 days. The initial
   selection is read-only for one day. Write choices require a write-capable
   authorization request. Click **Allow and connect**.
4. Ask the agent to call `agent_identity`. Check its project, actions and
   expiry. To check recall, use `memory_search` with a known non-sensitive
   term from that project. No write is needed for a connection test.

For apps allowed to set up their own MCP connections, replace the host and
paste this prompt. The app must support remote MCP and be permitted to add
servers. A prompt alone cannot install a connector in every app.

> Connect Vault Zeta at https://<your-host>/mcp/connect using Streamable HTTP
> and OAuth. Open the native sign-in flow for me. Never request a password or
> token in chat. If you cannot configure MCP, show me where to add this URL.
> Once connected, call agent_identity and report only the project, permitted
> actions and expiry. Do not write anything.

Each new consent creates an independent principal, even for the same app.
Reconnecting does not revoke a prior grant. To remove access or change an
existing grant, use **Agents → Revoke access** for the old connection and
sign in anew if needed. Renewals keep the original principal, action ceiling
and deadline. Access ends at the earlier of revocation or the deadline. A
client that lacks refresh support may prompt you sooner.

## Client compatibility

- Hosted clients can use [OAuth Client ID Metadata Documents](https://modelcontextprotocol.io/specification/latest/basic/authorization)
  with an HTTPS client ID, exact matching client metadata, public client
  authentication (`none`), and an HTTPS callback on the same origin or a
  loopback callback. The two already configured clients keep their dedicated
  metadata and signing rules.
- Native public clients can use the compatibility registration endpoint
  advertised by discovery. It accepts authorization-code clients with
  `token_endpoint_auth_method=none`, one to eight explicit HTTP loopback
  callbacks with ports, and optional refresh-token support. A client ID
  alone provides no access. The server ignores registration-time resource
  scopes for authorization. PKCE is required. Unconfirmed client records
  expire in an hour, confirmed registrations last 31 days, and the registry
  caps dynamic clients at 1,000. Rate-limit registration at the proxy.
- Hosted metadata uses plain canonical HTTPS URLs on port 443 with a path,
  no credentials, query, fragment or encoded characters. New clients use
  public IPv4, a 5 KiB JSON limit, a short timeout and no redirects. New
  client documents cannot trigger secondary key or sector lookups.
  Follow [MCP security guidance](https://modelcontextprotocol.io/docs/2026-07-28/tutorials/security/security_best_practices)
  and restrict outbound issuer traffic independently.
- No generic third-party confidential clients, arbitrary web registration,
  custom app schemes, browser-only cross-origin token calls, or automatic
  setup for clients without MCP. A connection grants project memory access
  only. It cannot delete, restore, manage missions, run commands, delegate
  permissions, reveal credentials or authenticate to another service.

## Operator rollout

Enable in an isolated environment first. Use the existing Node 24 issuer,
Python MCP 2.x dependencies, managed access directory, and persistent owner
keys. Use a verified backup of issuer state and access records. Keep the
existing issuer and resource host. The project is intentionally operator
configured, never a string supplied by the app.

1. Set `VAULT_ZETA_CONNECT_PROJECT` to one exact project on the issuer and
   new listener. Set `VAULT_ZETA_REQUIRE_APPROVAL=1` and the same absolute
   `VAULT_ZETA_ACCESS_DIR` on both. Keep policy files writable only by the
   dashboard. The optional dashboard copy button uses the same project
   variable and the existing `--mcp-oauth-url` origin.
2. Run one additional managed Streamable HTTP listener bound to loopback
   with the existing vault database, public verification JWK and activity
   permissions. Keep private credential store settings and paths out of this
   process. Use the same namespace protections as the project listener.

   ```sh
   python -m vault_zeta.mcp_server --transport streamable-http \
     --host 127.0.0.1 --port "$CONNECT_PORT" \
     --oauth-issuer "$VAULT_ZETA_OAUTH_ISSUER" \
     --oauth-resource "$VAULT_ZETA_OAUTH_ISSUER/mcp/connect" \
     --oauth-public-key "$PUBLIC_JWK" \
     --oauth-write-memory-scope "$VAULT_ZETA_CONNECT_PROJECT"
   ```

3. Proxy exactly `/mcp/connect` to the listener's `/mcp` and
   `/.well-known/oauth-protected-resource/mcp/connect` unchanged to that
   listener. Preserve Authorization, disable buffering and sensitive request
   logging, and set the upstream Host to its loopback host and port. Route
   `/oauth/register` and the existing OAuth paths to the issuer, enforce
   HTTPS and trusted forwarded headers, and rate-limit public sign-in and
   registration. Do not change the routing for the previous MCP URLs.
4. Check the 401 challenge, protected-resource metadata and issuer discovery,
   then test a fresh client. Confirm read-only denial, cross-project denial,
   independent revocation and renewal. Keep the new route off if any gate
   fails. Verify callback behavior and TLS in each actual application before
   declaring that application supported.

The issuer persists client metadata and the owner's `ConnectConsent` record
as rows in the existing SQLite artifacts table. No schema migration is needed.
The issuer projects the decision into its existing restricted inventory and
includes it in a signed access token. The listener requires the dedicated
audience, matching live decision, exact configured project, action checks and
unexpired approval. A missing or inconsistent decision denies access. Only
the dashboard can write normal policy files. A self-service grant has no
fallback to those files. Regular issuer backups include the new rows. Preserve
current denial markers when recovering. A grant issued before a revocation
may appear in a restored snapshot.

## Checks and rollback

From a checkout with the dev environment activated, run:

```sh
npm ci --prefix oauth
VAULT_ZETA_TEST_DASHBOARD=1 node --test oauth/issuer.test.mjs
python -m pytest
ruff check .
```

The cross-language test uses disposable clients and real issuer and MCP
sockets. It simulates browser form submissions, HTTPS routing and an external
metadata response. The stock Python MCP SDK exercises discovery, registration,
PKCE and recall. No external account or production data is used.

For rollback, stop routing the two new resource paths, stop the additional
listener, remove the project variable from the issuer and dashboard, then
restart those services and check the original OAuth and bearer listeners.
Revoke outstanding new grants before re-enabling if they should not return.
No migration reversal or database deletion is required.
