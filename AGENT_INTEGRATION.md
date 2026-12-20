# Agent integration and deployment

## Verify a disposable vault

From the Phase 1 checkout, run the locked development environment and acceptance client.

```sh
uv sync --frozen --extra dev
uv run --frozen --extra dev ruff check .
uv run --frozen --extra dev pytest
uv run --frozen --extra dev python examples/mcp_acceptance.py
npm ci --prefix oauth
node --test oauth/issuer.test.mjs
```

The acceptance client opens a real stdio MCP session against a temporary vault. It discovers tools, stores a unique synthetic record, repeats the request, and verifies exact recall. For a disposable hosted scope, set `VAULT_ZETA_AGENT_TOKEN` privately and run the same script with `--url https://vault.example/mcp/staging-agent --scope staging/phase-1`. The hosted check retains its synthetic record for inspection.

## Connect ChatGPT and Claude Desktop

Use the dashboard's existing OAuth URL for read-only access. Add a custom ChatGPT plugin or Claude remote connector using the full HTTPS resource URL. Complete Vault Zeta owner sign-in and review the consent page. After connection, use the connector in a fresh conversation and ask for a real tool call with an exact marker that was stored separately.

```text
Use Vault Zeta memory_search with {"query":"YOUR_UNIQUE_STAGING_MARKER","scope":"staging/phase-1"}.
Return the matching record ID and source. If the tool is unavailable, report the observed error.
```

To test a separately approved, scope-bound writer, configure a **second** custom app with the writer URL from the deployment section. The consent page names the read and write permission and the exact memory scope. After sign-in, call the following with a fresh request ID, then search for that marker in a new session.

```json
{"name":"memory_store","arguments":{"request_id":"chat-staging-check-001","memory":{"content":"phase1-chat-staging-check-001","scope":"staging/phase-1","source":"staging acceptance check","kind":"episodic"}}}
```

The existing `/mcp/oauth` endpoint only accepts the read flow. Using a prompt cannot install a connector, complete owner consent, or change what a grant authorizes. Client setup references are [OpenAI's plugin testing guide](https://developers.openai.com/plugins/deploy/connect-chatgpt) and [Claude's remote connector guide](https://support.claude.com/en/articles/11175166-get-started-with-custom-connectors-using-remote-mcp).

### Automatic renewal

ChatGPT and Claude can renew an approved connection in the background.
The issuer requests explicit consent for offline access during interactive
authorization. It leaves silent requests silent. Each access token lasts
10 minutes. The owner grant lasts up to 30 days. The provider rotates the
refresh token on each exchange. The app must retain the replacement.
Renewal preserves the approved resource and permissions. Writer consent
remains separate. A legacy connection without a refresh token needs a fresh
owner approval once. Revocation or grant expiry also requires authorization.

For production acceptance, run a read-only exact lookup with each native
client. Record the memory UUID, source fingerprint and UTC time. Wait more
than 600 seconds, repeat in fresh conversations and compare the results.
Check the issuer's structured `oauth_exchange` events for the same client
and access type. Require a refresh with no intervening code exchange or
sign-in. Never log token values, assertions or callback URLs.

This issuer-only release requires no schema migration. Preserve the issuer
database, keys, URL and client settings. To roll back, return the issuer
service to its previous executable path, reload systemd and restart only the
issuer. Recheck discovery and authenticated reads. Previously issued access
tokens remain valid to their original expiry.

## Connect Codex

For a local sandbox, run this in the checked-out project with an absolute repository path substituted.

```sh
codex mcp add vault-zeta-phase1 --env VAULT_ZETA_DB=/absolute/path/to/disposable.db -- \
  uv --directory /absolute/path/to/vault-zeta run --frozen --extra mcp vault-zeta-mcp --memory-scope staging/phase-1
```

For a provisioned scoped HTTPS service, keep the token in a private environment variable in the process that launches Codex.

```sh
codex mcp add vault-zeta-phase1 --url https://vault.example/mcp/staging-agent \
  --bearer-token-env-var VAULT_ZETA_AGENT_TOKEN
```

Start a new Codex session and use `vault_capabilities` to confirm the tool surface. Pass the `memory_store` arguments above to the connector, using a unique request ID and source for your run.

## Connect Scrappy or a custom MCP agent

Use the same scoped token or a separately configured scoped OAuth writer. The MCP call is provider-independent. After initializing a session and listing tools, send these arguments to `tools/call`. The acceptance client is a complete executable reference for the request and transport.

```json
{"jsonrpc":"2.0","id":2,"method":"tools/call","params":{"name":"memory_search","arguments":{"query":"phase1-chat-staging-check-001","scope":"staging/phase-1"}}}
```

An owner workflow can use `mission_create`, `task_create`, `mission_checkpoint`, and `mission_resume`. An agent on a scope-bound endpoint can contribute memory within its grant. A separate owner workflow makes mission and task changes after approval.

## Deploy to Linux

1. Stage an immutable checkout of the reviewed revision on Linux, then run `uv sync --frozen --extra mcp`. Stage the optional OAuth issuer with Node 24 and `npm ci --prefix oauth --omit=dev`. Keep the existing issuer URL, signing key, cookie key, credential file, and callback allowlist.
2. Rehearse against a SQLite backup on staging with the commands below. Before the final upgrade, quiesce all writers with the deployment's service controls, take a fresh backup, and retain the old release directory. Use directories writable only by the appropriate service identity and backup operator.

```sh
export VAULT_ZETA_DB=/absolute/path/to/vault.db
backup=/absolute/path/to/restricted-backups/vault-pre-phase1.db
test ! -e "$backup"
umask 077
sqlite3 "$VAULT_ZETA_DB" -cmd '.timeout 10000' ".backup '$backup'"
test "$(sqlite3 "$backup" 'PRAGMA quick_check;')" = ok
copy=/absolute/path/to/staging/vault-phase1-rehearsal.db
test ! -e "$copy"
sqlite3 "$backup" ".backup '$copy'"
VAULT_ZETA_DB="$copy" uv run --frozen --extra mcp python -c \
  'import os; from vault_zeta import VaultZetaStore; VaultZetaStore(os.environ["VAULT_ZETA_DB"]).close()'
test "$(sqlite3 "$copy" 'PRAGMA quick_check;')" = ok
```

3. On the existing staging layout the units are `vault-zeta-mcp-staging.service`, `vault-zeta-oauth-mcp.service`, and `vault-zeta-dashboard.service`. Run the same initialization command against the intended database while writers are stopped. Point the existing writer, OAuth reader, and dashboard service definitions at the reviewed release while retaining each service's arguments, DB path, credentials, and TLS routing. Reload the service manager if unit files changed, then restart the three services as one coordinated upgrade. An old reader can display rows soft-deleted by the new writer if they run together against the migrated database.
4. Check the original authenticated bearer route and OAuth read route, unauthenticated HTTP rejection, exact staging recall, the dashboard, and the backup restore drill. Use `vault_health` and a saved test fixture. If rolling back after new writes, quiesce writers first, preserve a post-upgrade backup, and reconcile those writes before restoring the pre-upgrade database. An old binary alone cannot enforce the new lifecycle metadata. For a rehearsal or a pre-write rollback, restore the verified pre-upgrade backup with SQLite's backup API while processes are stopped and point services at the previous release.
5. Enable a write-capable OAuth resource only if needed. Use a separate loopback process, exact reverse-proxy route, dedicated scope, and the same issuer and public verification key. Leave the existing read and bearer routes in place. Supply the options below from the release directory.

```sh
issuer=https://vault.example
scope=staging/phase-1
resource="$(uv run --frozen --extra mcp python -c \
  'import sys; from vault_zeta.oauth import write_resource; print(write_resource(*sys.argv[1:]))' "$issuer" "$scope")"
uv run --frozen --extra mcp vault-zeta-mcp --transport streamable-http --host 127.0.0.1 --port 14876 \
  --oauth-issuer "$issuer" --oauth-resource "$resource" \
  --oauth-public-key /absolute/path/to/issuer-public-jwk.json --oauth-write-memory-scope "$scope"
```

Set `VAULT_ZETA_OAUTH_WRITE_MEMORY_SCOPE=staging/phase-1` in the issuer's service environment and reload the issuer, whose default remains read-only when the setting is absent. For Nginx, map the exact path from `resource` to `http://127.0.0.1:14876/mcp`. Map `/.well-known/oauth-protected-resource` followed by that same path to port 14876 with the incoming path unchanged. Use the existing TLS virtual host and streaming configuration. Keep the upstream loopback-only. Verify that the existing reader token gets 401 at the writer, that a writer token with missing scope gets 403, and that a newly consented writer can store and recall only within its configured scope. Check the target ChatGPT and Claude Desktop apps themselves before relying on them for writes.
