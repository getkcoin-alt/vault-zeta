# Operating a named agent listener

Each Streamable HTTP listener represents one operator-provisioned principal, one exact memory scope and optionally one exact mission. Its policy lives outside the database. The agent presents a bearer credential at the TLS boundary. The server reads the mounted policy on each HTTP request, validates its digest and expiry, and checks the policy still matches the authority with which it started. A revoked, missing, malformed or changed policy denies further requests, including requests on established sessions. An already admitted request may finish. The owner provisions one independent secret per agent and keeps the policy directory outside agent-writable storage.

| Action | Exposed MCP operations |
| --- | --- |
| Authenticated profile | agent_identity, vault_health |
| memory.read | memory_get, memory_search, memory_search_explain, memory_list, memory_conflict_detect, context_pack |
| memory.write | memory_store, memory_batch_store |
| memory.update | memory_update |
| memory.delete | memory_archive, memory_delete (soft deletion) |
| mission.read | mission_resume, task_list for the configured mission |
| mission.checkpoint | mission_checkpoint on the configured, existing mission |
| Execution, delegation, owner verification, bundle import/export | Unavailable on this listener |

The operator grants access to the contents of a whole mission, including its free-form text and tasks. Use separate missions when that sharing is inappropriate. Structured memory references are resolved independently against the agent’s memory scope and read grant. A request ID is required for managed writes, including soft deletion. An identity reported in memory content, metadata or a client name has no authority. Agent identity describes possession of the credential. Protect it against copying.

## Provision and rotate

Use Python from the pinned checkout. The issue command creates new files exclusively. Keep the client secret in an owner-only directory and deliver it to that agent through its secret manager. Mount the policy directory read-only to the server so atomic replacements are visible. Use an operator-owned parent directory and grant the service group read access to the policy only.

```sh
.venv/bin/python ops/agent-grant.py issue \
  --agent reviewer --scope project/cedar --mission cedar-review \
  --action memory.read --action mission.read --hours 24 \
  --policy /etc/vault-zeta-agent/reviewer/grant.json \
  --token-out /secure/operator/reviewer.token
.venv/bin/python ops/agent-grant.py revoke --policy /etc/vault-zeta-agent/reviewer/grant.json
```

These are separate lifecycle operations. Revocation replaces the policy on disk before the next request. To rotate, issue a fresh credential and policy into new owner-controlled paths, atomically publish the new policy at the listener path, set its service-readable group and mode, restart only that instance and replace the client credential. Keep the agent ID stable across rotations. Writes from the same principal under different authority have separate retry namespaces. Managed credentials and previously issued OAuth tokens are separate systems. An OAuth refresh-grant revocation does not immediately invalidate an outstanding signed access token.

## Deploy one instance

1. Test the exact Git SHA on a disposable staging vault. Run the commands in [the acceptance report](../roadmap/mission-001-report.md). Record the SHA plus the real native-client outcome for any connector being changed. Existing production integrations can continue on their current routes during this trial.
2. On the deployment host take the existing verified physical backup of both databases. Check its SHA256SUMS and restore to separate files. Verify integrity, foreign keys and content. Copy policy files, service definitions, Nginx config, TLS configuration and OAuth signing credentials through a separate restricted backup process. Reconcile revocations against current operator state before enabling recovered credentials.
3. Materialize the reviewed Git tree with `git archive <approved-sha>` in a fresh revision-specific directory under `/opt/vault-zeta-foundation`. Use Python 3.12 and `uv sync --project <release-dir> --python 3.12 --frozen --no-dev --extra mcp`. Point `/opt/vault-zeta-foundation/current` at that reviewed directory. This path is dedicated to foundation services. The writable service applies the additive packaged migration when it opens the database.
4. On the audited host the template [vault-zeta-agent@.service](../../ops/vault-zeta-agent@.service) uses the existing vault service user and its production data mount. Substitute a disposable user and vault mount on staging. Install the template under /etc/systemd/system. Create an operator-owned per-instance directory under /etc/vault-zeta-agent, set listener.env to an unused VAULT_ZETA_PORT, and install grant.json with only service-group read access. Keep the raw bearer outside this directory. Verify the unit with systemd-analyze verify, reload unit definitions, then start one instance. The checked-in template has not been installed on production.
5. Use a dedicated TLS route. Copy the existing scoped MCP Nginx location to a new exact path, point proxy_pass at the chosen loopback port and /mcp, and set the upstream Host to that loopback address and port. Preserve authorization, body limits, rate limits, disabled buffering and timeouts. Run nginx -t before reload. Check anonymous HTTP 401, MCP initialize, tool discovery, agent_identity, vault_health, authorized recall, wrong-scope denial and live revocation with disposable credentials. Enable boot persistence after acceptance.
6. Record per-process release paths, client evidence and the verified backup before any production cutover. Owner OAuth browser clients remain on the issuer's existing authorized profiles. Moving them to individually managed OAuth principals requires additional issuer and consent work.

## Rollback and recovery

Remove only the new proxy location, validate and reload Nginx, then stop and disable the affected named instance. For an upgraded instance, restore its prior release pointer, configuration and still-authorized credential. The original services can read the original tables with the additive provenance table present. Keep it for forward recovery. Rolling back application code does not require dropping a table or replacing the live vault. Restore a database only under a separately approved recovery operation that accounts for writes since the snapshot.

## Verify a copied backup

The [backup script](../../ops/backup-production.py) uses the existing systemd timer, unit and database paths. The scheduled invocation takes no arguments. It takes online backups of the vault and OAuth issuer in sequence, checks disposable restores, then publishes the pair with a SHA-256 manifest in one directory rename. Each database has its own snapshot time. The service needs its configured private backup root and at least 2 GiB of free space.

On the receiving host, point the verifier at the directory containing `vault.db`, `issuer.db` and `SHA256SUMS`. Use Python 3.11 or newer with SQLite FTS5 and a private temporary directory with room for the copies and restores.

```sh
python3 ops/backup-production.py --verify /path/to/copied-snapshot
```

The verifier reads only the supplied snapshot and works on temporary copies. It rejects missing or duplicate manifest entries, symbolic links to database files, checksum mismatches and nonempty WAL or rollback journals. It compares SQL dumps after restoration, checks SQLite integrity and foreign keys, checks the vault and issuer schemas, decodes stored JSON objects and validates checkpoint revisions. It also compares the restored FTS5 index with memory IDs, text and scopes.

Success returns exit code 0 and a JSON event with `ok: true`. A verification failure returns exit code 1 and a JSON reason on stderr. Keep the last verified snapshot and investigate any failure before recovery. The manifest detects accidental changes. Protect the archive and manifest together using authenticated storage or transport. Back up signing keys, policies and service configuration separately and reconcile revocations before bringing recovered credentials online.

## Listener startup

Set `VAULT_ZETA_DB` to a file path. HTTP listeners require a nonblank host and one authentication profile. Remove `VAULT_ZETA_HTTP_TOKEN` from an OAuth or named-grant listener. Supply the OAuth resource with its issuer's RSA public verification JWK for RS256. Keep the private key with the issuer. The CLI exits with status 2 on configuration errors and status 1 with a `startup_failed` event when database initialization fails. Use the [readiness response](../../MCP_TOOLS.md#readiness-and-errors) to check a running listener.
