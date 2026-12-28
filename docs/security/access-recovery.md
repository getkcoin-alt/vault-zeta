# Mission 003.2A–B • Access and recovery

## Owner workflow

Use [managed access](individual-agents.md) with one dashboard worker. Overview lists
the next three deadlines. Agents lists all upcoming deadlines within seven days,
three days and 24 hours, plus expired approvals still in the inventory. Refresh to
re-evaluate. Alerts are on the dashboard only. The OAuth issuer removes expired
grants from its projection.

- **Extend approval** changes only a future deadline, up to the original
  credential expiry and at most one year from now. The server reloads the
  current policy, preserves the project and actions and rejects stale confirmations.
  **Edit permissions** is required to review an expired approval. OAuth renewal
  never extends owner authority. A new consent needs its own approval.
- Select the explicitly tagged reader for cross-project searches when approved.
  In ChatGPT use **@Vault Zeta**. The project connector is for its assigned
  project only. Claude and other clients can call `agent_identity` to check.
  A scope denial means the authenticated connection lacks that project. The
  dashboard cannot force an app to choose a connector.
- History lists 50 recent events across credentials or for one reference.
  Three authenticated denials in ten minutes raise a warning. Inspect the
  project and actions first. Repeated denials alone do not establish abuse.
  OAuth renewal is observed on the first qualifying request that sees a changed
  issuer renewal time. It is not a log of every token exchange.
- Tool requests record dispatch. A later rejection can follow the request.
  No tool inputs, memory contents, bearer secrets, JWTs or raw grant identifiers
  are collected. The history uses a 16-character suffix of the existing
  credential reference. The dashboard displays the last eight characters.
  History is local operational evidence, not a tamper-proof audit archive.

## Optional service settings

No vault or issuer schema change. Keep current access and policy directory
permissions. Use the locked project environment with MCP dependencies on both
hosts. Install the package and distribute `ops/offsite.py` together with
`ops/backup-production.py`. On a source checkout set `PYTHONPATH` to the absolute
`src` directory. Run in a separate test environment first.

1. Initialize once with `python -m vault_zeta.history /absolute/history`.
   The directory must be private to service users and outside any HTTP root.
   Each role gets an independent SQLite file. Set owner directory permissions
   to 2750 for the dashboard account and access reader group, file 0640.
   Set listener directory permissions to 2770 and file 0660 for the restricted
   listener writers. Grant read and traverse permission to the dashboard and
   exporter. Mount both directories read-only for the exporter. Allow only
   `history/owner` to be writable by the dashboard and only `history/listener`
   by MCP units using their existing systemd filesystem isolation.
2. Set `VAULT_ZETA_HISTORY_DIR` to that absolute directory on the dashboard and
   managed listeners. No issuer change. Retention is 10,000 records per role.
   With this option enabled an unavailable history sink blocks new tool dispatch
   or a new approval before publication. A revocation always takes precedence.
   Approval files and the journal are distinct stores. A crash or disk error
   after publication can leave only a requested event. Refresh current access
   before retrying an unconfirmed edit. Check service logs for
   `access_history_unavailable`. History cannot reconstruct earlier activity.
3. Set `VAULT_ZETA_RECOVERY_STATUS` on the dashboard to an absolute receipt
   path. Only the exporter writes its parent directory. Give the dashboard
   read access using a setgid directory and reader group. The overview reports
   missing or failed receipts, and marks data or verification older than 26
   hours overdue. A transport failure before connecting cannot update a remote
   receipt. Monitor the receiver exit code independently.

## Encrypted pull

The source uses the existing verified daily SQLite snapshot. The off-server
receiver initiates SSH, keeping its archive key inaccessible to the source.
SSH protects data in transit. The receiver encrypts in memory with Fernet from
the existing cryptography package, then verifies the encrypted file through a
temporary restore before publication. The remote acknowledgement is the trusted
receiver's report, not independent proof against a compromised receiver.

**Source** — Use a dedicated, restricted SSH account with a pinned host key on
the receiver. Authorize only a forced, operator-owned command with no PTY,
agent, port or X11 forwarding. Limit read access to the snapshot, policy and
denial directories, both audit stores, and write access to the receipt directory.
Never give this account an unrestricted shell. Example forced command wrapper
with staging paths follows. Its stdout is a private binary stream consumed by
the receiver. Never print or log that stream.

```sh
#!/bin/sh
set -eu
umask 077
exec /srv/vz/venv/bin/python /srv/vz/release/ops/offsite.py serve \
  --vault staging --daily /srv/vz/backups/daily --access /srv/vz/access \
  --history /srv/vz/history --receipt /srv/vz/status/recovery.json
```

**Receiver** — Use an independent, trusted host. Keep private archive, key,
log and working directories mode 0700. Store an offline recovery copy of the
key separately. Losing the key loses the encrypted backups. Do not replace the
key for an existing archive directory. The following example assumes the
restricted SSH alias `vault-zeta-export` and absolute paths on the receiver.

```sh
umask 077
base="$HOME/vz-recovery"
mkdir -p "$base/keys" "$base/archives" "$base/logs" "$base/work"
python ops/offsite.py keygen --key "$base/keys/staging.key"
python ops/offsite.py pull --vault staging --key "$base/keys/staging.key" \
  --directory "$base/archives" --host vault-zeta-export \
  --exporter /usr/local/libexec/vault-zeta/export
```

Use the [launchd example](../../ops/io.vault-zeta.recovery.plist.example)
on macOS. Substitute absolute paths, vault ID, SSH alias and exporter path.
Validate the plist with `plutil -lint` and bootstrap it only on the designated
receiver. The example runs at load and every 12 hours while the agent is
available. On a Linux receiver schedule the same pull with a service timer.
A sleeping or disconnected Mac is insufficient for guaranteed recovery.

Only complete sets up to 64 MiB are supported. The job operates in memory,
requires extra temporary disk and RAM, and times out after five minutes.
The archive includes the database pair, checksum manifest, captured approvals,
denials, and both history files when configured. Snapshots and current access
state are captured at different times. The job rejects stale snapshots,
invalid manifests, missing earlier denials and source regression relative to
the last retained archive. Assign one vault and key per archive directory.
Files are never pruned automatically. Monitor space, back up the key separately,
and set an owner-approved retention policy. The job never pushes data to a
third-party service. A copy on another machine does not protect against
compromise of that machine and its keys.

## Recovery and rollback

For a specific absolute `ARCHIVE` use the same key and vault identifier.
`verify` deletes its disposable restore. `restore` requires a fresh directory
under a private parent and never starts an issuer.

```sh
python ops/offsite.py verify --archive "$ARCHIVE" --vault staging --key "$base/keys/staging.key"
python ops/offsite.py restore --archive "$ARCHIVE" --vault staging --key "$base/keys/staging.key" \
  --into "$base/work/rehearsal"
```

Keep the restored tree offline. Confirm a known ID, project, source, checkpoint
and issuer inventory. Active policies start empty. The restore combines
denials from all retained same-vault archives in that directory. Historical
approvals are quarantined for review. Reconcile any newer denials separately.
Do not enable stale issuer sessions. If the latest authority cannot be
established, invalidate old sessions, rotate credentials and require fresh
consent and owner approval. Signing keys, client secrets, user credentials,
service configuration and TLS material require separate recovery procedures.

To roll back these changes, stop the receiver schedule, preserve private
archives and all latest policies and denials, remove only the new history and
receipt settings and revert to the Phase 1 release under controlled ingress.
Keep managed access enabled. No database downgrade is needed. Verify the
anonymous refusal, valid scoped read, denied project and revocation checks
before reopening access.
