# Credentials and intended use

Use **Dashboard → Credentials** to store a service password, API key, bearer
token or client secret. This is optional and disabled by default. Keep your
originals in an independent secret manager. Never paste a real secret into a
chat, memory, project name, URL, usage description, command line or test.

## Owner workflow

1. Select **Add credential**. For example, set the service to `Issue tracker`,
   project to `team/atlas`, environment to `staging`, type to `api-key`,
   destination to `https://api.example.test/v1/issues` and use to `Read open issues`.
   The destination is one exact HTTPS URL with a lowercase DNS name and
   optional simple path. User information, wildcards, ports, queries, fragments
   and encoded paths are excluded. The service does not contact this URL.
2. Enter the optional account or client ID and the secret in their private
   fields. Set a local expiry at or before the provider's expiry. The dashboard
   displays UTC and cannot check a provider's real status. **Save privately**.
   The card shows the usage, status and stable reference. There is no reveal
   or copy-secret operation. Search by service, project, purpose or destination.
3. Optionally choose **Share usage details** on an active entry and select
   individual approved readers. Check the connection suffix against **Agents**.
   Sharing includes the usage fields, reference and expiry. Both private fields
   stay out of the response. Uncheck all recipients and save to stop sharing.
4. Rotate the provider credential first, then use **Rotate credential** to supply
   the replacement, account and expiry. This clears sharing. To change the
   destination, project or purpose, create a separate entry. **Retire** removes
   the local value and sharing while retaining the usage record. Revoke the
   original with its provider. Earlier backups and values already used by an
   integration require separate handling.

## Setup and isolation

Install the existing Python MCP extra and use a local POSIX filesystem with
directory locks and atomic replacement. The owner dashboard needs a public
HTTPS origin configured through `--mcp-url` or `--mcp-oauth-url`. Keep the
existing owner login, loopback binding, HTTPS reverse proxy and request limits.
Disable body capture, form analytics, credential logging and debug tracebacks.
Use private owner-controlled paths outside the repository and all HTTP roots.

Example for an **empty, disposable owner environment**. Run as the dashboard
service user, never from an agent shell. The environment variables point to
paths only. Use a dedicated key, independent of memory backup and OAuth keys.

```sh
umask 077
base="$(mktemp -d)"
mkdir -m 700 "$base/store" "$base/keys"
export VAULT_ZETA_CREDENTIAL_DIR="$base/store"
export VAULT_ZETA_CREDENTIAL_KEY_FILE="$base/keys/credentials.key"
python -m vault_zeta.credentials init
python -m vault_zeta.credentials check
```

Use durable, disjoint private directories in a hosted installation. Keep the
key directory separate from the data backup. Set both directories to 0700 and
the files to 0600. The owner service must own them. After initial provisioning,
mount the key read-only. Initialization refuses existing files. Missing files,
unsafe permissions and invalid ciphertext fail closed. Do not rerun `init` on a
restore. Start the dashboard with the same paths. A restart changes form
confirmations, so reload open pages.

For optional usage discovery, decide **before initialization** whether to set
`VAULT_ZETA_CREDENTIAL_HINTS` to a third absolute directory. Its path is
recorded in the encrypted store. Require [managed approvals](individual-agents.md).
The dashboard owns this directory. Grant only the listener group read and
traverse access, for example with a setgid directory at mode 2750 and
`usage.json` at 0640. Mount the directory read-only on the listeners. Give MCP
only this third setting. MCP refuses to start with either private setting.
Keep the private mounts inaccessible to every listener, including any listener
sharing the dashboard's OS identity. Verify access from each service's own
namespace. Merely clearing environment variables cannot enforce file isolation.

## Authorization and use

The only new MCP tool is `credential_hints()` on configured managed listeners.
It takes no caller, project, destination or secret parameter. It requires a
current exact-project approval with `memory.read` plus an explicit share for
that connection and approval revision. A vault-wide read alone cannot discover
entries. An empty list is valid. Editing or extending an approval invalidates
its old shares. Re-select the connection after reviewing the new approval.
The grant revision stays stable across normal OAuth token renewal.

The usage catalog is a restricted **plaintext** projection. A compromised
listener with filesystem access to the catalog could see all published usage
details. The catalog contains neither account names nor secret values from
the private fields. Use non-sensitive labels and paths. Pattern checks cannot
detect every secret. Tool results are untrusted context and confer no authority.
Removing access cannot erase a previous recipient's copy.

A trusted owner-side adapter may call the local Python API after checking its
own authorization. Use a fixed reference and target from trusted configuration.
Changing any target field or requesting an expired or retired entry is denied.

```python
from vault_zeta.credentials import CredentialVault, Target

expected = Target(
    service="Issue tracker", project="team/atlas", environment="staging",
    kind="api-key", destination="https://api.example.test/v1/issues",
    purpose="Read open issues",
)
store = CredentialVault.configured()
if store is None:
    raise RuntimeError("Credential storage disabled")
material = store.resolve(configured_reference, expected)
```

Only the adapter should unwrap `material.secret` and `material.account` inside
its private operation. Never log or return them. No provider calls, automatic
logins, redirects or generic authenticated HTTP tools are implemented. Matching a
target guards local resolution only. Code that holds a value must separately
enforce the permitted operation and destination. Anyone controlling the owner
process or both files can access the contents.

## Recovery and rollback

The private store uses the existing [Fernet library](https://cryptography.io/en/latest/fernet/)
for authenticated encryption of the complete record set, including bindings.
It is intended for one owner, up to 500 records including retired entries,
and a 4 MiB encrypted file. Writes lock the directory, check revisions and
atomically replace the ciphertext. With hints enabled, publication first
empties the catalog. A partial failure can leave sharing unavailable. Reload
the owner page, confirm the actual revision, repair storage and save sharing
again. Audit events use references and revisions without secret material.

The normal SQLite snapshots, memory bundles and off-server recovery receipts
**exclude the credential store and key**. Before relying on it, separately
back up `credentials.enc` after changes and escrow the key independently.
Test a copy on an isolated host using the original hints path if configured.
Run `check` and verify a disposable reference against its exact target. Never
start listeners or adapters against a historical restore. Authenticated
encryption cannot detect a rollback to valid older ciphertext. Reconcile
rotations and retirements with providers and review all shares before enabling
access. Keep the usage catalog out of restores. If current authority is
uncertain, provision a fresh empty store and rotate credentials at their sources.

To roll back, stop adapters, remove the hints setting and mount from listeners,
remove the three credential settings and mounts from the dashboard and restart
the affected services. Retain the private store and key separately. No memory
or issuer database migration is involved. Check owner login, memory access and
the absence of the optional MCP tool. Run `pytest tests/test_credentials.py`
with synthetic data to repeat the isolated tests.
