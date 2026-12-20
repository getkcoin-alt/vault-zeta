"""Optional integration bridge for issuer.test.mjs. Takes a disposable JWT on stdin."""

import json
import os
import sys
from pathlib import Path

from starlette.testclient import TestClient

from test_agent_dashboard import HEADERS, LOGIN, ORIGIN, REVOKE, confirmation, initialize
from test_mcp_http_auth import running_server
from vault_zeta import VaultZetaStore
from vault_zeta.dashboard import create_dashboard


def main():
    fixture = json.load(sys.stdin)
    root = Path(os.environ["VAULT_ZETA_ACCESS_DIR"])
    public = root / "public.jwk"
    public.write_text(json.dumps(fixture["publicKey"]))
    args = [
        "--oauth-issuer", ORIGIN,
        "--oauth-resource", fixture["resource"],
        "--oauth-public-key", str(public),
    ]
    if "oauth-write" in fixture["resource"]:
        args.extend(["--oauth-write-memory-scope", fixture["vaultScope"]])
    with VaultZetaStore(root / "vault.db"):
        app = create_dashboard(
            root / "vault.db", username=LOGIN[0], password=LOGIN[1], mcp_url=ORIGIN + "/mcp",
        )
        with (
            TestClient(app, base_url=ORIGIN) as owner,
            running_server(root, "streamable-http", None, *args) as port,
        ):
            owner.auth = LOGIN
            assert initialize(port, fixture["token"]) == 200
            data = confirmation(owner, fixture["name"])
            assert owner.post(REVOKE, headers=HEADERS, json=data).status_code == 200
            assert initialize(port, fixture["token"]) == 401


if __name__ == "__main__":
    main()
