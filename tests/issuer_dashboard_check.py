"""Optional integration bridge for issuer.test.mjs. Takes a disposable JWT on stdin."""

import asyncio
import json
import os
import sys
from pathlib import Path

from starlette.testclient import TestClient

from test_agent_dashboard import HEADERS, LOGIN, ORIGIN, REVOKE, confirmation, initialize
from test_agent_permissions import approve, settings
from test_foundation import client, call
from test_mcp_http_auth import running_server
from vault_zeta import VaultZetaStore, history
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
    scope = fixture["vaultScope"]
    name, token = fixture["name"], fixture["token"]
    initial = fixture["stage"] == "approve"
    logs = root / "history"
    if not logs.is_dir():
        history.initialize(logs)
    os.environ["VAULT_ZETA_HISTORY_DIR"] = str(logs)

    async def recall(port, principal):
        async with client(port, token) as session:
            identity = await call(session, "agent_identity")
            assert identity["principal"] == principal
            assert identity["actions"] == ["memory.read"]
            hits = await call(session, "memory_search", query="renewal", scope=scope)
            assert any(m["content"] == "renewal canary" for m in hits["memories"])
            assert (await session.call_tool("memory_store", {})).is_error

    with VaultZetaStore(root / "vault.db") as db:
        if initial:
            db.add_memory(kind="semantic", scope=scope, content="renewal canary")
        app = create_dashboard(
            root / "vault.db", username=LOGIN[0], password=LOGIN[1], mcp_url=ORIGIN + "/mcp",
        )
        with (
            TestClient(app, base_url=ORIGIN) as owner,
            running_server(root, "streamable-http", None, *args) as port,
        ):
            owner.auth = LOGIN
            if initial:
                assert initialize(port, token) == 403
                assert approve(owner, name, ["memory.read"], scope).status_code == 200
            config = settings(owner, name)
            assert config["actions"] == ["memory.read"]
            asyncio.run(recall(port, config["principal"]))
            if initial:
                return
            assert "OAuth renewal observed" in owner.get("/dashboard/agents").text
            data = confirmation(owner, name)
            assert owner.post(REVOKE, headers=HEADERS, json=data).status_code == 200
            assert initialize(port, fixture["token"]) == 401


if __name__ == "__main__":
    main()
