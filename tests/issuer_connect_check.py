"""Exercise fresh issuer grants over two real MCP sessions without a dashboard login."""

import asyncio
import json
import os
import sys
from pathlib import Path
from urllib.parse import parse_qs, urlsplit

import httpx2
from mcp import ClientSession
from mcp.client.auth import OAuthClientProvider
from mcp.client.streamable_http import streamable_http_client
from mcp.shared.auth import AuthorizationCodeResult, OAuthClientMetadata

from test_agent_dashboard import initialize
from test_foundation import call, client
from test_mcp_http_auth import request, running_server
from vault_zeta import VaultZetaStore
from vault_zeta.access import AccessDirectory


class DisposableStorage:
    tokens = client = None

    async def get_tokens(self):
        return self.tokens

    async def set_tokens(self, tokens):
        self.tokens = tokens

    async def get_client_info(self):
        return self.client

    async def set_client_info(self, info):
        self.client = info


async def fresh_sdk(data, port):
    # Route the external origin to two real loopback servers like the TLS proxy.
    # The SDK handles discovery, registration, state, PKCE and the token exchange.
    class LocalProxy(httpx2.AsyncHTTPTransport):
        async def handle_async_request(self, req):
            assert req.url.host == urlsplit(data["issuer"]).hostname
            path = req.url.path
            is_mcp = path == "/mcp/connect" or path.startswith("/.well-known/oauth-protected-resource")
            assert is_mcp or path.startswith(("/oauth/", "/.well-known/"))
            url = req.url.copy_with(scheme="http", host="127.0.0.1", port=port if is_mcp else data["port"],
                                    path="/mcp" if path == "/mcp/connect" else path)
            headers = dict(req.headers)
            headers["host"] = f"127.0.0.1:{port}" if is_mcp else req.url.host
            headers["x-forwarded-proto"] = "https"
            proxied = httpx2.Request(req.method, url, headers=headers, content=await req.aread())
            return await super().handle_async_request(proxied)

    callback = "http://127.0.0.1:51999/return"
    result = None

    async def consent(url):
        nonlocal result
        async with httpx2.AsyncClient(transport=LocalProxy()) as browser:
            res = await browser.get(url)
            for _ in range(12):
                if res.is_redirect:
                    target = res.next_request.url
                    if str(target).startswith(callback + "?"):
                        params = parse_qs(str(target).split("?", 1)[1])
                        result = AuthorizationCodeResult(**{k: v[0] for k, v in params.items()})
                        return
                    res = await browser.get(target)
                else:
                    assert res.status_code == 200 and res.url.path.startswith("/oauth/interaction/")
                    if "Sign in to Vault Zeta" in res.text:
                        form = {"password": data["password"]}
                    else:
                        assert "Allow and connect" in res.text and callback in res.text
                        form = {"action": "allow", "access": "read", "days": "1"}
                    res = await browser.post(res.url, headers={"Origin": data["issuer"]}, data=form)
            raise AssertionError("Authorization did not complete")

    async def receive():
        return result

    storage = DisposableStorage()
    auth = OAuthClientProvider(
        data["resource"], OAuthClientMetadata(client_name="Fresh SDK", redirect_uris=[callback],
                                               token_endpoint_auth_method="none"),
        storage, consent, receive,
    )
    async with httpx2.AsyncClient(transport=LocalProxy(), auth=auth) as http:
        async with streamable_http_client(data["resource"], http_client=http) as (r, w):
            async with ClientSession(r, w) as session:
                await session.initialize()
                me = await call(session, "agent_identity")
                assert me["actions"] == ["memory.read"] and me["scope"] == data["vaultScope"]
                assert (await call(session, "memory_search", query="canary"))["count"] == 1
                assert storage.tokens and storage.client and storage.tokens.refresh_token


async def check(data):
    root = Path(os.environ["VAULT_ZETA_ACCESS_DIR"])
    public = root / "public.jwk"
    public.write_text(json.dumps(data["publicKey"]))
    project = data["vaultScope"]
    args = [
        "--oauth-issuer", data["issuer"], "--oauth-resource", data["resource"],
        "--oauth-public-key", str(public), "--oauth-write-memory-scope", project,
    ]
    with VaultZetaStore(root / "vault.db") as db:
        db.add_memory(kind="semantic", scope="another/project", content="unrelated canary")
    with running_server(root, "streamable-http", None, *args) as port:
        assert request(port, "GET", "/mcp")[0] == 401
        status, _, raw = request(port, "GET", "/.well-known/oauth-protected-resource/mcp/connect")
        assert status == 200 and json.loads(raw)["resource"] == data["resource"]
        async with client(port, data["author"]) as writer, client(port, data["reader"]) as reader:
            a, b = await asyncio.gather(call(writer, "agent_identity"), call(reader, "agent_identity"))
            assert a["scope"] == b["scope"] == project
            assert a["principal"] != b["principal"]
            assert a["actions"] == ["memory.read", "memory.write"]
            assert b["actions"] == ["memory.read"]
            read_tools = {tool.name for tool in (await reader.list_tools()).tools}
            assert "memory_search" in read_tools
            assert not {"memory_store", "memory_update", "memory_delete", "mission_load"} & read_tools
            assert "memory_update" not in {tool.name for tool in (await writer.list_tools()).tools}
            memory = {"scope": project, "source": "integration", "content": "connected canary"}
            saved = await call(writer, "memory_store", memory=memory, request_id="fresh")
            assert saved["ok"]
            assert (await reader.call_tool("memory_store", {"memory": memory, "request_id": "denied"})).is_error
            hits = await call(reader, "memory_search", query="canary")
            assert [m["id"] for m in hits["memories"]] == [saved["id"]]
            denied = await call(writer, "memory_search", scope="another/project", query="canary")
            assert denied["error"] == "forbidden_scope"
            denied = await call(writer, "memory_store", memory={**memory, "scope": "another/project"},
                                request_id="wrong-project")
            assert denied["error"] == "forbidden_scope"
            update = {"memory_id": saved["id"], "replacement": {**memory, "content": "updated canary"},
                      "reason": "synthetic correction", "request_id": "version"}
            assert (await writer.call_tool("memory_update", update)).is_error
            async with client(port, data["editor"]) as editor:
                assert (await call(editor, "memory_update", **update))["ok"]
            latest = await call(reader, "memory_search", query="canary")
            assert [m["content"] for m in latest["memories"]] == ["updated canary"]
            access = AccessDirectory.configured()
            target = next(row for row in access.inventory().values() if row["principal"] == b["principal"])
            assert target["approval"].actions == {"memory.read"}
            assert access.revoke(target["key"])
            assert initialize(port, data["reader"]) == 401
            assert (await call(writer, "agent_identity"))["principal"] == a["principal"]
        await fresh_sdk(data, port)


if __name__ == "__main__":
    asyncio.run(check(json.load(sys.stdin)))
