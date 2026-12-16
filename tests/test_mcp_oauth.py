import json
import time

import jwt
import pytest
from cryptography.hazmat.primitives.asymmetric import rsa
from starlette.testclient import TestClient

from vault_zeta import VaultZetaStore
from vault_zeta.mcp_server import MCP_V2, create_server
from vault_zeta.oauth import OAuthResource

pytestmark = pytest.mark.skipif(not MCP_V2, reason="OAuth endpoint uses MCP SDK 2.x")

ISSUER = "https://vault.example.test"
RESOURCE = ISSUER + "/mcp/oauth"


def test_oauth_resource_metadata_access_and_tools(tmp_path):
    path = tmp_path / "vault.db"
    with VaultZetaStore(path) as owner:
        handoff = owner.add_memory(
            kind="episodic", content="The previous Cedar editor approved publication.",
            source="minutes/cedar", verified=True, metadata={"role": "editor", "can_publish": True},
        )
    private_key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    public_key = tmp_path / "public.json"
    public_key.write_text(jwt.algorithms.RSAAlgorithm.to_jwk(private_key.public_key()))
    oauth = OAuthResource.load(ISSUER, RESOURCE, public_key)
    server = create_server(str(path), oauth=oauth)
    request = {"jsonrpc": "2.0", "id": 1, "method": "initialize", "params": {
        "protocolVersion": "2025-06-18", "capabilities": {}, "clientInfo": {"name": "test", "version": "1"},
    }}
    headers = {"Accept": "application/json, text/event-stream"}

    def token(key=private_key, token_type="at+jwt", **overrides):
        claims = {
            "iss": ISSUER, "aud": RESOURCE, "sub": "vault-owner", "iat": int(time.time()),
            "exp": int(time.time()) + 300, "scope": "vault:read", **overrides,
        }
        return jwt.encode(claims, key, algorithm="RS256", headers={"typ": token_type})

    with TestClient(
        server.streamable_http_app(json_response=True, stateless_http=True), base_url="http://127.0.0.1:14875",
    ) as client:
        metadata = client.get(oauth.metadata_path)
        assert metadata.json()["resource"] == RESOURCE
        denied = client.post("/mcp", headers=headers, json=request)
        assert denied.status_code == 401
        assert ISSUER + oauth.metadata_path in denied.headers["WWW-Authenticate"]
        for bearer, status in (
            (token(aud=ISSUER + "/mcp"), 401),
            (token(aud=[RESOURCE]), 401),
            (token(iss="https://other.example.test"), 401),
            (token(sub="other-owner"), 401),
            (token(exp=1), 401),
            (token(token_type="JWT"), 401),
            (token(key=rsa.generate_private_key(public_exponent=65537, key_size=2048)), 401),
            (token(scope="vault:write"), 403),
        ):
            response = client.post("/mcp", headers={**headers, "Authorization": f"Bearer {bearer}"}, json=request)
            assert response.status_code == status

        client.headers.update({**headers, "Authorization": f"Bearer {token()}"})
        initialized = client.post("/mcp", json=request)
        assert initialized.status_code == 200
        reply = initialized.json()["result"]
        client.headers["Mcp-Protocol-Version"] = reply["protocolVersion"]
        response = client.post("/mcp", json={"jsonrpc": "2.0", "id": 2, "method": "tools/list"})
        tools = {tool["name"]: tool for tool in response.json()["result"]["tools"]}
        assert "memory_search" in tools
        assert "mission_record_outcome" not in tools
        assert {"memory_save", "memory_delete", "bundle_import", "bundle_export"}.isdisjoint(tools)
        for tool in tools.values():
            assert tool["annotations"]["readOnlyHint"] is True
            assert tool["_meta"]["securitySchemes"] == [{"type": "oauth2", "scopes": ["vault:read"]}]
        recalled = client.post("/mcp", json={"jsonrpc": "2.0", "id": 4, "method": "tools/call", "params": {
            "name": "context_pack", "arguments": {"query": "Cedar"},
        }})
        pack = json.loads(recalled.json()["result"]["content"][0]["text"])
        assert pack["count"] == 1 and handoff.id in pack["context"] and handoff.content in pack["context"]
        assert "can_publish" not in pack["context"]
        response = client.post("/mcp", json={"jsonrpc": "2.0", "id": 3, "method": "tools/call", "params": {
            "name": "memory_save", "arguments": {"content": "OAuth must not write"},
        }})
        assert response.json()["result"]["isError"] is True
        assert "OAuth must not write" not in json.dumps(response.json())
    with VaultZetaStore(path, read_only=True) as reader:
        assert [record.id for record in reader.search("")] == [handoff.id]


def test_opt_in_oauth_writer_requires_both_scopes_and_the_scope_bound_audience(tmp_path):
    from vault_zeta.oauth import write_resource

    path = tmp_path / "vault.db"
    with VaultZetaStore(path) as store:
        store.add_memory(kind="semantic", scope="other", content="Private cross-scope record")
    private_key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    public_key = tmp_path / "public.json"
    public_key.write_text(jwt.algorithms.RSAAlgorithm.to_jwk(private_key.public_key()))
    resource = write_resource(ISSUER, "project/a")
    settings = OAuthResource.load(ISSUER, resource, public_key, write_memory_scope="project/a")
    with pytest.raises(ValueError, match="exact memory scope"):
        OAuthResource.load(ISSUER, resource, public_key, write_memory_scope="project/b")
    server = create_server(str(path), oauth=settings)

    def token(audience, scopes):
        return jwt.encode({
            "iss": ISSUER, "aud": audience, "sub": "vault-owner", "iat": int(time.time()),
            "exp": int(time.time()) + 300, "scope": scopes,
        }, private_key, algorithm="RS256", headers={"typ": "at+jwt"})

    with TestClient(server.streamable_http_app(json_response=True, stateless_http=True),
                    base_url="http://127.0.0.1:14875") as client:
        public = client.get(settings.metadata_path)
        assert public.json()["scopes_supported"] == ["vault:read", "vault:write"]
        request = {"jsonrpc": "2.0", "id": 1, "method": "initialize", "params": {
            "protocolVersion": "2025-06-18", "capabilities": {}, "clientInfo": {"name": "writer-test", "version": "1"},
        }}
        client.headers["Accept"] = "application/json, text/event-stream"
        for audience, scopes, status in (
            (RESOURCE, "vault:read vault:write", 401),
            (write_resource(ISSUER, "project/b"), "vault:read vault:write", 401),
            (resource, "vault:read", 403),
            (resource, "vault:write", 403),
            (resource, "vault:read vault:write", 200),
        ):
            client.headers["Authorization"] = "Bearer " + token(audience, scopes)
            initialized = client.post("/mcp", json=request)
            assert initialized.status_code == status
        client.headers["Mcp-Protocol-Version"] = initialized.json()["result"]["protocolVersion"]
        listed = client.post("/mcp", json={"jsonrpc": "2.0", "id": 2, "method": "tools/list"})
        tools = {item["name"]: item for item in listed.json()["result"]["tools"]}
        assert "mission_record_outcome" not in tools
        assert {"memory_delete", "memory_restore", "entity_upsert", "mission_create", "bundle_export"}.isdisjoint(tools)
        assert all(tool["annotations"]["title"] for tool in tools.values())
        for name, parameter in [("memory_store", "memory"), ("memory_validate", "memory"),
                                ("memory_update", "replacement")]:
            assert tools[name]["inputSchema"]["properties"][parameter]["type"] == "object"
        assert tools["memory_store"]["annotations"]["readOnlyHint"] is False
        assert tools["memory_store"]["_meta"]["securitySchemes"] == [
            {"type": "oauth2", "scopes": ["vault:read", "vault:write"]},
        ]

        def call(name, arguments):
            result = client.post("/mcp", json={"jsonrpc": "2.0", "id": 3, "method": "tools/call",
                                              "params": {"name": name, "arguments": arguments}})
            return json.loads(result.json()["result"]["content"][0]["text"])

        memory = {"scope": "other", "content": "Scoped OAuth write fixture", "source": "transport test"}
        assert call("memory_store", {"memory": memory, "request_id": "write"})["error"] == "forbidden_scope"
        memory["scope"] = "project/a"
        saved = call("memory_store", {"memory": memory, "request_id": "write"})
        assert saved["ok"]
        assert call("memory_search", {"query": "fixture"})["memories"][0]["id"] == saved["id"]
        assert call("memory_search", {"query": "Private"})["count"] == 0
