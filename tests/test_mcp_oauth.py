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
    with VaultZetaStore(path):
        pass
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
        assert {"memory_save", "memory_delete", "bundle_import", "bundle_export"}.isdisjoint(tools)
        for tool in tools.values():
            assert tool["annotations"]["readOnlyHint"] is True
            assert tool["_meta"]["securitySchemes"] == [{"type": "oauth2", "scopes": ["vault:read"]}]
        response = client.post("/mcp", json={"jsonrpc": "2.0", "id": 3, "method": "tools/call", "params": {
            "name": "memory_save", "arguments": {"content": "OAuth must not write"},
        }})
        assert response.json()["result"]["isError"] is True
        assert "OAuth must not write" not in json.dumps(response.json())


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


def test_connect_rejects_unmanaged_missing_and_wrong_project(tmp_path, monkeypatch):
    resource = ISSUER + "/mcp/connect"
    public = tmp_path / "public.json"
    private = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    public.write_text(jwt.algorithms.RSAAlgorithm.to_jwk(private.public_key()))
    monkeypatch.delenv("VAULT_ZETA_CONNECT_PROJECT", raising=False)
    with pytest.raises(ValueError, match="same project"):
        OAuthResource.load(ISSUER, resource, public, write_memory_scope="project")
    monkeypatch.setenv("VAULT_ZETA_CONNECT_PROJECT", "project")
    with pytest.raises(ValueError, match="same project"):
        OAuthResource.load(ISSUER, resource, public, write_memory_scope="other")
    with pytest.raises(ValueError, match="same project"):
        OAuthResource.load(ISSUER, resource, public)
    settings = OAuthResource.load(ISSUER, resource, public, write_memory_scope="project")
    with pytest.raises(ValueError, match="managed"):
        create_server(str(tmp_path / "vault.db"), oauth=settings)


def test_connect_requires_matching_signed_consent_and_live_access(tmp_path, monkeypatch):
    from vault_zeta.access import AccessDirectory

    monkeypatch.setenv("VAULT_ZETA_ACCESS_DIR", str(tmp_path))
    monkeypatch.setenv("VAULT_ZETA_REQUIRE_APPROVAL", "1")
    monkeypatch.setenv("VAULT_ZETA_CONNECT_PROJECT", "project")
    for folder in ("agents", "oauth", "revoked", "policies", "activity"):
        (tmp_path / folder).mkdir(mode=0o700)
    private = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    public = tmp_path / "public.jwk"
    public.write_text(jwt.algorithms.RSAAlgorithm.to_jwk(private.public_key()))
    resource = ISSUER + "/mcp/connect"
    verifier = OAuthResource.load(ISSUER, resource, public, write_memory_scope="project")
    registry = AccessDirectory.configured()
    key = "oauth-" + "1" * 64
    now = int(time.time())
    choice = {"name": "new.example", "project": "project", "until": now + 90,
              "revision": "4" * 32, "actions": ["memory.read", "memory.write"]}
    inventory = tmp_path / "oauth/connections.json"

    def publish(value):
        inventory.write_text(json.dumps([{
            "key": key, "method": "OAuth", "read_vault": False, "write_scope": None,
            "scope": value["project"], "name": value["name"], "expires": value["until"],
            "connect": value,
        }]))

    def token(**fields):
        return jwt.encode({
            "iss": ISSUER, "aud": resource, "sub": "vault-owner", "iat": now,
            "exp": now + 600, "scope": "vault:read vault:write", "vz_grant": key, "vz_connect": choice,
            **fields,
        }, private, algorithm="RS256", headers={"typ": "at+jwt"})

    publish(choice)
    ctx = {}
    assert verifier.check(token(), registry, ctx) == 200
    assert ctx["vault.caller"].permits("memory_store")
    assert not ctx["vault.caller"].permits("memory_update")
    assert verifier.check(token(vz_connect=None), registry, {}) == 401
    assert verifier.check(token(scope="vault:read"), registry, {}) == 403
    assert verifier.check(token(aud=RESOURCE), registry, {}) == 401
    assert verifier.check(token(vz_grant="oauth-" + "2" * 64), registry, {}) == 401
    assert not registry.admit(key, {}, write_scope="project")
    with pytest.raises(ValueError):
        registry.approve(registry.inventory()[key], ["memory.update"], "project", now + 60)
    for alteration in (
        {"project": "other"}, {"until": now - 1}, {"actions": ["memory.delete"]},
        {"revision": "invalid"}, {"name": "unexpected"},
    ):
        changed = {**choice, **alteration}
        publish(changed)
        assert verifier.check(token(), registry, {}) == 401
        if "name" not in alteration:
            assert verifier.check(token(vz_connect=changed), registry, {}) == 401
    publish(choice)
    assert registry.revoke(key)
    assert verifier.check(token(), registry, {}) == 401
