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
