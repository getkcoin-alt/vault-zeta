import json
import re
import secrets
import time

import jwt
import pytest
from cryptography.hazmat.primitives.asymmetric import rsa
from starlette.testclient import TestClient

from test_dashboard import LOGIN
from test_foundation import grant
from test_mcp_http_auth import rpc, running_server
from vault_zeta import VaultZetaStore
from vault_zeta.access import AccessDirectory
from vault_zeta.dashboard import create_dashboard

ORIGIN = "https://vault.example.test"
AGENTS = "/dashboard/agents"
REVOKE = AGENTS + "/revoke"
HEADERS = {"Origin": ORIGIN}
INIT = {
    "id": 1, "method": "initialize", "params": {
        "protocolVersion": "2025-06-18", "capabilities": {},
        "clientInfo": {"name": "Not the authenticated agent", "version": "1"},
    },
}


@pytest.fixture
def owner(tmp_path, monkeypatch):
    for name in ("agents", "oauth", "revoked", "activity"):
        (tmp_path / name).mkdir()
    (tmp_path / "oauth/connections.json").write_text("[]")
    monkeypatch.setenv("VAULT_ZETA_ACCESS_DIR", str(tmp_path))
    path = tmp_path / "vault.db"
    with VaultZetaStore(path):
        app = create_dashboard(path, username=LOGIN[0], password=LOGIN[1],
                               mcp_url=ORIGIN + "/mcp", mcp_token_file=tmp_path / "token")
        with TestClient(app, base_url=ORIGIN) as client:
            assert client.get(AGENTS).status_code == 401
            assert client.post(REVOKE, headers=HEADERS, json={}).status_code == 401
            client.auth = LOGIN
            yield client


def confirmation(owner, name):
    page = owner.get(AGENTS)
    assert page.status_code == 200 and page.headers["cache-control"] == "no-store"
    row = next(r for r in page.text.split("</tr>") if f"<strong>{name}</strong>" in r)
    return {"confirm": re.search('data-confirm="([a-f0-9]+)"', row)[1]}


def initialize(port, bearer):
    return rpc(port, INIT, {"Authorization": "Bearer " + bearer})[0]


def test_owner_revoke_blocks_copy_and_new_http_requests_after_restart(tmp_path, owner):
    token = secrets.token_urlsafe(40)
    (tmp_path / "token").write_text(token)
    with running_server(tmp_path, "streamable-http", token) as port:
        assert initialize(port, "wrong") == 401
        assert "No activity recorded" in owner.get(AGENTS).text
        assert initialize(port, token) == 200
        html = owner.get(AGENTS).text
        assert "No activity recorded" not in html and "Not the authenticated agent" not in html
        assert token not in html and "Full access" in html
        data = confirmation(owner, "Shared token")
        assert owner.get(REVOKE).status_code == 405
        assert owner.post(REVOKE, json=data).status_code == 403
        assert owner.post(REVOKE, headers={"Origin": "https://wrong.test"}, json=data).status_code == 403
        assert owner.post(REVOKE, headers=HEADERS, data=data).status_code == 415
        assert owner.post(REVOKE, headers=HEADERS, json={"confirm": "../not-valid"}).status_code == 400
        assert owner.post(REVOKE, headers=HEADERS, json={"confirm": "1" * 64}).status_code == 409
        assert initialize(port, token) == 200
        assert owner.post(REVOKE, headers=HEADERS, json=data).json() == {"revoked": True}
        assert owner.post(REVOKE, headers=HEADERS, json=data).status_code == 409
        assert initialize(port, token) == 401
        assert "Revoked" in owner.get(AGENTS).text
        assert owner.post("/dashboard/connect/copy", headers=HEADERS, json={"client": "token"}).status_code == 503
    with running_server(tmp_path, "streamable-http", token) as port:
        assert initialize(port, token) == 401


def test_exact_grant_rejection_with_live_signed_jwt(tmp_path, owner):
    private = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    public = tmp_path / "public.json"
    public.write_text(jwt.algorithms.RSAAlgorithm.to_jwk(private.public_key()))
    resource = ORIGIN + "/mcp/oauth"
    now = int(time.time())
    grants = [{
        "name": name, "key": "oauth-" + secrets.token_hex(32), "method": "OAuth",
        "permissions": "Read memories and missions", "scope": "Entire vault", "expires": now + 6000,
        "renew": now + 5000, "renewed": now - 50, "issued": now - 800,
    } for name in ("Claude", "ChatGPT")]
    (tmp_path / "oauth/connections.json").write_text(json.dumps(grants))

    def sign(**extra):
        return jwt.encode({
            "sub": "vault-owner", "scope": "vault:read", "aud": resource, "iss": ORIGIN,
            "exp": now + 600, "iat": now, **extra,
        }, private, algorithm="RS256", headers={"typ": "at+jwt"})

    with running_server(tmp_path, "streamable-http", None, "--oauth-issuer", ORIGIN,
                        "--oauth-resource", resource, "--oauth-public-key", str(public)) as port:
        claude, chatgpt = [sign(vz_grant=row["key"]) for row in grants]
        assert initialize(port, sign()) == 401
        assert initialize(port, sign(vz_grant="../../other")) == 401
        assert initialize(port, claude) == initialize(port, chatgpt) == 200
        page = owner.get(AGENTS).text
        assert "Renewable" in page and "Last renewed" in page and claude not in page
        assert owner.post(REVOKE, headers=HEADERS, json=confirmation(owner, "Claude")).status_code == 200
        assert initialize(port, claude) == 401
        assert initialize(port, chatgpt) == 200
        (tmp_path / "revoked").rename(tmp_path / "offline")
        assert initialize(port, chatgpt) == 401
        assert owner.get(AGENTS).status_code == 503


def test_scoped_and_named_agents_and_rotated_confirmation(tmp_path, monkeypatch, owner):
    token = secrets.token_urlsafe(40)
    monkeypatch.setenv("VAULT_ZETA_AGENT_NAME", "Codex")
    path, other, _ = grant(tmp_path, "Scrappy", ["memory.read", "mission.read"])
    with running_server(tmp_path, "streamable-http", token, "--memory-scope", "project") as port:
        assert initialize(port, token) == 200
        old = confirmation(owner, "Codex")
    with running_server(tmp_path, "streamable-http", None, "--agent-grant", str(path)) as port:
        assert initialize(port, other) == 200
        assert "mission.read" in owner.get(AGENTS).text
        assert owner.post(REVOKE, headers=HEADERS, json=confirmation(owner, "Scrappy")).status_code == 200
        assert initialize(port, other) == 401
    directory = AccessDirectory(tmp_path)
    key = directory.register(b"rotated" * 8, None, "lab", True)
    assert owner.post(REVOKE, headers=HEADERS, json=old).status_code == 409
    assert "one pinned read" in owner.get(AGENTS).text
    assert directory.admit(key)
    assert owner.post(REVOKE, headers=HEADERS, json=confirmation(owner, "Codex")).status_code == 200
    assert not directory.admit(key)


def test_expiry_unavailable_renewal_and_missing_inventory(tmp_path, owner):
    now = int(time.time())
    directory = AccessDirectory(tmp_path)
    path = tmp_path / "oauth/connections.json"
    row = {
        "key": "oauth-" + secrets.token_hex(32), "name": "ChatGPT", "method": "OAuth",
        "scope": "demo", "permissions": "Read, create, update", "expires": now + 120,
        "renew": now - 1, "renewed": None,
    }
    path.write_text(json.dumps([row]))
    assert "No renewal available" in owner.get(AGENTS).text
    assert directory.admit(row["key"])
    path.write_text("[]")
    assert not directory.admit(row["key"])
    path.write_text(json.dumps([{**row, "expires": now - 1}]))
    page = owner.get(AGENTS).text
    assert "Expired" in page and "data-confirm=" not in page
    assert not directory.admit(row["key"])
    path.unlink()
    assert owner.get(AGENTS).status_code == 503
    assert not directory.admit(row["key"])


def test_disabled_inventory_and_rotation(tmp_path, monkeypatch):
    monkeypatch.delenv("VAULT_ZETA_ACCESS_DIR", raising=False)
    with VaultZetaStore(tmp_path / "db"):
        app = create_dashboard(tmp_path / "db", username=LOGIN[0], password=LOGIN[1])
        with TestClient(app, base_url=ORIGIN) as client:
            client.auth = LOGIN
            assert "Tracking is off" in client.get(AGENTS).text
            assert client.post(REVOKE, headers=HEADERS, json={}).status_code == 503
    for name in ("agents", "oauth", "revoked", "activity"):
        (tmp_path / name).mkdir()
    original = AccessDirectory(tmp_path)
    old = original.register(secrets.token_bytes(), None, None, False)
    assert original.admit(old)
    new = AccessDirectory(tmp_path)
    fresh = new.register(secrets.token_bytes(), None, None, False)
    assert not original.admit(old)
    assert new.admit(fresh)
