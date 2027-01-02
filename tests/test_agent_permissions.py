"""Owner-issued, project-limited access over real Streamable HTTP connections."""

import asyncio
import html
import json
import re
import secrets
import time

import jwt
import pytest
from cryptography.hazmat.primitives.asymmetric import rsa

from test_agent_dashboard import AGENTS, HEADERS, ORIGIN, REVOKE, confirmation, initialize, owner  # noqa: F401
from test_foundation import call, client, grant
from test_mcp_http_auth import running_server
from vault_zeta import VaultZetaStore
from vault_zeta.access import AccessDirectory
from vault_zeta.mcp_server import create_server
from vault_zeta.oauth import write_resource

EDIT = AGENTS + "/permissions"


@pytest.fixture
def managed(tmp_path, monkeypatch, request):
    (tmp_path / "policies").mkdir(mode=0o750)
    monkeypatch.setenv("VAULT_ZETA_REQUIRE_APPROVAL", "1")
    return request.getfixturevalue("owner")


def settings(dashboard, name):
    page = dashboard.get(AGENTS)
    assert page.status_code == 200
    row = next(r for r in page.text.split("</tr>") if f"<strong>{name}</strong>" in r)
    return json.loads(html.unescape(re.search('data-policy="([^"]+)"', row)[1]))


def approve(dashboard, name, actions, project="project", **overrides):
    config = settings(dashboard, name)
    data = {
        "confirm": config["confirm"],
        "actions": actions,
        "project": project,
        "until": int(time.time()) + 900,
        **overrides,
    }
    return dashboard.post(EDIT, json=data, headers=HEADERS)


@pytest.mark.asyncio
async def test_live_owner_permissions(tmp_path, managed):
    actions = ["memory.read", "memory.write", "memory.update", "memory.delete"]
    path, token, _ = grant(tmp_path, "Scrappy", actions)
    with running_server(tmp_path, "streamable-http", None, "--agent-grant", str(path)) as port:
        assert initialize(port, token) == 401
        base = settings(managed, "Scrappy")
        assert base["actions"] == [] and base["principal"] == "agent/Scrappy"
        assert managed.post(EDIT, json={}).status_code == 403
        assert approve(managed, "Scrappy", ["mission.read"]).status_code == 400
        assert approve(managed, "Scrappy", ["execute"]).status_code == 400
        assert approve(managed, "Scrappy", actions, "private").status_code == 400
        assert approve(managed, "Scrappy", actions, until=base["expires"] + 1).status_code == 400
        assert approve(managed, "Scrappy", actions, until=0).status_code == 400
        assert (
            approve(
                managed, "Scrappy", actions, confirm=confirmation(managed, "Scrappy")["confirm"]
            ).status_code
            == 409
        )
        assert approve(managed, "Scrappy", ["memory.write"]).status_code == 200
        assert approve(managed, "Scrappy", actions, confirm=base["confirm"]).status_code == 409
        assert initialize(port, token) == 200
        async with client(port, token) as session:
            identity = await call(session, "agent_identity")
            assert identity["principal"] == "agent/Scrappy"
            assert identity["actions"] == ["memory.write"]
            mem = {"content": "Scoped insight", "scope": "project", "source": "fixture"}
            saved = await call(session, "memory_store", memory=mem, request_id="one")
            assert saved["ok"]
            get = {"scope": "project", "memory_id": saved["id"]}
            assert (await session.call_tool("memory_get", get)).is_error
            assert approve(managed, "Scrappy", ["memory.read"]).status_code == 200
            tools = {tool.name for tool in (await session.list_tools()).tools}
            assert "memory_get" in tools and "memory_store" not in tools
            assert (await session.call_tool("memory_store", {"memory": mem, "request_id": "one"})).is_error
            assert (await call(session, "memory_get", **get))["provenance"]["principal"] == "agent/Scrappy"
            edit = {
                "memory_id": saved["id"],
                "replacement": {**mem, "content": "Revised"},
                "reason": "new evidence",
                "request_id": "v2",
            }
            assert (await session.call_tool("memory_update", edit)).is_error
            assert approve(managed, "Scrappy", ["memory.update"]).status_code == 200
            revised = await call(session, "memory_update", **edit)
            delete = {"memory_id": revised["id"], "scope": "project", "request_id": "retire"}
            assert (await session.call_tool("memory_delete", delete)).is_error
            assert approve(managed, "Scrappy", ["memory.delete"]).status_code == 200
            assert (await call(session, "memory_delete", **delete))["deleted"]
            assert (await session.call_tool("memory_restore", delete)).is_error
        assert managed.post(REVOKE, headers=HEADERS, json=confirmation(managed, "Scrappy")).status_code == 200
        assert initialize(port, token) == 401


def signed_fixture(root, names, project):
    private = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    public = root / "public.jwk"
    public.write_text(jwt.algorithms.RSAAlgorithm.to_jwk(private.public_key()))
    resource = write_resource(ORIGIN, project) if project else ORIGIN + "/mcp/oauth"
    now = int(time.time())
    rows = [
        {
            "name": name,
            "method": "OAuth",
            "scope": project or "Entire vault",
            "permissions": "Display text only",
            "read_vault": not project,
            "write_scope": project,
            "issued": now - 800,
            "expires": now + 4000,
            "renewed": now - 10,
            "renew": now + 3500,
            "key": "oauth-" + secrets.token_hex(32),
        }
        for name in names
    ]
    (root / "oauth/connections.json").write_text(json.dumps(rows))
    args = ["--oauth-issuer", ORIGIN, "--oauth-resource", resource, "--oauth-public-key", str(public)]
    if project:
        args += ["--oauth-write-memory-scope", project]

    def sign(index, **overrides):
        return jwt.encode(
            {
                "sub": "vault-owner",
                "iss": ORIGIN,
                "aud": resource,
                "exp": now + 600,
                "iat": now,
                "scope": "vault:read vault:write" if project else "vault:read",
                "vz_grant": rows[index]["key"],
                "jti": secrets.token_hex(12),
                **overrides,
            },
            private,
            algorithm="RS256",
            headers={"typ": "at+jwt"},
        )

    return args, sign


@pytest.mark.asyncio
async def test_oauth_attribution_survives_rotation_and_separates_receipts(tmp_path, managed):
    args, sign = signed_fixture(tmp_path, ["ChatGPT", "Claude"], "project")
    with running_server(tmp_path, "streamable-http", None, *args) as port:
        assert initialize(port, sign(0)) == 403
        assert approve(managed, "ChatGPT", ["memory.delete"]).status_code == 400
        for name in ("ChatGPT", "Claude"):
            assert approve(managed, name, ["memory.read", "memory.write"]).status_code == 200
        assert initialize(port, sign(0, exp=int(time.time()) - 1)) == 401
        assert initialize(port, sign(0, scope="vault:read")) == 403

        async def save(index):
            async with client(port, sign(index)) as session:
                info = await call(session, "agent_identity")
                memory = {
                    "scope": "project",
                    "source": "fixture",
                    "source_session": "owner",
                    "content": f"Decision from agent {index}",
                }
                saved = await call(session, "memory_store", memory=memory, request_id="same-id")
                record = await call(session, "memory_get", memory_id=saved["id"], scope="project")
                assert record["provenance"]["principal"] == info["principal"]
                assert info["principal"].startswith("oauth/")
                assert (
                    await call(
                        session, "memory_store", memory={**memory, "scope": "other"}, request_id="escape"
                    )
                )["error"] == "forbidden_scope"
                assert (await session.call_tool("memory_update", {})).is_error
                return info["principal"], saved

        a, b = await asyncio.gather(save(0), save(1))
        assert a[0] != b[0] and a[1]["id"] != b[1]["id"]
        assert a[0] == settings(managed, "ChatGPT")["principal"]
        renewed = await save(0)
        assert renewed[0] == a[0] and renewed[1]["replayed"] and renewed[1]["id"] == a[1]["id"]
        assert managed.post(REVOKE, headers=HEADERS, json=confirmation(managed, "Claude")).status_code == 200
        assert initialize(port, sign(1)) == 401 and initialize(port, sign(0)) == 200


@pytest.mark.asyncio
async def test_reader_project_excludes_other_paths(tmp_path, managed):
    args, sign = signed_fixture(tmp_path, ["ChatGPT"], None)
    with VaultZetaStore(tmp_path / "vault.db") as db:
        for scope in ("project", "private"):
            db.add_memory(content=f"Canary in {scope}", scope=scope, kind="semantic")
    with running_server(tmp_path, "streamable-http", None, *args) as port:
        assert approve(managed, "ChatGPT", ["memory.write"]).status_code == 400
        assert approve(managed, "ChatGPT", ["mission.read"]).status_code == 400
        assert approve(managed, "ChatGPT", ["memory.read"]).status_code == 200
        async with client(port, sign(0)) as session:
            assert (await call(session, "agent_identity"))["scope"] == "project"
            for name in ("memory_lineage", "mission_load", "task_list", "entity_get_memories", "event_list"):
                assert (await session.call_tool(name, {})).is_error
            assert (await call(session, "memory_search", query="Canary"))["count"] == 1
            assert "private" not in str(await call(session, "context_pack", query="Canary"))
            assert "memories" not in await call(session, "memory_list", scope="private")


def test_config_and_shared_credential_fail_closed(tmp_path, managed, monkeypatch):
    with pytest.raises(ValueError, match="scoped credentials"):
        create_server(str(tmp_path / "vault.db"), http_token=secrets.token_urlsafe(40))
    (tmp_path / "token").write_text(secrets.token_urlsafe(40))
    assert (
        managed.post("/dashboard/connect/copy", headers=HEADERS, json={"client": "token"}).status_code == 503
    )
    monkeypatch.delenv("VAULT_ZETA_REQUIRE_APPROVAL")
    with pytest.raises(ValueError, match="policies directory"):
        AccessDirectory.configured()


@pytest.mark.asyncio
async def test_mission_permission_cannot_supply_memory_authority(tmp_path, managed):
    actions = ["mission.read", "mission.checkpoint", "memory.read"]
    path, token, _ = grant(tmp_path, "Author", actions)
    with VaultZetaStore(tmp_path / "vault.db") as store:
        source = store.add_memory(
            content="Verified evidence",
            scope="project",
            kind="semantic",
            source="report",
            source_fingerprint="digest",
            verified=True,
        )
        store.save_mission("one", status="planned", snapshot={"objective": "validate"})
    with running_server(tmp_path, "streamable-http", None, "--agent-grant", str(path)) as port:
        assert approve(managed, "Author", actions).status_code == 200
        async with client(port, token) as session:
            checkpoint = {
                "mission_id": "one",
                "expected_revision": 1,
                "progress": {},
                "decisions": [],
                "handoff": {"verified_memory_ids": [source.id]},
            }
            result = await call(session, "mission_checkpoint", **checkpoint, request_id="save")
            assert result["revision"] == 2
            assert (await call(session, "mission_resume", mission_id="one"))["verified_memories"][0][
                "id"
            ] == source.id
            assert approve(managed, "Author", ["mission.read"]).status_code == 200
            restricted = await call(session, "mission_resume", mission_id="one")
            assert restricted["verified_memories"] == []
            assert "Verified evidence" not in str(restricted)
            assert (await call(session, "mission_resume", mission_id="other"))["error"] == "forbidden_mission"
            assert (
                await session.call_tool("mission_checkpoint", {**checkpoint, "request_id": "save"})
            ).is_error


def test_approval_is_bound_fail_closed_and_recoverable(tmp_path, managed, monkeypatch):
    monkeypatch.setenv("VAULT_ZETA_AGENT_NAME", "Codex")
    token = secrets.token_urlsafe(40)
    args = ("streamable-http", token, "--memory-scope", "project")
    with running_server(tmp_path, *args) as port:
        assert approve(managed, "Codex", ["memory.read"]).status_code == 200
        assert initialize(port, token) == 200
        file = next((tmp_path / "policies").iterdir())
        saved = file.read_bytes()
        assert token.encode() not in saved
        monkeypatch.setenv("VAULT_ZETA_AGENT_NAME", "Scrappy")
        with pytest.raises(ValueError, match="different credential"):
            AccessDirectory.configured().register(token.encode(), None, "project", None)
        monkeypatch.setenv("VAULT_ZETA_AGENT_NAME", "Codex")
        file.unlink()
        assert initialize(port, token) == 401
        for invalid in (
            {"until": int(time.time()) - 1},
            {"project": "elsewhere"},
            {"actions": ["memory.delete"]},
            {"binding": "0" * 64},
        ):
            file.write_text(json.dumps({**json.loads(saved), **invalid}))
            assert initialize(port, token) == 401
        file.write_bytes(saved)
        assert initialize(port, token) == 200
    with running_server(tmp_path, *args) as port:
        assert initialize(port, token) == 200
        file.write_bytes(b"{")
        assert initialize(port, token) == 401
        assert "settings unavailable" in managed.get(AGENTS).text
        assert managed.post(REVOKE, headers=HEADERS, json=confirmation(managed, "Codex")).status_code == 200
        file.write_bytes(saved)
        assert initialize(port, token) == 401


@pytest.mark.asyncio
async def test_dedicated_tokens_keep_identity_on_rotation_without_reusing_approval(
    tmp_path, managed, monkeypatch
):
    for name in ("Codex", "Scrappy", "Codex"):
        monkeypatch.setenv("VAULT_ZETA_AGENT_NAME", name)
        token = secrets.token_urlsafe(40)
        with running_server(tmp_path, "streamable-http", token, "--memory-scope", "project") as port:
            assert initialize(port, token) == 401
            assert approve(managed, name, ["memory.write", "memory.read"]).status_code == 200
            async with client(port, token) as session:
                info = await call(session, "agent_identity")
                assert info["principal"] == "agent/" + name
                assert "memory_update" not in (await call(session, "vault_capabilities"))["tools"]
                memory = {"scope": "project", "content": "Contribution from " + name, "source": "fixture"}
                result = await call(session, "memory_store", memory=memory, request_id="one")
                assert result["ok"]
                record = await call(session, "memory_get", memory_id=result["id"], scope="project")
                assert record["provenance"]["principal"] == info["principal"]
    assert result["replayed"]


@pytest.mark.asyncio
async def test_out_of_project_pin_requires_separate_approval(tmp_path, managed, monkeypatch):
    from vault_zeta.mcp_server import read_pin_digest

    monkeypatch.setenv("VAULT_ZETA_AGENT_NAME", "Scrappy")
    token = secrets.token_urlsafe(40)
    with VaultZetaStore(tmp_path / "vault.db") as db:
        record = db.add_memory(
            kind="entity",
            content="One pinned entry",
            source="git",
            scope="shared",
            fact_key="PROFILE-1",
            source_fingerprint="version-1",
        )
    args = ("--memory-scope", "project", "--read-pin", record.id, read_pin_digest(record))
    with running_server(tmp_path, "streamable-http", token, *args) as port:
        assert approve(managed, "Scrappy", ["memory.pin"]).status_code == 400
        assert approve(managed, "Scrappy", ["memory.read"]).status_code == 200
        async with client(port, token) as session:
            query = {"scope": "shared", "query": "PROFILE-1"}
            assert (await call(session, "memory_search", **query))["error"] == "forbidden_scope"
            assert approve(managed, "Scrappy", ["memory.read", "memory.pin"]).status_code == 200
            assert (await call(session, "memory_search", **query))["memories"][0]["id"] == record.id
            assert (await call(session, "memory_list", scope="shared"))["error"] == "forbidden_scope"
            assert approve(managed, "Scrappy", ["memory.read"]).status_code == 200
            assert (await call(session, "memory_search", **query))["error"] == "forbidden_scope"


def test_app_initiated_consent_is_visible_and_revocable(tmp_path, managed, monkeypatch):
    managed.app.state.mcp_oauth_url = ORIGIN + "/mcp/oauth"
    monkeypatch.delenv("VAULT_ZETA_CONNECT_PROJECT", raising=False)
    assert "/mcp/connect" not in managed.get("/dashboard/connect").text
    monkeypatch.setenv("VAULT_ZETA_CONNECT_PROJECT", "project")
    guide = managed.get("/dashboard/connect").text
    assert "Copy setup prompt" in guide and ORIGIN + "/mcp/connect" in guide
    key = "oauth-" + secrets.token_hex(32)
    now = int(time.time())
    decision = {"project": "project", "actions": ["memory.read"], "until": now + 3600,
                "revision": secrets.token_hex(16), "name": "fresh.example"}
    row = {
        "key": key, "name": decision["name"], "method": "OAuth", "issued": now,
        "read_vault": False, "write_scope": None, "scope": "project", "permissions": "memory.read",
        "expires": decision["until"], "connect": decision,
    }
    (tmp_path / "oauth/connections.json").write_text(json.dumps([row]))
    page = managed.get(AGENTS).text
    assert "Approved at sign-in" in page and "memory.read" in page and "data-policy=" not in page
    assert managed.post(REVOKE, headers=HEADERS, json=confirmation(managed, row["name"])).status_code == 200
    assert (tmp_path / "revoked" / key).exists()
