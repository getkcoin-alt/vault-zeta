import http.client
import json
import os
import re
import secrets
import subprocess
import sys
import time
from contextlib import contextmanager

import pytest


def server_command(transport):
    return [
        sys.executable,
        "-m",
        "vault_zeta.mcp_server",
        "--transport",
        transport,
        "--host",
        "127.0.0.1",
        "--port",
        "0",
    ]


@contextmanager
def running_server(tmp_path, transport, token, *args, with_pid=False):
    env = {**os.environ, "VAULT_ZETA_DB": str(tmp_path / "vault.db")}
    env.pop("VAULT_ZETA_AGENT_GRANT", None)
    if token is None:
        env.pop("VAULT_ZETA_HTTP_TOKEN", None)
    else:
        env["VAULT_ZETA_HTTP_TOKEN"] = token
    log_path = tmp_path / "server.log"
    with (
        log_path.open("wb") as log,
        subprocess.Popen(
            [*server_command(transport), *args],
            env=env,
            stdout=log,
            stderr=subprocess.STDOUT,
        ) as process,
    ):
        try:
            deadline = time.monotonic() + 10
            while time.monotonic() < deadline and process.poll() is None:
                running = re.search(rb"Uvicorn running on http://127\.0\.0\.1:(\d+)", log_path.read_bytes())
                if running:
                    yield (int(running[1]), process.pid) if with_pid else int(running[1])
                    return
                time.sleep(0.05)
            pytest.fail(f"MCP server did not start:\n{log_path.read_text()}")
        finally:
            if process.poll() is None:
                process.terminate()
                try:
                    process.wait(timeout=5)
                except subprocess.TimeoutExpired:
                    process.kill()
                    process.wait(timeout=5)


def request(port, method, path, *, headers=None, body=None, read_body=True):
    connection = http.client.HTTPConnection("127.0.0.1", port, timeout=5)
    try:
        connection.request(method, path, body=body, headers=headers or {})
        response = connection.getresponse()
        return response.status, response.headers, response.read() if read_body else b""
    finally:
        connection.close()


def rpc(port, message, headers=None):
    return request(
        port,
        "POST",
        "/mcp",
        headers={
            "Content-Type": "application/json",
            "Accept": "application/json, text/event-stream",
            **(headers or {}),
        },
        body=json.dumps({"jsonrpc": "2.0", **message}),
    )


def rpc_result(response):
    status, headers, body = response
    assert status == 200, body
    if headers.get_content_type() == "text/event-stream":
        body = next(line[6:] for line in body.splitlines() if line.startswith(b"data: "))
    return json.loads(body)["result"]


def assert_auth_required(response):
    status, headers, _ = response
    assert status == 401
    assert headers["WWW-Authenticate"].startswith("Bearer ")


def test_streamable_http_authenticates_each_request(tmp_path):
    token = secrets.token_urlsafe(32)
    authorization = {"Authorization": f"Bearer {token}"}
    initialize = {
        "id": 1,
        "method": "initialize",
        "params": {
            "protocolVersion": "2025-06-18",
            "capabilities": {},
            "clientInfo": {"name": "auth-acceptance-test", "version": "1"},
        },
    }
    with running_server(tmp_path, "streamable-http", token) as port:
        assert_auth_required(rpc(port, initialize))
        assert_auth_required(rpc(port, initialize, {"Authorization": f"Basic {token}"}))
        assert_auth_required(rpc(port, initialize, {"Authorization": f"Bearer {secrets.token_urlsafe(32)}"}))

        initialized = rpc(port, initialize, authorization)
        protocol_version = rpc_result(initialized)["protocolVersion"]
        session = {
            "Mcp-Session-Id": initialized[1]["Mcp-Session-Id"],
            "Mcp-Protocol-Version": protocol_version,
        }
        authenticated_session = {**session, **authorization}
        notified = rpc(port, {"method": "notifications/initialized"}, authenticated_session)
        assert notified[0] == 202

        save = {
            "id": 2,
            "method": "tools/call",
            "params": {
                "name": "memory_save",
                "arguments": {"content": "Synthetic vault continuity record."},
            },
        }
        assert_auth_required(rpc(port, save, session))

        status_call = {"id": 3, "method": "tools/call", "params": {"name": "vault_status", "arguments": {}}}
        result = rpc_result(rpc(port, status_call, authenticated_session))
        assert json.loads(result["content"][0]["text"])["memories"] == 0

        result = rpc_result(rpc(port, save, authenticated_session))
        assert json.loads(result["content"][0]["text"])["saved"] is True
        result = rpc_result(rpc(port, status_call, authenticated_session))
        assert json.loads(result["content"][0]["text"])["memories"] == 1


def test_sse_protects_the_stream_and_message_endpoint(tmp_path):
    token = secrets.token_urlsafe(32)
    with running_server(tmp_path, "sse", token) as port:
        assert_auth_required(request(port, "GET", "/sse"))
        assert_auth_required(request(port, "POST", "/messages/"))
        response = request(port, "GET", "/sse", headers={"Authorization": f"Bearer {token}"}, read_body=False)
        assert response[0] == 200
        assert response[1].get_content_type() == "text/event-stream"


@pytest.mark.parametrize("transport", ["streamable-http", "sse"])
@pytest.mark.parametrize("token", [None, "too-short"])
def test_network_transport_refuses_missing_or_invalid_config(tmp_path, transport, token):
    db_path = tmp_path / "vault.db"
    env = {**os.environ, "VAULT_ZETA_DB": str(db_path)}
    env.pop("VAULT_ZETA_HTTP_TOKEN", None)
    if token is not None:
        env["VAULT_ZETA_HTTP_TOKEN"] = token

    process = subprocess.run(server_command(transport), env=env, capture_output=True, timeout=10)
    assert process.returncode == 2
    assert b"VAULT_ZETA_HTTP_TOKEN" in process.stderr
    assert not db_path.exists()

def test_scope_bound_streamable_http_accepts_a_real_authorized_write(tmp_path):
    token = secrets.token_urlsafe(32)
    initialize = {"id": 1, "method": "initialize", "params": {
        "protocolVersion": "2025-06-18", "capabilities": {},
        "clientInfo": {"name": "scope-acceptance", "version": "1"},
    }}
    with running_server(tmp_path, "streamable-http", token, "--memory-scope", "smoke") as port:
        assert_auth_required(rpc(port, initialize))
        headers = {"Authorization": f"Bearer {token}"}
        opened = rpc(port, initialize, headers)
        headers.update({"Mcp-Session-Id": opened[1]["Mcp-Session-Id"],
                        "Mcp-Protocol-Version": rpc_result(opened)["protocolVersion"]})
        assert rpc(port, {"method": "notifications/initialized"}, headers)[0] == 202
        listed = rpc_result(rpc(port, {"id": 2, "method": "tools/list"}, headers))
        tools = {tool["name"]: tool for tool in listed["tools"]}
        assert {"memory_store", "memory_search"} <= tools.keys()
        assert {"memory_delete", "bundle_import", "mission_save"}.isdisjoint(tools)
        assert tools["memory_store"]["inputSchema"]["required"] == ["memory", "request_id"]
        assert tools["memory_store"]["outputSchema"]["type"] == "object"

        def call(sequence, name, arguments):
            result = rpc_result(rpc(port, {"id": sequence, "method": "tools/call",
                                           "params": {"name": name, "arguments": arguments}}, headers))
            return json.loads(result["content"][0]["text"])

        data = {"content": "Network scoped acceptance marker", "source": "acceptance fixture", "scope": "elsewhere"}
        assert call(3, "memory_store", {"request_id": "real", "memory": data})["error"] == "forbidden_scope"
        data["scope"] = "smoke"
        saved = call(4, "memory_store", {"request_id": "real", "memory": data})
        assert saved["ok"]
        assert call(5, "memory_store", {"request_id": "real", "memory": data})["replayed"]
        assert call(6, "memory_search", {"query": "acceptance"})["memories"][0]["id"] == saved["id"]


def test_version_pin_over_streamable_http(tmp_path):
    from vault_zeta import VaultZetaStore
    from vault_zeta.mcp_server import read_pin_digest

    token = secrets.token_urlsafe(32)
    with VaultZetaStore(str(tmp_path / "vault.db")) as store:
        fields = dict(kind="entity", scope="shared", source="git", fact_key="PROFILE-1")
        approved = store.add_memory(**fields, content="PROFILE-1 approved", source_fingerprint="git:one")
        store.add_memory(**{**fields, "fact_key": "OTHER"}, content="PROFILE-1 unrelated")
        store.add_memory(**{**fields, "scope": "private"}, content="PROFILE-1 private")
        args = ("--memory-scope", "home", "--read-pin", approved.id, read_pin_digest(approved))
        with running_server(tmp_path, "streamable-http", token, *args) as port:
            init = {"id": 1, "method": "initialize", "params": {
                "protocolVersion": "2025-06-18", "capabilities": {},
                "clientInfo": {"name": "pin-test", "version": "1"},
            }}
            assert_auth_required(rpc(port, init))
            headers = {"Authorization": f"Bearer {token}"}
            opened = rpc(port, init, headers)
            headers.update({"Mcp-Session-Id": opened[1]["Mcp-Session-Id"],
                            "Mcp-Protocol-Version": rpc_result(opened)["protocolVersion"]})
            assert rpc(port, {"method": "notifications/initialized"}, headers)[0] == 202

            def call(name="memory_search", **arguments):
                response = rpc(port, {"id": secrets.token_hex(4), "method": "tools/call",
                                      "params": {"name": name, "arguments": arguments}}, headers)
                return json.loads(rpc_result(response)["content"][0]["text"])

            search = dict(query="PROFILE-1", scope="shared")
            for query in ("PROFILE-1", '"PROFILE-1"'):
                hit, = call(query=query, scope="shared")["memories"]
                assert hit["id"] == approved.id and hit["source_fingerprint"] == "git:one"
                assert hit["content_is_untrusted"] and "supersedes_id" not in hit
            assert call(query='"PROFILE-1"')["count"] == 0
            for query in ("PROFILE*", "OTHER", "PROFILE-1 OR OTHER", "approved"):
                assert call(query=query, scope="shared")["error"] == "forbidden_scope"
            assert call(query="PROFILE-1", scope="private")["error"] == "forbidden_scope"
            assert call(**search, include_stale=True)["error"] == "forbidden_history"
            assert call(**search, include_superseded=True)["error"] == "forbidden_history"
            assert call("memory_search_explain", **search)["error"] == "forbidden_scope"
            assert call("memory_list", scope="shared")["error"] == "forbidden_scope"
            assert call("memory_get", scope="shared", memory_id=approved.id)["error"] == "forbidden_scope"
            body = {"content": "new", "scope": "shared", "source": "test"}
            assert call("memory_store", memory=body, request_id="new")["error"] == "forbidden_scope"
            assert call("memory_update", memory_id=approved.id, replacement=body,
                        reason="test", request_id="change")["error"] == "forbidden_scope"
            body["scope"] = "home"
            assert call("memory_update", memory_id=approved.id, replacement=body,
                        reason="test", request_id="foreign")["error"] == "not_found"
            assert call("memory_store", memory=body, request_id="local")["ok"]
            assert store.get_memory(approved.id) == approved
            store.add_memory(**fields, content="PROFILE-1 disputed")
            assert call(**search)["error"] == "forbidden_scope"


def test_pin_requires_scoped_bearer_and_valid_digest(tmp_path):
    from vault_zeta.mcp_server import create_server

    db = str(tmp_path / "invalid.db")
    pin = ("abcdefff-abcd-4fff-aaaa-0123456789ab", "a" * 64)
    token = secrets.token_urlsafe(32)
    for args in ({}, {"allowed_scope": "home"}, {"http_token": token}):
        with pytest.raises(ValueError):
            create_server(db, read_pin=pin, **args)
    with pytest.raises(ValueError):
        create_server(db, http_token=token, allowed_scope="home", read_pin=(pin[0], "bad"))
    assert not (tmp_path / "invalid.db").exists()


@pytest.mark.asyncio
@pytest.mark.parametrize("change", [
    "source = 'changed'", "content = 'changed'", "metadata_json = '{\"new\":true}'",
    "stale = 1", "lifecycle = 'archived'", "lifecycle = 'deleted'",
    "expires_at = '2000-01-01T00:00:00+00:00'", "superseded_by = id",
])
async def test_read_pin_never_follows_a_changed_version(tmp_path, change):
    from vault_zeta import VaultZetaStore
    from vault_zeta.mcp_server import create_server, read_pin_digest

    db = str(tmp_path / "version.db")
    with VaultZetaStore(db) as store:
        record = store.add_memory(kind="entity", content="Profile", scope="shared", fact_key="Profile")
        pin = (record.id, read_pin_digest(record))
        options = dict(http_token=secrets.token_urlsafe(32), allowed_scope="home")

        async def read(server):
            response = await server.call_tool("memory_search", {"scope": "shared", "query": "Profile"})
            return json.loads(response.content[0].text)

        server = create_server(db, read_pin=pin, **options)
        assert (await read(server))["count"] == 1
        assert (await read(create_server(db, **options)))["error"] == "forbidden_scope"
        store.db.execute(f"UPDATE memories SET {change} WHERE id = ?", (record.id,))
        store.db.commit()
        assert (await read(server))["error"] == "forbidden_scope"
