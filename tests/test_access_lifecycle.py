"""Mission 003.2A uses real MCP sockets, separate credentials and synthetic data only."""

import json
import time

import pytest
from test_agent_dashboard import AGENTS, HEADERS, REVOKE, confirmation, initialize, owner  # noqa: F401
from test_agent_permissions import approve, managed, settings, signed_fixture  # noqa: F401
from test_foundation import call, client, grant
from test_mcp_http_auth import running_server
from vault_zeta import history
from vault_zeta.agents_view import deadline
from vault_zeta.permissions import Approval


@pytest.fixture
def tracked(tmp_path, monkeypatch, request):
    root = tmp_path / "log"
    history.initialize(root)
    monkeypatch.setenv("VAULT_ZETA_HISTORY_DIR", str(root))
    monkeypatch.setenv("VAULT_ZETA_RECOVERY_STATUS", str(tmp_path / "status"))
    return request.getfixturevalue("managed")


@pytest.mark.parametrize(
    "seconds,expect",
    [(604801, None), (604800, "7 days"), (259200, "3 days"), (86400, "24 hours"), (0, "expired")],
)
def test_windows(seconds, expect):
    row = dict(revoked=False, method="OAuth", expires=1000000 + seconds)
    message = deadline(row, 1000000)
    if expect:
        assert expect in message[1] and "Sign in" in message[2]
    else:
        assert message is None
    assert deadline(dict(row, revoked=1), 1000000) is None


def test_renewal_only_extends_current_authority(tmp_path, tracked):
    signed_fixture(tmp_path, ["Reader"], None)
    assert approve(tracked, "Reader", ["memory.read"], "a-project").status_code == 200
    before = settings(tracked, "Reader")
    assert "Approval ends within 24 hours" in tracked.get("/dashboard/").text
    url = AGENTS + "/renew"
    body = {"confirm": before["renew"], "until": before["until"] + 500}
    assert tracked.post(url, json=body).status_code == 403
    for override, status in [
        ({"confirm": before["confirm"]}, 409),
        ({"actions": ["memory.write"]}, 400),
        ({"project": None}, 400),
        ({"until": before["expires"] + 1}, 400),
        ({"until": before["until"]}, 400),
        ({"until": True}, 400),
    ]:
        assert tracked.post(url, json={**body, **override}, headers=HEADERS).status_code == status
    assert tracked.post(url, json=body, headers=HEADERS).status_code == 200
    assert tracked.post(url, json=body, headers=HEADERS).status_code == 409
    after = settings(tracked, "Reader")
    assert after["actions"] == ["memory.read"] and after["project"] == "a-project"
    assert after["until"] == body["until"]
    assert "Approval renewed" in tracked.get(AGENTS).text
    path = next((tmp_path / "policies").iterdir())
    policy = Approval.model_validate_json(path.read_text())
    path.write_text(policy.model_copy(update={"until": int(time.time()) - 2}).model_dump_json())
    assert "renew" not in settings(tracked, "Reader")
    body["confirm"] = after["renew"]
    body["until"] += 300
    assert tracked.post(url, json=body, headers=HEADERS).status_code == 409
    assert "Approval expired" in tracked.get("/dashboard/").text


@pytest.mark.asyncio
async def test_private_tool_history_and_alerts(tmp_path, tracked):
    path, token, _ = grant(tmp_path, "Observer", ["memory.read"])
    with running_server(tmp_path, "streamable-http", None, "--agent-grant", str(path)) as port:
        assert initialize(port, token) == 401
        assert approve(tracked, "Observer", ["memory.read"]).status_code == 200
        async with client(port, token) as session:
            for _ in range(3):
                response = await call(session, "memory_search", query="do-not-log-this", scope="restricted")
                assert response["error"] == "forbidden_scope"
            assert (await session.call_tool("memory_store", {})).is_error
        assert (
            tracked.post(REVOKE, headers=HEADERS, json=confirmation(tracked, "Observer")).status_code == 200
        )
        assert initialize(port, token) == 401
    page = tracked.get(AGENTS).text
    for fragment in (
        "Scope denied",
        "Permission denied",
        "denied requests in 10 minutes",
        "memory_search",
        "Revoked request",
        "Approval required",
        "Permissions saved",
    ):
        assert fragment in page
    for private in ("do-not-log-this", "restricted", token):
        assert private not in page
        assert private.encode() not in (tmp_path / "log/listener/events.db").read_bytes()
    assert tracked.get(AGENTS + "?ref=bad").status_code == 400
    assert "Scope denied" not in tracked.get(AGENTS + "?ref=" + "0" * 16).text
    response = tracked.get(AGENTS, auth=("wrong", "wrong"))
    assert response.status_code == 401 and "Scope denied" not in response.text
    connect = tracked.get("/dashboard/connect").text
    assert "@Vault Zeta" in connect and "forbidden_scope" in connect and "agent_identity" in connect


def test_history_failure_does_not_enable_or_prevent_revocation(tmp_path, tracked):
    signed_fixture(tmp_path, ["Reader"], None)
    (tmp_path / "log/owner/events.db").unlink()
    assert approve(tracked, "Reader", ["memory.read"]).status_code == 503
    assert not list((tmp_path / "policies").iterdir())
    assert "history unavailable" in tracked.get(AGENTS).text
    assert tracked.post(REVOKE, headers=HEADERS, json=confirmation(tracked, "Reader")).status_code == 200
    assert len(list((tmp_path / "revoked").iterdir())) == 1


def test_recovery_status_checks_source_age_and_receipt(tmp_path, tracked):
    now = int(time.time())
    for data, expected in [
        (None, "Check required"),
        ({"ok": False}, "Check required"),
        ({"ok": True, "verified_at": now, "snapshot_at": now - 30}, "Verified"),
        ({"ok": True, "verified_at": now, "snapshot_at": now - 100000}, "Overdue"),
    ]:
        if data:
            (tmp_path / "status").write_text(json.dumps(data))
        assert expected in tracked.get("/dashboard/").text


def test_oauth_renewal_observation_is_deduplicated(tmp_path, tracked):
    signed_fixture(tmp_path, ["Reader"], None)
    assert approve(tracked, "Reader", ["memory.read"], "project").status_code == 200
    registry = tracked.app.state.access
    data = tmp_path / "oauth/connections.json"
    rows = json.loads(data.read_text())
    key = rows[0]["key"]
    assert registry.admit(key, {}) and registry.admit(key, {})
    assert tracked.get(AGENTS).text.count("OAuth renewal observed") == 1
    rows[0]["renewed"] += 1
    data.write_text(json.dumps(rows))
    assert registry.admit(key, {})
    assert tracked.get(AGENTS).text.count("OAuth renewal observed") == 2
