"""Disposable encrypted stores, owner dashboard and real managed Streamable HTTP sessions."""

import concurrent.futures
import json
import logging
import re
import secrets
import time

import pytest
from cryptography.fernet import Fernet

from test_agent_dashboard import AGENTS, HEADERS, REVOKE, confirmation, owner  # noqa: F401
from test_agent_permissions import approve, managed, signed_fixture  # noqa: F401
from test_foundation import call, client, grant
from test_mcp_http_auth import running_server
from vault_zeta import SecretInVault, VaultZetaStore
from vault_zeta.credential_hints import Target
from vault_zeta.credentials import Changed, CredentialVault, Material
from vault_zeta.mcp_server import create_server

URL = "/dashboard/credentials"
USAGE = dict(
    project="project",
    service="Atlas",
    environment="staging",
    purpose="Read issues",
    destination="https://api.example.test/v2/issues",
    kind="api-key",
)
TARGET = Target(**USAGE)
ACCOUNT = "private-fixture@example.test"
VALUE = "sk-" + secrets.token_urlsafe(32)


@pytest.fixture
def vault(tmp_path):
    for name in ("keys", "private", "hints"):
        (tmp_path / name).mkdir(mode=0o700)
    store = CredentialVault(tmp_path / "private", tmp_path / "keys/fixture", tmp_path / "hints")
    store.initialize()
    return store


@pytest.fixture
def dashboard(vault, monkeypatch, request):
    monkeypatch.setenv("VAULT_ZETA_CREDENTIAL_DIR", str(vault.file.parent))
    monkeypatch.setenv("VAULT_ZETA_CREDENTIAL_KEY_FILE", str(vault.key_file))
    monkeypatch.setenv("VAULT_ZETA_CREDENTIAL_HINTS", str(vault.catalog.parent))
    result = request.getfixturevalue("managed")
    # The separate listener receives only the usage directory.
    monkeypatch.delenv("VAULT_ZETA_CREDENTIAL_DIR")
    monkeypatch.delenv("VAULT_ZETA_CREDENTIAL_KEY_FILE")
    return result


def replacement(secret=VALUE):
    return dict(material={"secret": secret, "account": ACCOUNT}, expires=int(time.time()) + 600)


def form(dashboard, operation, html=None):
    if html is None:
        html = dashboard.get(URL).text
    match = re.search(
        rf'action="{URL}/{operation}"[^>]*data-ref="([^"]*)" data-version="(\d+)" data-confirm="([a-f0-9]+)"',
        html,
    )
    return dict(ref=match[1], revision=int(match[2]), confirm=match[3])


def post(dashboard, operation, **fields):
    data = {**form(dashboard, operation), **fields}
    return dashboard.post(f"{URL}/{operation}", headers=HEADERS, json=data)


def create(dashboard):
    response = post(dashboard, "create", target=USAGE, **replacement())
    assert response.status_code == 200 and response.headers["cache-control"] == "no-store"
    return response.json()["ref"]


def test_disabled_by_default_and_never_pass_private_settings_to_mcp(tmp_path, request, monkeypatch):
    unconfigured = request.getfixturevalue("managed")
    assert unconfigured.get(URL).status_code == 404
    assert 'href="/dashboard/credentials"' not in unconfigured.get("/dashboard/").text
    monkeypatch.setenv("VAULT_ZETA_CREDENTIAL_DIR", str(tmp_path))
    with pytest.raises(ValueError):
        CredentialVault.configured()
    with pytest.raises(ValueError):
        create_server(str(tmp_path / "vault.db"))


def test_owner_lifecycle_and_no_secret_in_normal_storage(dashboard, vault, tmp_path, caplog):
    caplog.set_level(logging.INFO, logger="vault_zeta.audit")
    ref = create(dashboard)
    page = dashboard.get(URL)
    assert page.headers["cache-control"] == "no-store"
    assert all(s in page.text for s in [USAGE["destination"], "Atlas", "Active", "Read issues", ref])
    assert post(dashboard, "create", target=USAGE, **replacement()).status_code == 409
    reopened = CredentialVault(vault.file.parent, vault.key_file, vault.catalog.parent)
    material = reopened.resolve(ref, TARGET)
    assert material.secret.get_secret_value() == VALUE and material.account.get_secret_value() == ACCOUNT
    for field, wrong in dict(
        service="Atlas2",
        project="unrelated",
        purpose="Write issues",
        environment="production",
        kind="password",
        destination=USAGE["destination"] + "/private",
    ).items():
        with pytest.raises(PermissionError):
            vault.resolve(ref, Target(**{**USAGE, field: wrong}))
    assert vault.catalog.read_bytes() == b"[]"
    with VaultZetaStore(tmp_path / "vault.db") as db:
        with pytest.raises(SecretInVault):
            db.add_memory(content=VALUE, kind="semantic")
        assert not db.search("Atlas")
        db.export_bundle(tmp_path / "bundle")
    for private in (VALUE, ACCOUNT):
        assert private not in page.text + repr(material) + str(vault.entries()) + caplog.text
        for path in tmp_path.rglob("*"):
            if path.is_file():
                assert private.encode() not in path.read_bytes()
    assert USAGE["destination"].encode() not in vault.file.read_bytes()
    stale = form(dashboard, "retire")
    assert post(dashboard, "rotate", target=USAGE, **replacement()).status_code == 400
    assert post(dashboard, "rotate", **replacement("replacement-value")).status_code == 200
    assert dashboard.post(URL + "/retire", headers=HEADERS, json=stale).status_code == 409
    assert reopened.resolve(ref, TARGET).secret.get_secret_value() == "replacement-value"
    assert post(dashboard, "retire").status_code == 200
    assert "Retired" in dashboard.get(URL).text
    with pytest.raises(PermissionError):
        reopened.resolve(ref, TARGET)
    assert not hasattr(reopened.entries()[0], "material")
    assert "credential_retire" in caplog.text


def test_owner_origin_and_payload_guards(dashboard, vault):
    url = URL + "/create"
    data = {**form(dashboard, "create"), "target": USAGE, **replacement()}
    assert dashboard.post(url, headers=HEADERS, json=data, auth=("agent", VALUE)).status_code == 401
    assert dashboard.get(URL, auth=("agent", VALUE)).status_code == 401
    assert dashboard.post(url, json=data).status_code == 403
    assert dashboard.post(url, headers={"Origin": "https://other.test"}, json=data).status_code == 403
    assert dashboard.post(url, headers=HEADERS, data={"secret": VALUE}).status_code == 415
    assert dashboard.post(url, headers=HEADERS, json={"x": "A" * 35000}).status_code == 413
    assert dashboard.post(url, headers=HEADERS, json=dict(data, confirm="bad")).status_code == 409
    for invalid in [
        {"material": {"secret": "\ud800", "account": ""}},
        {"target": {**USAGE, "purpose": VALUE}},
        {"expires": 0},
        {"expires": True},
        {"material": {"secret": "", "account": ""}},
        {"share": ["other"]},
        {"target": dict(USAGE, extra=VALUE)},
        {"material": {"secret": "Atlas", "account": ""}},
    ]:
        result = dashboard.post(
            url,
            headers={**HEADERS, "Content-Type": "application/json"},
            content=json.dumps({**data, **invalid}),
        )
        assert result.status_code == 400 and VALUE not in result.text
    assert vault.entries() == []


@pytest.mark.parametrize(
    "url",
    [
        "http://api.example.test",
        "https://user:pass@api.example.test",
        "https://api.example.test?key=oops",
        "https://api.example.test/#frag",
        "https://api.example.test/../other",
        "https://*.example.test",
        "https://api.example.test/%2e%2e",
        "https://api.example.test/" + VALUE,
    ],
)
def test_exact_https_only(url):
    with pytest.raises(ValueError):
        Target(**dict(USAGE, destination=url))


def test_corruption_wrong_key_and_unsafe_permissions_fail_closed(dashboard, vault, tmp_path):
    ref = create(dashboard)
    with pytest.raises(FileExistsError):
        vault.initialize()
    with pytest.raises(ValueError):
        CredentialVault(vault.file.parent, vault.file.parent / "new-key")
    key = vault.key_file.read_bytes()
    vault.key_file.chmod(0o644)
    assert dashboard.get(URL).status_code == 503
    vault.key_file.chmod(0o600)
    vault.key_file.write_bytes(Fernet.generate_key())
    with pytest.raises(OSError):
        vault.resolve(ref, TARGET)
    vault.key_file.write_bytes(key)
    vault.file.write_bytes(vault.file.read_bytes()[:-5])
    damaged = vault.file.read_bytes()
    assert dashboard.get(URL).status_code == 503
    with pytest.raises(OSError):
        vault.change("retire", ref=ref, revision=1)
    assert vault.file.read_bytes() == damaged
    vault.file.unlink()
    vault.file.symlink_to(tmp_path / "keys/fixture")
    assert dashboard.get(URL).status_code == 503


def test_two_owners_cannot_overwrite_same_revision(vault):
    ref = vault.change(
        "create", target=TARGET, expires=int(time.time()) + 600, material=Material(secret=VALUE, account="")
    )

    def update(index):
        try:
            vault.change(
                "rotate",
                ref=ref,
                revision=1,
                expires=int(time.time()) + 600,
                material=Material(secret=f"new-secret-{index}", account=""),
            )
            return True
        except Changed:
            return False

    with concurrent.futures.ThreadPoolExecutor(max_workers=2) as executor:
        assert sorted(executor.map(update, [1, 2])) == [False, True]
    assert vault.entries()[0].revision == 2


def share_with(dashboard, name):
    page = dashboard.get(URL).text
    tag = re.search(r'name="share" value="([0-9a-f]+)"[^>]*>' + name, page)[1]
    assert post(dashboard, "share", share=[tag]).status_code == 200
    return tag


@pytest.mark.asyncio
async def test_hint_is_exact_grant_only_and_cannot_expose_values(tmp_path, dashboard, vault):
    args, sign = signed_fixture(tmp_path, ["First", "Other"], "project")
    for name in ("First", "Other"):
        assert approve(dashboard, name, ["memory.read"]).status_code == 200
    ref = create(dashboard)
    with running_server(tmp_path, "streamable-http", None, *args) as port:
        async with client(port, sign(0)) as first, client(port, sign(1)) as other:
            assert "credential_hints" in {t.name for t in (await first.list_tools()).tools}
            assert not (await call(first, "credential_hints"))["credentials"]
            assert post(dashboard, "share", share=["made-up"]).status_code == 409
            tag = share_with(dashboard, "First")
            result = await call(first, "credential_hints")
            assert result == {
                "ok": True,
                "grants_use": False,
                "credentials": [{"target": USAGE, "id": ref, "expires": vault.entries()[0].expires}],
            }
            assert not (await call(other, "credential_hints"))["credentials"]
            assert (await first.call_tool("credential_resolve", {"ref": ref})).is_error
            for private in (VALUE, ACCOUNT):
                assert private not in vault.catalog.read_text() + dashboard.get(URL).text
                assert private not in (tmp_path / "server.log").read_text()
            assert approve(dashboard, "First", ["memory.read"]).status_code == 200
            assert not (await call(first, "credential_hints"))["credentials"]
            assert post(dashboard, "share", share=[tag]).status_code == 409
            share_with(dashboard, "First")
            assert post(dashboard, "rotate", **replacement("second-fixture")).status_code == 200
            assert not (await call(first, "credential_hints"))["credentials"]
            share_with(dashboard, "First")
            assert post(dashboard, "retire").status_code == 200
            assert not (await call(first, "credential_hints"))["credentials"]
            assert vault.catalog.read_bytes() == b"[]"


@pytest.mark.asyncio
async def test_named_grant_expiry_and_unsharing(tmp_path, dashboard, vault, monkeypatch):
    path, token, _ = grant(tmp_path, "Reader", ["memory.read"])
    with running_server(tmp_path, "streamable-http", None, "--agent-grant", str(path)) as port:
        assert approve(dashboard, "Reader", ["memory.read"]).status_code == 200
        ref = create(dashboard)
        share_with(dashboard, "Reader")
        async with client(port, token) as session:
            assert (await call(session, "credential_hints"))["credentials"][0]["id"] == ref
            assert post(dashboard, "share", share=[]).status_code == 200
            assert not (await call(session, "credential_hints"))["credentials"]
            share_with(dashboard, "Reader")
            vault.catalog.write_bytes(b"{")
            assert (await call(session, "credential_hints"))["error"] == "credential_hints_unavailable"
            assert approve(dashboard, "Reader", []).status_code == 200
            assert "credential_hints" not in {t.name for t in (await session.list_tools()).tools}
            assert (await session.call_tool("credential_hints", {})).is_error
        assert (
            dashboard.post(REVOKE, headers=HEADERS, json=confirmation(dashboard, "Reader")).status_code == 200
        )
    expiry = vault.entries()[0].expires
    monkeypatch.setattr(time, "time", lambda: expiry)
    with pytest.raises(PermissionError):
        vault.resolve(ref, TARGET)
    assert "Expired" in dashboard.get(URL).text


@pytest.mark.asyncio
async def test_no_broad_reader_or_cross_project_fallback(tmp_path, dashboard, vault):
    args, sign = signed_fixture(tmp_path, ["Global", "Other", "Scoped"], None)
    for name, scope in (("Global", None), ("Other", "other"), ("Scoped", "project")):
        assert approve(dashboard, name, ["memory.read"], scope).status_code == 200
    create(dashboard)
    page = dashboard.get(URL).text
    assert "Global · OAuth" not in page and "Other · OAuth" not in page
    share_with(dashboard, "Scoped")
    with running_server(tmp_path, "streamable-http", None, *args) as port:
        async with (
            client(port, sign(0)) as broad,
            client(port, sign(1)) as other,
            client(port, sign(2)) as scoped,
        ):
            assert "credential_hints" not in {t.name for t in (await broad.list_tools()).tools}
            assert (await broad.call_tool("credential_hints", {})).is_error
            assert (await call(scoped, "credential_hints"))["credentials"][0]["target"] == USAGE
            assert not (await call(other, "credential_hints"))["credentials"]
            assert post(dashboard, "share", share=[], target=USAGE).status_code == 400
            vault.catalog.chmod(0o644)
            assert (await call(scoped, "credential_hints"))["error"] == "credential_hints_unavailable"


def test_failed_publication_never_leaves_an_old_share(tmp_path, dashboard, vault, monkeypatch):
    from vault_zeta import credentials

    signed_fixture(tmp_path, ["First"], "project")
    assert approve(dashboard, "First", ["memory.read"]).status_code == 200
    ref = create(dashboard)
    share_with(dashboard, "First")
    assert ref in vault.catalog.read_text()
    publish = credentials._publish

    def interrupt(path, data, mode):
        if path == vault.file:
            raise OSError("fixture")
        publish(path, data, mode)

    monkeypatch.setattr(credentials, "_publish", interrupt)
    assert post(dashboard, "retire").status_code == 503
    assert vault.catalog.read_bytes() == b"[]"
    assert vault.entries()[0].state == "Active"
    monkeypatch.setattr(credentials, "_publish", publish)
    assert post(dashboard, "retire").status_code == 200
    with pytest.raises(PermissionError):
        vault.resolve(ref, TARGET)


def test_offline_copy_and_expiry_without_mcp(tmp_path, monkeypatch):
    import shutil

    for name in ("live", "live-key", "offline", "offline-key"):
        (tmp_path / name).mkdir(mode=0o700)
    live = CredentialVault(tmp_path / "live", tmp_path / "live-key/key")
    live.initialize()
    until = int(time.time()) + 30
    ref = live.change(
        "create", target=TARGET, material=Material(secret=VALUE, account=ACCOUNT), expires=until
    )
    offline = CredentialVault(tmp_path / "offline", tmp_path / "offline-key/key")
    shutil.copy2(live.file, offline.file)
    with pytest.raises(OSError):
        offline.resolve(ref, TARGET)
    shutil.copy2(live.key_file, offline.key_file)
    assert offline.resolve(ref, TARGET).secret.get_secret_value() == VALUE
    assert live.entries() == offline.entries()
    assert live.file.stat().st_mode & 0o777 == live.key_file.stat().st_mode & 0o777 == 0o600
    monkeypatch.setattr(time, "time", lambda: until)
    with pytest.raises(PermissionError):
        offline.resolve(ref, TARGET)


def test_usage_only_catalog_does_not_survive_expiry(tmp_path, dashboard, vault, monkeypatch):
    from vault_zeta.credential_hints import hints

    signed_fixture(tmp_path, ["Reader"], "project")
    assert approve(dashboard, "Reader", ["memory.read"]).status_code == 200
    create(dashboard)
    share_with(dashboard, "Reader")
    registry = dashboard.app.state.access
    (key,) = registry.inventory()
    scope = {}
    assert not registry.admit(key, scope)
    assert registry.admit(key, scope, write_scope="project")
    caller = scope["vault.caller"]
    assert hints(vault.catalog.parent, caller)
    until = vault.entries()[0].expires
    monkeypatch.setattr(time, "time", lambda: until)
    assert hints(vault.catalog.parent, caller) == []
