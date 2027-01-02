"""Owner dashboard with read-only vault browsing and optional agent access management."""

from __future__ import annotations

import argparse
import base64
import hashlib
import hmac
import json
import os
import time
import secrets
from contextlib import asynccontextmanager
from html import escape
from pathlib import Path
from urllib.parse import urlencode, urlsplit

from starlette.applications import Starlette
from starlette.datastructures import Headers
from starlette.exceptions import HTTPException
from starlette.requests import Request
from starlette.responses import HTMLResponse, JSONResponse, PlainTextResponse, RedirectResponse, Response
from starlette.routing import Route
from starlette.types import ASGIApp, Receive, Scope, Send

from . import credential_view
from .credentials import CredentialVault
from .access import AccessDirectory, token_key
from .agent_policy import configure_audit
from .agents_view import agents_content, change_access, expiry_panel, inventory, stamp
from .models import MemoryRecord
from .store import VaultZetaStore

BASE = "/dashboard"
PAGE_LIMIT = 50
SECURITY_HEADERS = {
    "Cache-Control": "no-store",
    "Content-Security-Policy": "default-src 'none'; style-src 'self'; script-src 'self'; connect-src 'self'; "
    "form-action 'self'; "
    "base-uri 'none'; frame-ancestors 'none'",
    "Referrer-Policy": "no-referrer",
    "X-Content-Type-Options": "nosniff",
}


class OwnerAccess:
    def __init__(self, app: ASGIApp, *, credential: bytes) -> None:
        self.app = app
        self.credential = credential

    async def __call__(self, scope: Scope, receive: Receive, send: Send) -> None:
        if scope["type"] != "http":
            await self.app(scope, receive, send)
            return
        authorization = Headers(scope=scope).getlist("authorization")
        if len(authorization) == 1:
            scheme, _, value = authorization[0].partition(" ")
            if scheme.lower() == "basic" and hmac.compare_digest(value.encode("latin-1"), self.credential):
                await self.app(scope, receive, send)
                return
        response = PlainTextResponse(
            "Owner sign-in required",
            status_code=401,
            headers={**SECURITY_HEADERS, "WWW-Authenticate": 'Basic realm="Vault Zeta", charset="UTF-8"'},
        )
        await response(scope, receive, send)


def link(route: str, **params: str) -> str:
    path = f"{BASE}/{route}"
    return escape(f"{path}?{urlencode(params)}" if params else path, quote=True)


def layout(title: str, active: str, content: str, *, status: int = 200) -> HTMLResponse:
    badge = "Owner" if active in {"agents", "credentials"} else "Read-only"
    pages = [("", "Overview"), ("memories", "Memories"), ("missions", "Missions"), ("agents", "Agents")]
    if os.getenv("VAULT_ZETA_CREDENTIAL_DIR"):
        pages.append(("credentials", "Credentials"))
    pages.append(("connect", "Connect"))
    current_page = ' aria-current="page"'
    navigation = "".join(
        f'<a href="{link(route)}"{current_page if route == active else ""}>{label}</a>'
        for route, label in pages
    )
    return HTMLResponse(
        f'<!doctype html><html lang="en"><head><meta charset="utf-8">'
        f'<meta name="viewport" content="width=device-width,initial-scale=1">'
        f'<title>{escape(title)} · Vault Zeta</title><link rel="stylesheet" href="{link("dashboard.css")}">'
        f'<script src="{link("connect.js")}" defer></script>'
        f'</head><body><a class="skip" href="#content">Skip to content</a><header class="top">'
        f'<div class="shell top-inner"><a class="brand" href="{link("")}"><span aria-hidden="true">Z</span>'
        f'Vault Zeta</a><nav aria-label="Vault navigation">{navigation}</nav><span class="badge">{badge}</span>'
        f'</div></header><main id="content" class="shell content" tabindex="-1">{content}</main></body></html>',
        status_code=status,
        headers=SECURITY_HEADERS,
    )


def mission_rows(store: VaultZetaStore, *, query: str = "", limit: int = PAGE_LIMIT):
    with store._lock:
        return store.db.execute(
            """
            WITH activity AS (
                SELECT mission_id, updated_at AS at FROM mission_snapshots
                UNION ALL SELECT mission_id, updated_at FROM mission_tasks
                UNION ALL SELECT mission_id, created_at FROM mission_events
            ), latest AS (
                SELECT mission_id, MAX(at) AS last_activity FROM activity GROUP BY mission_id
            )
            SELECT latest.*, snapshot.status, snapshot.revision
            FROM latest LEFT JOIN mission_snapshots snapshot USING (mission_id)
            WHERE instr(lower(latest.mission_id), lower(?)) > 0
            ORDER BY last_activity DESC, mission_id
            LIMIT ?
            """,
            (query, limit),
        ).fetchall()


def missions_list(rows, *, query: str = "") -> str:
    if not rows:
        if query:
            return '<p class="empty">No missions match this search.</p>'
        return '<p class="empty">Missions appear here when agents save snapshots, tasks, or events.</p>'
    return '<ul class="records">' + "".join(
        f'<li><a href="{link("mission", id=row["mission_id"])}">{escape(row["mission_id"])}</a>'
        f'<span>{escape(row["status"] or "Activity only")} · {escape(row["last_activity"])}</span></li>'
        for row in rows
    ) + "</ul>"


def memories_list(memories: list[MemoryRecord], empty: str) -> str:
    if not memories:
        return f'<p class="empty">{escape(empty)}</p>'
    return '<ul class="records">' + "".join(
        f'<li><a href="{link("memory", id=memory.id)}">{escape(memory.content[:140])}'
        f'{"…" if len(memory.content) > 140 else ""}</a>'
        f'<span>{escape(memory.kind)} · {escape(memory.scope)}'
        f' · {escape(memory.state.title())}</span></li>'
        for memory in memories
    ) + "</ul>"


def status_panels(state):
    html = ""
    if state.access and state.access.managed:
        try:
            html += expiry_panel(inventory(state), int(time.time()), overview=True)
        except HTTPException:
            html += '<p class="off">Access deadlines unavailable. Check Agents.</p>'
    if state.recovery_status:
        try:
            receipt = json.loads(state.recovery_status.read_bytes()[:4096])
            snapshot, checked = receipt["snapshot_at"], receipt["verified_at"]
            if (receipt["ok"] is not True or type(snapshot) is not int or type(checked) is not int
                    or not 0 < snapshot <= checked <= time.time() + 60):
                raise ValueError
            stale = time.time() - snapshot > 26 * 3600 or time.time() - checked > 26 * 3600
            badge = '<span class="warn">Overdue</span>' if stale else '<span class="good">Verified</span>'
            detail = f'Encrypted snapshot from {stamp(snapshot)} · remote restore checked {stamp(checked)}'
        except (KeyError, OSError, ValueError, TypeError, OverflowError):
            badge, detail = '<span class="off">Check required</span>', 'No current successful recovery receipt.'
        html += (f'<section class="panel notices"><h2>Off-server recovery · {badge}</h2>'
                 f'<p class="summary">{detail}</p></section>')
    return html


def overview(request: Request) -> HTMLResponse:
    store = request.app.state.store
    with store._lock:
        metrics = store.db.execute(
            """SELECT (SELECT count(*) FROM memories), (SELECT count(*) FROM mission_snapshots),
                      (SELECT count(*) FROM mission_tasks), (SELECT count(*) FROM mission_events)"""
        ).fetchone()
    counts = "".join(
        f'<div><dt>{label}</dt><dd>{value:,}</dd></div>'
        for label, value in zip(("Memories", "Snapshots", "Tasks", "Events"), metrics, strict=True)
    )
    return layout("Overview", "", (
        '<h1>Vault overview</h1>'
        '<p class="lead">Review what agents have saved and where their work can resume.</p>'
        f'<dl class="metrics">{counts}</dl>{status_panels(request.app.state)}<div class="panels">'
        f'<section class="panel"><h2>Memories</h2>{memories_list(store.search("", limit=5), "No memories saved yet.")}'
        f'<a class="panel-link" href="{link("memories")}">Browse memories →</a></section>'
        f'<section class="panel"><h2>Mission activity</h2>{missions_list(mission_rows(store, limit=5))}'
        f'<a class="panel-link" href="{link("missions")}">Browse missions →</a></section></div>'
    ))


def memories(request: Request) -> HTMLResponse:
    q = request.query_params.get("q", "").strip()[:200]
    scope = request.query_params.get("scope", "").strip()[:200]
    history = request.query_params.get("history") == "1"
    records = request.app.state.store.search(
        q, scope=scope or None, limit=PAGE_LIMIT, include_stale=history, include_superseded=history,
    )
    return layout("Memories", "memories", (
        '<h1>Memories</h1><p class="lead">Search stored knowledge and follow its corrections.</p>'
        f'<form class="filters" action="{link("memories")}" method="get">'
        f'<label>Search memories<input name="q" type="search" value="{escape(q, quote=True)}" maxlength="200"></label>'
        f'<label>Scope<input name="scope" value="{escape(scope, quote=True)}" maxlength="200"></label>'
        f'<label class="check"><input type="checkbox" name="history" value="1"{" checked" if history else ""}>'
        'Include historical memories</label><button>Search</button></form>'
        f'<section class="panel"><h2>Results</h2>{memories_list(records, "No memories match this view.")}</section>'
    ))


def memory_detail(request: Request) -> HTMLResponse:
    store = request.app.state.store
    try:
        record = store.get_memory(request.query_params.get("id", ""))
        lineage = store.get_lineage(record.id)
    except KeyError as exc:
        raise HTTPException(404, "Memory not found") from exc
    facts = (
        ("Scope", record.scope), ("Kind", record.kind), ("Confidence", f"{record.confidence:.0%}"),
        ("Source", record.source or "None recorded"), ("State", record.state.title()), ("Updated", record.updated_at),
    )
    details = "".join(f"<div><dt>{label}</dt><dd>{escape(value)}</dd></div>" for label, value in facts)
    return layout("Memory detail", "memories", (
        f'<a class="back" href="{link("memories")}">← Memories</a><h1>Memory detail</h1>'
        f'<section class="panel"><p class="memory-body">{escape(record.content)}</p><dl class="facts">{details}</dl>'
        f'</section><section class="panel"><h2>Correction history</h2>{memories_list(lineage, "")}</section>'
    ))


def missions(request: Request) -> HTMLResponse:
    q = request.query_params.get("q", "").strip()[:200]
    records = mission_rows(request.app.state.store, query=q)
    return layout("Missions", "missions", (
        '<h1>Missions</h1><p class="lead">See which work is ready to resume and what changed.</p>'
        f'<form class="filters mission-filters" method="get" action="{link("missions")}">'
        f'<label>Search missions<input type="search" name="q" value="{escape(q, quote=True)}" maxlength="200"></label>'
        '<button>Search</button></form>'
        f'<section class="panel">{missions_list(records, query=q)}</section>'
    ))


def mission_detail(request: Request) -> HTMLResponse:
    store = request.app.state.store
    mission_id = request.query_params.get("id", "")
    snapshot = store.load_mission(mission_id)
    tasks = store.list_tasks(mission_id)
    with store._lock:
        events = store.db.execute(
            "SELECT seq, event_type, payload_json, created_at FROM mission_events "
            "WHERE mission_id = ? ORDER BY seq DESC LIMIT ?", (mission_id, PAGE_LIMIT),
        ).fetchall()
    if not snapshot and not tasks and not events:
        raise HTTPException(404, "Mission not found")
    state = '<p class="empty">No snapshot saved for this mission.</p>'
    if snapshot:
        state = (
            f'<p class="summary">{escape(snapshot.status)} · Revision {snapshot.revision}</p>'
            f'<pre>{escape(json.dumps(snapshot.snapshot, ensure_ascii=False, indent=2))}</pre>'
        )
    task_order = {"pending": 0, "running": 1, "blocked": 2, "failed": 3, "completed": 4, "skipped": 5}
    tasks.sort(key=lambda task: task_order[task.status])
    task_items = "".join(
        f'<li><strong>{escape(task.title)}</strong><span>{escape("Ready" if task.status == "pending" else task.status)}'
        f'{" · Depends on " + escape(", ".join(task.dependencies)) if task.dependencies else ""}</span></li>'
        for task in tasks
    )
    timeline = "".join(
        f'<li><details><summary>{escape(event["event_type"].replace("_", " "))}'
        f'<span>#{event["seq"]} · {escape(event["created_at"])}</span></summary>'
        f'<pre>{escape(event["payload_json"])}</pre></details></li>'
        for event in events
    )
    task_summary = f'<ul class="records">{task_items}</ul>' if tasks else '<p class="empty">No tasks recorded.</p>'
    history = f'<ol class="records">{timeline}</ol>' if events else '<p class="empty">No events recorded.</p>'
    return layout("Mission detail", "missions", (
        f'<a class="back" href="{link("missions")}">← Missions</a><h1>{escape(mission_id)}</h1>'
        f'<div class="panels"><section class="panel"><h2>Current snapshot</h2>{state}</section>'
        f'<section class="panel"><h2>Tasks</h2>{task_summary}</section></div>'
        f'<section class="panel"><h2>Recent events</h2>{history}</section>'
    ))


CLIENTS = {
    "claude": (
        "Claude Code",
        "Merge into a private .mcp.json, then check the connection with /mcp in Claude Code.",
        "https://code.claude.com/docs/en/mcp",
    ),
    "opencode": (
        "OpenCode",
        "Merge this entry into your OpenCode configuration. Check the connection with opencode mcp list.",
        "https://opencode.ai/docs/mcp-servers",
    ),
    "antigravity": (
        "Antigravity",
        "In Antigravity, open MCP Servers → Manage MCP Servers → View raw config and merge this entry.",
        "https://antigravity.google/docs/mcp",
    ),
}

PROMPT_STEPS = {
    "claude": (
        "In Claude Code, add or update the user-scope HTTP MCP entry using "
        "`claude mcp add-json --scope user` or the installed version's MCP settings. "
        "Use an Authorization value of `Bearer ${VAULT_ZETA_MCP_TOKEN}` and make the variable "
        "available to the Claude Code process from a private launcher or secret store. "
        "Check `claude mcp get vault-zeta` or the /mcp menu after reopening Claude Code."
    ),
    "opencode": (
        "In OpenCode, update the active user config using the installed version's schema. "
        "Use `mcp.servers.vault-zeta` on current versions or `mcp.vault-zeta` on older versions. "
        "Set type to remote, url to the endpoint above, and oauth to false. "
        "Use `Bearer {file:PATH}` with the resolved private token path or "
        "`Bearer {env:VAULT_ZETA_MCP_TOKEN}` in headers.Authorization. "
        "Check `opencode mcp list` after reopening."
    ),
    "antigravity": (
        "In Antigravity, open MCP Servers → Manage MCP Servers → View raw config to identify the active "
        "mcp_config.json. Add or merge mcpServers.vault-zeta with serverUrl and headers.Authorization. "
        "Use the private user config or the app's secret settings, never a shared project file with an inline token. "
        "Refresh MCP Servers and check the vault-zeta tool list."
    ),
    "claude-web": (
        "In Claude web or desktop, guide me to Customize → Connectors and add a custom web connector. "
        "Use the endpoint above, choose No sign in, and add an Authorization request header. "
        "I will enter the header value using Copy header value from the dashboard directly in the connector settings. "
        "Enable the connector in the chat and check that its tools load."
    ),
    "other": (
        "Check whether this app supports a custom remote MCP server over Streamable HTTP with a bearer header. "
        "If it does, add or merge the entry in its MCP settings and reload if needed. "
        "If it requires OAuth or does not offer custom MCP settings, explain the exact blocker."
    ),
}


def prompt_button(client: str, url: str) -> str:
    prompt = (
        f"Set up Vault Zeta in this app as the MCP server `vault-zeta`. "
        f"Use Streamable HTTP at {url} with an Authorization: Bearer header.\n\n"
        f"{PROMPT_STEPS[client]}\n\n"
        "Preserve other MCP entries. Use the app's secret settings, VAULT_ZETA_MCP_TOKEN, "
        "or an existing user-only token file at ~/.config/vault-zeta/mcp.token or "
        "~/.config/opencode/vault-zeta-auth/staging-bearer.token. "
        "Use any local credential inside a local process without printing it or reading it into the chat. "
        "If you need a credential, ask me to use Copy bearer token in the Vault Zeta dashboard "
        "and put it in the app's private secret settings or a user-only local token file. "
        "Never ask for the token in chat, put it in a shared project file, or include it in your report.\n\n"
        "Verify through this app that Vault Zeta is connected and the memory_search MCP tool is available. "
        "Use a read-only check and report the app's observed status. If you cannot change this app's settings "
        "or verify its connection, tell me which action I need to take and report the connection as unverified."
    )
    return (
        f'<button type="button" data-prompt="{client}">Copy setup prompt</button>'
        f'<template id="prompt-{client}">{escape(prompt)}</template>'
    )


def client_config(client: str, url: str, token: str) -> dict:
    headers = {"Authorization": f"Bearer {token}"}
    if client == "opencode":
        entry = {"type": "remote", "url": url, "oauth": False, "headers": headers}
        return {"mcp": {"servers": {"vault-zeta": entry}}}
    if client == "antigravity":
        return {"mcpServers": {"vault-zeta": {"serverUrl": url, "headers": headers}}}
    if client == "claude":
        return {"mcpServers": {"vault-zeta": {"type": "http", "url": url, "headers": headers}}}
    raise ValueError("Unknown MCP client")


def token_available(state, token):
    if state.access and state.access.managed:
        return False
    return not state.access or state.access.revoked_at(token_key(hashlib.sha256(token.encode()).hexdigest())) is None


def connect_page(request: Request) -> HTMLResponse:
    url = request.app.state.mcp_url
    if request.app.state.access and request.app.state.access.managed:
        oauth_url = request.app.state.mcp_oauth_url
        setup = ""
        if oauth_url and os.getenv("VAULT_ZETA_CONNECT_PROJECT"):
            connect = escape("https://" + urlsplit(oauth_url).netloc + "/mcp/connect")
            setup = (
                '<section class="panel endpoint"><h2>Connect from your AI app</h2>'
                '<p class="summary">Add this MCP URL in the app and sign in. Choose permissions and expiry '
                'during sign-in. No separate dashboard approval is needed for this URL.</p>'
                f'<code id="connect-url">{connect}</code><div class="actions">'
                '<button type="button" data-copy-url="connect-url">Copy MCP URL</button>'
                '<button class="secondary" data-prompt="onboarding">Copy setup prompt</button></div>'
                f'<template id="prompt-onboarding">Connect Vault Zeta at {connect} using Streamable HTTP '
                'and OAuth. Open the native sign-in flow for me. Never request a password or token in chat. '
                'If you cannot configure MCP, show me where to add this URL. Once connected, call agent_identity '
                'and report only the project, permitted actions and expiry. Do not write anything.</template></section>'
            )
        endpoint = (
            f'<section class="panel endpoint"><h2>Reader · OAuth MCP URL</h2><code id="oauth-url">{escape(oauth_url)}</code>'
            '<div class="actions"><button type="button" data-copy-url="oauth-url">Copy OAuth URL</button>'
            '<button class="secondary" data-prompt="check">Copy access check</button></div>'
            '<template id="prompt-check">Call agent_identity on the selected Vault Zeta connection. '
            'Return only the project, permitted actions and expiry. Do not change anything. '
            'If unavailable, report the error.</template><p role="status" id="copy-status"></p></section>'
            '<dialog id="copy-dialog"><form method="dialog"><label>OAuth URL<textarea id="copy-text" readonly>'
            '</textarea></label><button>Done</button></form></dialog>'
        ) if oauth_url else ""
        return layout("Connect", "connect", (
            f'<h1>Connect an agent</h1>{setup}<p class="lead">Give each app its own credential. '
            'For OAuth, sign in from the app first. For bearer access, use a dedicated listener '
            'and keep its token in that app’s private settings.</p>'
            '<div class="panels connector-guide"><section class="panel"><h2>Find knowledge across projects</h2>'
            '<p class="summary">Select the reader. In ChatGPT, tag <strong>@Vault Zeta</strong> explicitly. '
            'A project restriction on this reader still applies. Only approved reads are available.</p></section>'
            '<section class="panel"><h2>Save or update project memory</h2>'
            '<p class="summary">Choose the project connector, such as Vault Zeta Phase 1 Production '
            'for <code>production/phase-1</code>. Keep test data on the staging connector.</p></section></div>'
            '<section class="panel"><h2>Which connection is active?</h2><p class="summary">'
            'Ask the app to call <code>agent_identity</code> and report the project, actions and deadline. '
            'A <code>forbidden_scope</code> response means the project is outside this grant. '
            'Select a matching connector. Signing in again cannot widen its scope.</p>'
            '<p class="summary">If owner approval has expired, review it in Agents. If OAuth consent '
            'has expired, sign in through the app and approve the new grant.</p></section>'
            f'{endpoint}<p>For the separate reader or project connector, open <a href="/dashboard/agents">Agents</a>, choose Edit permissions, '
            'then set the project, operations and expiry. Retry the connection after approval.</p>'
        ))
    if not url:
        return layout("Connect", "connect", '<h1>Connect</h1><p>The hosted MCP URL is not configured.</p>')
    configured = request.app.state.mcp_token_file is not None
    if configured and request.app.state.access:
        try:
            configured = token_available(request.app.state, request.app.state.mcp_token_file.read_text().strip())
        except OSError:
            configured = False
    oauth_url = request.app.state.mcp_oauth_url
    cards = "".join(
        f'<section class="panel"><h2>{title}</h2><p class="empty">{steps}</p>'
        f'<div class="actions">{prompt_button(client, url)}'
        f'<button type="button" class="secondary" data-client="{client}"'
        f'{" disabled" if not configured else ""}>Copy configuration</button>'
        f'<a href="{docs}">Setup guide</a></div></section>'
        for client, (title, steps, docs) in CLIENTS.items()
    )
    oauth_panel = ""
    claude_setup = (
        '<p class="empty">In Customize → Connectors, add a custom web connector using the URL above. '
        'Select No sign in, then add an Authorization request header with the copied value.</p>'
        f'<div class="actions">{prompt_button("claude-web", url)}'
        '<button type="button" class="secondary" data-client="header"'
        f'{" disabled" if not configured else ""}>Copy header value</button></div>'
    )
    chatgpt_setup = "Connecting this private vault in ChatGPT requires MCP OAuth. OAuth setup is pending."
    if oauth_url:
        oauth_panel = (
            f'<section class="panel endpoint"><h2>OAuth MCP URL</h2><code id="oauth-url">{escape(oauth_url)}</code>'
            '<div class="actions"><button type="button" data-copy-url="oauth-url">Copy OAuth URL</button></div>'
            '<p class="empty">Sign in with your Vault Zeta owner password and approve read access.</p></section>'
        )
        claude_setup = (
            '<p class="empty">Add a custom web connector with the OAuth MCP URL. '
            "Choose OAuth and Claude’s OAuth client (CIMD), then connect and approve read access.</p>"
        )
        chatgpt_setup = (
            "Add a custom MCP server with the OAuth MCP URL in an eligible workspace. "
            "Choose OAuth and Client ID Metadata Documents (CIMD), then connect and approve read access."
        )
    return layout("Connect", "connect", (
        '<h1>Connect an app</h1><p class="lead">Copy the setup prompt for your app and paste it into its chat. '
        'If the app needs a token, enter it in private settings.</p>'
        f'<section class="panel endpoint"><h2>MCP server URL</h2><code id="mcp-url">{escape(url)}</code>'
        '<div class="actions"><button type="button" data-copy-url="mcp-url">Copy URL</button>'
        f'<button type="button" class="secondary" data-client="token"{" disabled" if not configured else ""}>'
        'Copy bearer token</button></div>'
        '<p class="empty">For other apps, use this URL with Streamable HTTP and a Bearer authorization header. '
        'The token grants access to the whole vault. Keep copied configurations private.</p>'
        + ('' if configured else '<p>Shared credential unavailable. Check Agent access.</p>')
        + f'</section>{oauth_panel}<p role="status" id="copy-status" class="copy-status"></p>'
        + f'<div class="panels">{cards}'
        '<section class="panel"><h2>Claude web and desktop</h2>'
        f'{claude_setup}<div class="actions">'
        '<a href="https://support.claude.com/en/articles/11175166-get-started-with-custom-connectors-using-remote-mcp">'
        'Setup guide</a></div></section>'
        '<section class="panel"><h2>ChatGPT</h2>'
        f'<p class="empty">{chatgpt_setup}</p>'
        '<div class="actions"><a href="https://help.openai.com/en/articles/12584461-connecting-custom-mcp-servers-in-chatgpt">'
        'ChatGPT setup guide</a></div></section>'
        '<section class="panel"><h2>Other MCP clients</h2>'
        '<p class="empty">Use this prompt with an app that supports remote MCP and bearer headers.</p>'
        f'<div class="actions">{prompt_button("other", url)}</div></section></div>'
        '<dialog id="copy-dialog"><form method="dialog"><h2>Copy manually</h2>'
        '<label>Connection details<textarea id="copy-text" rows="8" readonly></textarea></label>'
        '<div class="actions"><button>Done</button></div></form></dialog>'
    ))


async def connect_copy(request: Request) -> JSONResponse:
    url = request.app.state.mcp_url
    token_file = request.app.state.mcp_token_file
    if not url or token_file is None or (request.app.state.access and request.app.state.access.managed):
        raise HTTPException(503, "MCP credential is not configured")
    parsed = urlsplit(url)
    if request.headers.get("origin") != f"{parsed.scheme}://{parsed.netloc}":
        raise HTTPException(403, "Copy must originate from the dashboard")
    if request.headers.get("content-type", "").split(";", 1)[0].lower() != "application/json":
        raise HTTPException(415, "Copy requires JSON")
    try:
        payload = await request.json()
    except ValueError as exc:
        raise HTTPException(400, "Invalid copy request") from exc
    client = payload.get("client") if isinstance(payload, dict) else None
    if not isinstance(client, str) or (client not in ("token", "header") and client not in CLIENTS):
        raise HTTPException(400, "Unknown MCP client")
    try:
        token = token_file.read_text().strip()
        if not token or not token_available(request.app.state, token):
            raise OSError("Empty credential")
    except OSError as exc:
        raise HTTPException(503, "MCP credential is unavailable") from exc
    if client == "token":
        value = token
    elif client == "header":
        value = f"Bearer {token}"
    else:
        value = json.dumps(client_config(client, url, token), indent=2)
    return JSONResponse({"text": value}, headers=SECURITY_HEADERS)


def create_dashboard(
    path: str | Path, *, username: str, password: str, mcp_url: str | None = None,
    mcp_token_file: Path | None = None, mcp_oauth_url: str | None = None,
) -> Starlette:
    if not username or ":" in username or len(password) < 24:
        raise ValueError("Configure an owner username and a dashboard password of at least 24 characters")
    for url in (mcp_url, mcp_oauth_url):
        if url is None:
            continue
        parsed_url = urlsplit(url)
        if (parsed_url.scheme != "https" or not parsed_url.hostname or parsed_url.username is not None
                or parsed_url.query or parsed_url.fragment):
            raise ValueError("Configure a public HTTPS MCP URL without user information or query parameters")

    @asynccontextmanager
    async def lifespan(app: Starlette):
        with VaultZetaStore(path, read_only=True) as store:
            app.state.store = store
            yield

    async def error(request: Request, exc: HTTPException) -> HTMLResponse:
        return layout("Unavailable", "", f'<h1>{escape(str(exc.detail))}</h1>', status=exc.status_code)

    async def redirect(request: Request) -> RedirectResponse:
        return RedirectResponse(link(""), headers=SECURITY_HEADERS)

    def agents(request: Request) -> HTMLResponse:
        return layout("Agent access", "agents", agents_content(request.app.state, request.query_params.get("ref")))

    def static_asset(request: Request) -> Response:
        name = request.url.path.rsplit("/", 1)[-1]
        media_type = "text/css" if name.endswith(".css") else "text/javascript"
        return Response(Path(__file__).with_name(name).read_bytes(), media_type=media_type, headers=SECURITY_HEADERS)

    app = Starlette(
        routes=[
            Route(BASE, redirect), Route(link(""), overview), Route(link("memories"), memories),
            Route(link("memory"), memory_detail), Route(link("missions"), missions),
            Route(link("mission"), mission_detail), Route(link("dashboard.css"), static_asset),
            Route(link("connect.js"), static_asset), Route(link("connect"), connect_page),
            Route(link("agents"), agents), Route(link("agents/{operation}"), change_access, methods=["POST"]),
            Route(link("connect/copy"), connect_copy, methods=["POST"]),
        ],
        lifespan=lifespan,
        exception_handlers={HTTPException: error},
    )
    app.state.access = AccessDirectory.configured()
    if app.state.access and not (mcp_url or mcp_oauth_url):
        raise ValueError("Agent access requires a configured public MCP URL for origin checks")
    app.state.credentials = CredentialVault.configured()
    if app.state.credentials:
        if not (mcp_url or mcp_oauth_url):
            raise ValueError("Credential management requires a configured HTTPS origin")
        if app.state.credentials.catalog and not (app.state.access and app.state.access.managed):
            raise ValueError("Credential hints require managed access")
        app.state.credentials.entries()  # Do not silently create or replace a missing store.

        def credentials(request: Request) -> HTMLResponse:
            return layout("Credentials", "credentials", credential_view.content(request.app.state))

        app.add_route(credential_view.PATH, credentials)
        app.add_route(credential_view.PATH + "/{operation}", credential_view.change, methods=["POST"])
    app.state.confirmation_key = secrets.token_bytes(32)
    path_setting = os.environ.get("VAULT_ZETA_RECOVERY_STATUS")
    app.state.recovery_status = Path(path_setting) if path_setting else None
    if app.state.recovery_status and not app.state.recovery_status.is_absolute():
        raise ValueError("Configure an absolute recovery status file")
    app.state.mcp_url = mcp_url
    app.state.mcp_token_file = mcp_token_file
    app.state.mcp_oauth_url = mcp_oauth_url
    app.add_middleware(OwnerAccess, credential=base64.b64encode(f"{username}:{password}".encode()))
    return app


def main() -> None:
    import uvicorn

    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--db", required=True)
    parser.add_argument("--username", required=True)
    parser.add_argument("--password-file", type=Path, required=True)
    parser.add_argument("--mcp-url")
    parser.add_argument("--mcp-oauth-url")
    parser.add_argument("--mcp-token-file", type=Path)
    parser.add_argument("--port", type=int, default=14873)
    args = parser.parse_args()
    app = create_dashboard(
        args.db, username=args.username, password=args.password_file.read_text().strip(),
        mcp_url=args.mcp_url, mcp_token_file=args.mcp_token_file, mcp_oauth_url=args.mcp_oauth_url,
    )
    if app.state.access or app.state.credentials:
        configure_audit()
    uvicorn.run(app, host="127.0.0.1", port=args.port, access_log=False)


if __name__ == "__main__":
    main()
