"""Owner controls for the access directory. No memory database writes."""

import hmac
import json
import time
from datetime import UTC, datetime
from html import escape
from urllib.parse import urlsplit

from starlette.exceptions import HTTPException
from starlette.responses import JSONResponse


def stamp(value):
    if not value:
        return "No activity recorded"
    date = datetime.fromtimestamp(value, UTC)
    return f'<time datetime="{date.isoformat()}">{date:%d %b %Y, %H:%M} UTC</time>'


def confirmation(state, row):
    # Bind the confirmation to this credential and its displayed authority, never a row number.
    fields = ["key", "name", "method", "scope", "permissions"]
    message = json.dumps([row[k] for k in fields]).encode()
    return hmac.digest(state.confirmation_key, message, "sha256").hex()


def inventory(state):
    try:
        return list(state.access.inventory().values())
    except (OSError, ValueError, KeyError, TypeError, AttributeError) as exc:
        raise HTTPException(503, "Agent inventory unavailable. Check the access directory.") from exc


def inactive(row, now):
    return bool(row["revoked"] or row.get("disabled") or (row.get("expires") and row["expires"] <= now))


def render_row(state, row, now):
    name, method = escape(row["name"]), escape(row["method"])
    oauth = method == "OAuth"
    disabled = inactive(row, now)
    if row["revoked"] or row.get("disabled"):
        status = "Revoked"
        detail = stamp(row["revoked"]) if row["revoked"] else "Disabled by operator"
    elif disabled:
        status, detail = "Expired", stamp(row["expires"])
    elif oauth:
        if (row.get("renew") or 0) > now:
            status = "Renewable"
            detail = "Until " + stamp(row["renew"])
        else:
            status = "No renewal available"
            detail = "Sign in again when access expires"
        if row.get("renewed"):
            detail += "<br>Last renewed " + stamp(row["renewed"])
        else:
            detail += "<br>No renewal recorded"
    else:
        status = "Manual rotation"
        detail = "Expires " + stamp(row["expires"]) if row.get("expires") else "No scheduled expiry"

    activity = stamp(row["activity"])
    if row["activity"]:
        seconds = max(0, now - row["activity"])
        if seconds < 60:
            age = "Just now"
        elif seconds < 3600:
            age = f"{seconds // 60} min ago"
        elif seconds < 86400:
            age = f"{seconds // 3600} h ago"
        else:
            age = f"{seconds // 86400} d ago"
        activity = f"{age}<small>{activity}</small>"
    action = ""
    if not disabled:
        impact = ("This blocks new requests and renewal for this grant. Other grants stay active." if oauth
                  else "Every app using this credential will lose access. A replacement requires a new token.")
        action = (
            f'<button class="revoke" data-confirm="{confirmation(state, row)}" data-impact="{impact}" '
            f'aria-label="Revoke {name} access">Revoke</button>'
        )
    tone = "off" if disabled else ("good" if status == "Renewable" else "warn" if oauth else "plain")
    issued = f'<small>Granted {stamp(row["issued"])}</small>' if row.get("issued") else ""
    reference = escape(row["key"][-8:])
    return (
        f'<tr><th scope="row"><strong>{name}</strong><small>{method} · {reference}</small>{issued}</th>'
        f'<td data-label="Permissions">{escape(row["permissions"])}<small>{escape(row["scope"])}</small></td>'
        f'<td data-label="Last activity">{activity}</td>'
        f'<td data-label="Renewal"><span class="state {tone}">{status}</span><small>{detail}</small></td>'
        f'<td>{action}</td></tr>'
    )


def agents_content(state):
    intro = ('<h1>Agent access</h1><p class="lead">Review permissions and manage the credentials that connect '
             'AI apps to this vault.</p>')
    if not state.access:
        return intro + '<section class="panel"><h2>Tracking is off</h2><p class="empty">Configure the shared access directory on the dashboard, OAuth issuer and MCP listeners.</p></section>'
    now = int(time.time())
    rows = inventory(state)
    rows.sort(key=lambda r: (inactive(r, now), -(r["activity"] or 0), r["name"]))
    count = sum(not inactive(row, now) for row in rows)
    body = "".join(render_row(state, row, now) for row in rows)
    if not body:
        body = '<tr><td colspan="5">No registered credentials yet.</td></tr>'
    return intro + (
        f'<div class="access-head"><h2>Connections <span class="badge">{len(rows)}</span></h2>'
        f'<span>{count} unrevoked · {len(rows) - count} inactive</span>'
        '<a href="/dashboard/agents">Refresh</a></div>'
        '<div class="access-list"><table aria-label="Agent connections"><thead><tr><th>Agent</th>'
        '<th>Permissions</th><th>Last activity</th><th>OAuth renewal</th><th>Access</th></tr></thead>'
        f'<tbody>{body}</tbody></table></div>'
        '<p class="access-note">Last activity shows the latest authenticated MCP request. '
        'A shared token represents all apps that use it. Each OAuth row represents one consent grant. '
        'Renewable means a refresh token is available. Last renewed shows a successful exchange.</p>'
        '<dialog id="revoke-dialog" aria-labelledby="revoke-title"><h2 id="revoke-title">Revoke access?</h2>'
        '<p class="summary" id="revoke-target"></p><p class="summary" id="revoke-impact"></p>'
        '<p role="alert" id="revoke-error"></p><div class="actions"><button class="secondary" id="cancel" '
        'autofocus>Cancel</button><button id="confirm-revoke">Revoke access</button></div></dialog>'
    )


async def revoke_access(request):
    state = request.app.state
    origin = urlsplit(state.mcp_url or state.mcp_oauth_url or "")
    if not state.access or not origin.netloc:
        raise HTTPException(503, "Access management requires a configured MCP origin and access directory")
    if request.headers.getlist("origin") != [f"{origin.scheme}://{origin.netloc}"]:
        raise HTTPException(403, "Origin rejected")
    if request.headers.get("content-type", "").split(";")[0] != "application/json":
        raise HTTPException(415, "JSON required")
    try:
        payload = await request.json()
    except ValueError as exc:
        raise HTTPException(400, "Invalid request") from exc
    code = payload.get("confirm") if isinstance(payload, dict) else None
    if not isinstance(code, str) or not code.isascii() or len(code) != 64:
        raise HTTPException(400, "Confirmation required")
    for row in inventory(state):
        if hmac.compare_digest(confirmation(state, row), code) and not inactive(row, time.time()):
            try:
                if state.access.revoke(row["key"]):
                    return JSONResponse({"revoked": True}, headers={"Cache-Control": "no-store"})
            except OSError as exc:
                raise HTTPException(503, "Could not revoke access") from exc
    raise HTTPException(409, "Connection changed. Refresh the list.")
