"""Owner controls for the access directory. No memory database writes."""

import hmac
import json
import sqlite3
import time
from datetime import UTC, datetime
from html import escape
from urllib.parse import urlsplit

from starlette.exceptions import HTTPException
from starlette.responses import JSONResponse

from . import history


def stamp(value):
    if not value:
        return "No activity recorded"
    date = datetime.fromtimestamp(value, UTC)
    return f'<time datetime="{date.isoformat()}">{date:%d %b %Y, %H:%M} UTC</time>'


def confirmation(state, row, purpose="revoke"):
    # Bind the confirmation to this credential and its displayed authority, never a row number.
    fields = ["key", "name", "method", "scope", "permissions"]
    policy = row.get("approval")
    message = json.dumps([purpose, row.get("binding"), policy.revision if policy else None,
                          *[row[k] for k in fields]]).encode()
    return hmac.digest(state.confirmation_key, message, "sha256").hex()


def inventory(state):
    try:
        return list(state.access.inventory().values())
    except (OSError, ValueError, KeyError, TypeError, AttributeError) as exc:
        raise HTTPException(503, "Agent inventory unavailable. Check the access directory.") from exc


def inactive(row, now):
    return bool(row["revoked"] or row.get("disabled") or (row.get("expires") and row["expires"] <= now))


def deadline(row, now):
    """Show only the first actionable deadline. Token rotation is independent of consent."""
    if row["revoked"] or row.get("disabled") or row.get("unavailable"):
        return None
    approval = row.get("approval")
    ends = row.get("expires")
    oauth = row["method"] == "OAuth"
    if ends and (not approval or ends <= approval.until):
        label = "Consent" if oauth else "Credential"
        advice = "Sign in again and approve the new grant." if oauth else "Issue a replacement credential."
    elif approval:
        ends, label, advice = approval.until, "Approval", "Review the deadline in Agents."
    else:
        return None
    if oauth and approval and row.get("renew") and now < row["renew"] < ends:
        ends, label, advice = row["renew"], "Renewal window", "Check token renewal before signing in again."
    remaining = ends - now
    if remaining > 7 * 86400:
        return None
    if remaining <= 0:
        return ends, f"{label} expired", advice
    window = "24 hours" if remaining <= 86400 else "3 days" if remaining <= 3 * 86400 else "7 days"
    return ends, f"{label} ends within {window}", advice


def connector(row):
    if "connect" in row:
        return "Approved at sign-in"
    if row["method"] != "OAuth":
        return "Dedicated credential"
    if row.get("write_scope"):
        return "Project connector"
    return "Reader"


def expiry_panel(rows, now, *, overview=False):
    due = [(notice, row) for row in rows if (notice := deadline(row, now))]
    if not due:
        return ""
    due.sort(key=lambda item: item[0][0])
    items = ""
    for (ends, title, hint), row in due[:3] if overview else due:
        anchor = "/dashboard/agents" if overview else ""
        items += (
            f'<li><a href="{anchor}#access-{row["key"][-16:]}">{escape(row["name"])} · '
            f'{connector(row)} · {row["key"][-8:]}</a> — {title}'
            f'<span>{stamp(ends)} · {hint}</span></li>'
        )
    more = '<a class="panel-link" href="/dashboard/agents">Review all access →</a>' if overview else ""
    return (f'<section class="panel notices"><h2 class="warn">Access deadlines ({len(due)})</h2>'
            f'<ul class="records">{items}</ul>{more}</section>')


def history_panel(state, rows, ref):
    if not state.access.history:
        return ""
    try:
        events, alerts = history.recent(state.access.history, ref)
    except ValueError as exc:
        raise HTTPException(400, "Invalid connection reference") from exc
    except (OSError, sqlite3.Error):
        return '<p role="alert" class="off">Access history unavailable. Check audit storage.</p>'
    names = {r["key"][-16:]: escape(r["name"]) for r in rows}

    def label(key):
        return f'{names.get(key, "Previous credential")} · {escape(key[-8:])}'

    warnings = "".join(
        f'<p class="warn">{label(key)} · {n} denied requests in 10 minutes. Check connector and permissions.</p>'
        for key, n in alerts
    )
    items = "".join(
        f'<li>{escape(event)} · {label(key)}<span>{stamp(at)} · {role} · {escape(detail)}</span></li>'
        for at, _, role, key, event, detail in events
    )
    title = "Recent access" if not ref else "History for " + label(ref)
    reset = '<a href="/dashboard/agents#history">All credentials</a>' if ref else ""
    return (
        f'<section id="history" class="panel notices"><h2>{title}</h2>{reset}{warnings}'
        '<p class="access-note">Latest 50 events. A tool request shows dispatch. Its result may still fail.</p>'
        f'<ol class="records">{items or "<li>No events yet.</li>"}</ol></section>'
    )


def permission_settings(state, row, now):
    if row.get("unavailable"):
        return "Access settings unavailable. Check registration and policy."
    approval = row["approval"]
    if not approval:
        summary = "Awaiting approval"
    elif approval.until <= now:
        summary = "Approval expired"
    else:
        summary = ", ".join(sorted(approval.actions)) or "Identity and health only"
    scope = row["scope"]
    if approval and not row["project"] and approval.project:
        scope = approval.project
    if row.get("pin") and approval and "memory.pin" in approval.actions:
        scope += " + one pinned read"
    detail = f'{escape(summary)}<small>{escape(scope)}</small>'
    if approval:
        detail += f'<small>Access until {stamp(approval.until)}</small>'
    if inactive(row, now):
        return detail
    if "connect" in row:
        return detail + "<small>To change access, revoke this connection and sign in again.</small>"
    settings = {
        "confirm": confirmation(state, row, "permissions"), "principal": row["principal"],
        "ceiling": row["ceiling"], "fixed": row["project"], "expires": row["expires"],
        "scope": row["scope"], "pin": bool(row.get("pin")),
        "project": approval.project if approval else row["project"],
        "actions": sorted(approval.actions) if approval else [],
        "until": approval.until if approval and approval.until > now else None,
    }
    if (approval and now < approval.until < now + 365 * 86400
            and (not row["expires"] or approval.until < row["expires"])):
        settings["renew"] = confirmation(state, row, "renew")
        detail += '<button class="secondary edit-access" data-renew>Extend approval</button>'
    return detail + (
        f'<button class="secondary edit-access" data-policy="{escape(json.dumps(settings))}" '
        f'aria-label="Edit {escape(row["name"])} permissions">Edit permissions</button>'
    )


POLICY_DIALOG = """
<dialog id="policy-dialog" aria-labelledby="policy-heading">
<form id="policy-form">
<h2 id="policy-heading">Edit permissions</h2>
<p id="policy-target"></p>
<fieldset><legend>Allowed operations</legend><div id="policy-actions"></div></fieldset>
<label>Memory project<input id="policy-project" maxlength="200" placeholder="All projects"></label>
<small id="policy-note"></small>
<label>Access ends (local time)<input id="policy-until" type="datetime-local" step="1" required></label>
<p role="alert" id="policy-error"></p>
<div class="actions"><button type="button" class="secondary" id="cancel-policy">Cancel</button>
<button type="submit" id="save-policy">Save permissions</button></div>
</form></dialog>
"""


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
    permissions = (permission_settings(state, row, now) if state.access.managed
                   else f'{escape(row["permissions"])}<small>{escape(row["scope"])}</small>')
    trail = (f'<a class="panel-link" href="/dashboard/agents?ref={row["key"][-16:]}#history">History</a>'
             if state.access.history else "")
    kind = f"<small>{connector(row)}</small>" if state.access.managed else ""
    return (
        f'<tr id="access-{row["key"][-16:]}"><th scope="row"><strong>{name}</strong><small>{method} · {reference}</small>{kind}{issued}{trail}</th>'
        f'<td data-label="Permissions">{permissions}</td>'
        f'<td data-label="Last activity">{activity}</td>'
        f'<td data-label="Renewal"><span class="state {tone}">{status}</span><small>{detail}</small></td>'
        f'<td>{action}</td></tr>'
    )


def agents_content(state, ref=None):
    intro = ('<h1>Agent access</h1><p class="lead">Review permissions and manage the credentials that connect '
             'AI apps to this vault.</p>')
    if not state.access:
        return intro + '<section class="panel"><h2>Tracking is off</h2><p class="empty">Configure the shared access directory on the dashboard, OAuth issuer and MCP listeners.</p></section>'
    now = int(time.time())
    if state.access.managed:
        intro += ('<p class="access-note">New connections require your approval. Changes apply to the next '
                  'request. OAuth renewal cannot extend an approval.</p>' + POLICY_DIALOG)
    rows = inventory(state)
    if state.access.managed:
        intro += expiry_panel(rows, now) + '<p class="access-note"><a href="/dashboard/connect">Choose the right connector →</a></p>'
    if state.access.history:
        intro += '<a class="panel-link" href="#history">Review access history ↓</a>'
    rows.sort(key=lambda r: (inactive(r, now), -(r["activity"] or 0), r["name"]))
    count = sum(not inactive(row, now) for row in rows)
    totals = f"{count} unrevoked · {len(rows) - count} inactive"
    if state.access.managed:
        approved = sum(bool(not inactive(row, now) and row["approval"] and row["approval"].until > now)
                       for row in rows)
        totals = f"{approved} approved · {len(rows) - approved} without access"
    body = "".join(render_row(state, row, now) for row in rows)
    if not body:
        body = '<tr><td colspan="5">No registered credentials yet.</td></tr>'
    return intro + (
        f'<div class="access-head"><h2>Connections <span class="badge">{len(rows)}</span></h2>'
        f'<span>{totals}</span>'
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
        + history_panel(state, rows, ref)
    )


async def change_access(request):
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
    purpose = request.path_params["operation"]
    if purpose not in ("permissions", "revoke", "renew"):
        raise HTTPException(404)
    if purpose != "revoke" and not state.access.managed:
        raise HTTPException(403, "Managed access is off")
    # Single dashboard worker. No await between checking the revision and atomic replacement.
    for row in inventory(state):
        if hmac.compare_digest(confirmation(state, row, purpose), code) and not inactive(row, time.time()):
            try:
                if purpose == "renew":
                    existing = row.get("approval")
                    if not existing or existing.until <= time.time():
                        raise HTTPException(409, "Review expired permissions before granting access again.")
                    if (set(payload) != {"confirm", "until"} or type(payload["until"]) is not int
                            or payload["until"] <= existing.until):
                        raise ValueError("Deadline must increase")
                    state.access.approve(row, sorted(existing.actions), existing.project,
                                         payload["until"], renewal=True)
                    return JSONResponse({"saved": True}, headers={"Cache-Control": "no-store"})
                if purpose == "permissions":
                    if row.get("unavailable") or set(payload) != {"confirm", "actions", "project", "until"}:
                        raise ValueError("Invalid fields")
                    state.access.approve(row, payload["actions"], payload["project"], payload["until"])
                    return JSONResponse({"saved": True}, headers={"Cache-Control": "no-store"})
                if state.access.revoke(row["key"]):
                    return JSONResponse({"revoked": True}, headers={"Cache-Control": "no-store"})
            except ValueError as exc:
                raise HTTPException(400, "Invalid project, permissions or expiry") from exc
            except OSError as exc:
                raise HTTPException(503, "Update unconfirmed. Refresh and check the current permissions.") from exc
    raise HTTPException(409, "Connection changed. Refresh the list.")
