"""Owner-only credential forms. Responses contain usage and state only."""

import hmac
import json
import time
from html import escape
from urllib.parse import urlsplit

from starlette.exceptions import HTTPException
from starlette.responses import JSONResponse
from starlette.concurrency import run_in_threadpool

from .agents_view import inactive, inventory, stamp
from .credential_hints import Target, audience
from .credentials import Changed, Material

PATH = "/dashboard/credentials"


def _confirm(state, operation, ref="", revision=0):
    message = f"credential/{operation}/{ref}/{revision}".encode()
    return hmac.digest(state.confirmation_key, message, "sha256").hex()


def _readers(state):
    if not state.credentials.catalog:
        return {}
    now = time.time()
    readers = {}
    for row in inventory(state):
        policy = row.get("approval")
        if (
            not policy
            or not policy.project
            or policy.until <= now
            or inactive(row, now)
            or "memory.read" not in policy.actions
        ):
            continue
        name = f"{row['name']} · {row['method']} · {row['key'][-8:]}"
        readers[audience(row["key"], policy.revision)] = (policy.project, name)
    return readers


def _form(state, operation, entry=None):
    ref, revision = (entry.id, entry.revision) if entry else ("", 0)
    token = _confirm(state, operation, ref, revision)
    return (
        f'<form method="post" action="{PATH}/{operation}" autocomplete="off" class="credential-form" '
        f'data-ref="{ref}" data-version="{revision}" data-confirm="{token}">'
    )


def _submit(label, style=""):
    return (
        f'<p class="off" role="alert"></p><div class="actions">'
        f'<button type="submit" class="{style}">{label}</button></div></form>'
    )


MATERIAL = """
<label>Account or client ID (optional)
<input name="account" autocomplete="off" spellcheck="false" maxlength="256"></label>
<label>Secret value
<input name="secret" type="password" required autocomplete="new-password" maxlength="4096"></label>
<label>Expires at (local time)<input name="expires" type="datetime-local" required></label>
<p class="access-note">The account and secret stay private. You cannot display them here after saving.</p>
"""

USAGE = """
<p class="access-note">Only include information you could share with an agent.
Keep secrets out of the labels and URL.</p>
<div class="credential-fields">
<label>Service<input name="service" required maxlength="64" placeholder="Issue tracker"></label>
<label>Project<input name="project" required maxlength="200" placeholder="team/atlas"></label>
<label>Environment<select name="environment" required>
<option value="">Choose environment</option><option>development</option><option>test</option>
<option>staging</option><option>production</option></select></label>
<label>Credential type<select name="kind">
<option value="api-key">API key</option><option value="bearer">Bearer token</option>
<option value="password">Password</option><option value="client-secret">Client secret</option>
</select></label></div>
<label>Exact HTTPS destination<input name="destination" type="url" required spellcheck="false"
 placeholder="https://api.example.com/v1/issues" maxlength="300"></label>
<label>Intended use<input name="purpose" required maxlength="96" placeholder="Read open issues"></label>
"""


def _card(state, entry, readers):
    target = entry.target
    status = entry.state
    style = {"Active": "good", "Retired": "off", "Expired": "warn"}[status]
    choices = {tag: name for tag, (project, name) in readers.items() if project == target.project}
    count = len(choices.keys() & set(entry.audience)) if status == "Active" else 0
    visibility = f"Usage shared with {count}" if count else "Private"
    card = (
        f'<article class="panel credential-card" id="credential-{entry.id}">'
        f'<div class="credential-head"><h2>{escape(target.service)}</h2>'
        f'<span class="state {style}">{status}</span></div>'
        f'<p class="summary">{escape(target.project)} · {target.environment} · {target.kind}</p>'
        f'<p class="credential-use">{escape(target.purpose)}</p>'
        f'<code>{escape(target.destination)}</code><dl class="facts">'
        f"<div><dt>Expires</dt><dd>{stamp(entry.expires)}</dd></div>"
        f"<div><dt>Usage details</dt><dd>{visibility}</dd></div></dl>"
        f'<p class="access-note">Version {entry.revision} · {stamp(entry.updated)}<br>Reference {entry.id}</p>'
    )
    if status == "Retired":
        return card + "</article>"
    if state.credentials.catalog and status == "Active":
        card += (
            "<details><summary>Share usage details</summary>"
            '<p class="access-note">Selected readers can see the service, project, environment, type, '
            "purpose, destination, reference and expiry. This does not authorize a login.</p>"
        )
        if choices or entry.audience:
            card += _form(state, "share", entry)
            for tag, name in choices.items():
                checked = " checked" if tag in entry.audience else ""
                card += (
                    f'<label class="check"><input type="checkbox" name="share" value="{tag}"'
                    f"{checked}>{escape(name)}</label>"
                )
            card += _submit("Save sharing", "secondary")
        else:
            card += '<p class="empty">No approved readers for this exact project.</p>'
        card += "</details>"
    return (
        card + "<details><summary>Rotate credential</summary>"
        '<p class="access-note">Enter the replacement from your provider. This clears sharing. '
        "The project and destination stay fixed.</p>"
        + _form(state, "rotate", entry)
        + MATERIAL
        + _submit("Replace credential")
        + "</details>"
        '<details><summary class="off">Retire credential</summary>'
        '<p class="access-note">Removes the stored value and usage sharing. Revoke the original '
        "at the provider separately.</p>"
        + _form(state, "retire", entry)
        + _submit("Confirm retirement", "revoke")
        + "</details></article>"
    )


def content(state):
    try:
        entries = state.credentials.entries()
    except (OSError, ValueError):
        raise HTTPException(503, "Credential store unavailable") from None
    readers = _readers(state)
    cards = "".join(_card(state, entry, readers) for entry in entries)
    return (
        '<div class="credential-head"><h1>Credentials</h1>'
        '<button type="button" id="new-credential">Add credential</button></div>'
        '<p class="lead">Keep secrets separate from memory. Each credential belongs to one project, '
        "environment and destination.</p>"
        '<dialog id="credential-dialog" aria-labelledby="credential-title">'
        '<div class="credential-head"><h2 id="credential-title">Add credential</h2>'
        '<button type="button" id="cancel-credential" class="secondary">Cancel</button></div>'
        + _form(state, "create")
        + USAGE
        + MATERIAL
        + _submit("Save privately")
        + "</dialog>"
        "<noscript>Enable JavaScript to manage credentials.</noscript>"
        '<label class="credential-search">Find a credential'
        '<input type="search" id="credential-search" placeholder="Service, project, purpose or destination">'
        '</label><div class="panels" id="credential-list">'
        + cards
        + "</div>"
        + (
            '<p id="no-credentials" class="empty" hidden>No matching credentials.</p>'
            if cards
            else '<section class="panel"><h2>No credentials yet</h2><p class="empty">'
            "Add a password, API key, bearer token or client secret. Only you can manage it.</p></section>"
        )
    )


def _change(state, operation, data):
    if not isinstance(data, dict):
        raise ValueError
    ref = data.pop("ref")
    revision = data.pop("revision")
    code = data.pop("confirm")
    if (
        not isinstance(ref, str)
        or not ref.isascii()
        or type(revision) is not int
        or not isinstance(code, str)
        or not code.isascii()
        or not hmac.compare_digest(code, _confirm(state, operation, ref, revision))
    ):
        raise HTTPException(409, "Reload credentials before editing.")
    params = {}
    if operation == "create":
        params["target"] = Target.model_validate(data.pop("target"))
    else:
        params.update(ref=ref, revision=revision)
    if operation in ("create", "rotate"):
        params.update(material=Material.model_validate(data.pop("material")), expires=data.pop("expires"))
    if operation == "share":
        selected = data.pop("share")
        if not isinstance(selected, list) or not all(isinstance(x, str) for x in selected):
            raise ValueError
        if selected:
            entry = next((e for e in state.credentials.entries() if e.id == ref), None)
            readers = _readers(state)
            if not entry or any(x not in readers or readers[x][0] != entry.target.project for x in selected):
                raise Changed
        params["share"] = sorted(set(selected))
    if data:
        raise ValueError
    return state.credentials.change(operation, **params)


async def change(request):
    state = request.app.state
    operation = request.path_params["operation"]
    if operation not in ("create", "rotate", "retire", "share"):
        raise HTTPException(404)
    origin = urlsplit(state.mcp_url or state.mcp_oauth_url)
    if request.headers.getlist("origin") != [f"https://{origin.netloc}"]:
        raise HTTPException(403, "Origin rejected")
    if request.headers.getlist("content-type") != ["application/json"]:
        raise HTTPException(415, "JSON required")
    raw = bytearray()
    async for chunk in request.stream():
        if len(raw) + len(chunk) > 32768:
            raise HTTPException(413, "Request too large")
        raw.extend(chunk)
    try:
        ref = await run_in_threadpool(_change, state, operation, json.loads(raw))
    except Changed:
        raise HTTPException(409, "Duplicate, stale or no longer approved") from None
    except (KeyError, ValueError, TypeError, RecursionError, OverflowError):
        raise HTTPException(400, "Check the usage, value and expiry") from None
    except OSError:
        raise HTTPException(503, "Save unconfirmed. Refresh and check the credential.") from None
    return JSONResponse({"saved": True, "ref": ref}, headers={"Cache-Control": "no-store"})
