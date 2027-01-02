"""Protected resource discovery and token verification for the OAuth MCP endpoint."""

import hashlib
import json
import os
import re
from dataclasses import dataclass, field
from pathlib import Path
from urllib.parse import urlsplit

import jwt
from starlette.datastructures import Headers
from starlette.responses import JSONResponse, PlainTextResponse
from starlette.types import ASGIApp, Receive, Scope, Send

READ_SCOPE = "vault:read"
WRITE_SCOPE = "vault:write"
WRITE_TOOLS = frozenset({"memory_store", "memory_batch_store", "memory_update"})
OAUTH_WRITE_SCOPE_PATTERN = re.compile(r"[A-Za-z0-9][A-Za-z0-9._:/-]{0,199}")


READ_TOOLS = frozenset({
    "memory_search", "memory_search_explain", "memory_list", "memory_lineage", "context_pack",
    "entity_get_memories", "task_list", "event_list", "mission_load", "mission_replay_events",
})


def write_resource(issuer: str, memory_scope: str) -> str:
    if not OAUTH_WRITE_SCOPE_PATTERN.fullmatch(memory_scope):
        raise ValueError("OAuth write memory scope must use 1 to 200 ASCII scope characters")
    return issuer + "/mcp/oauth-write/" + hashlib.sha256(memory_scope.encode()).hexdigest()


@dataclass(frozen=True)
class OAuthResource:
    issuer: str
    resource: str
    key: jwt.PyJWK = field(repr=False)
    write_memory_scope: str | None = None

    @classmethod
    def load(cls, issuer: str, resource: str, public_key: Path, *, write_memory_scope: str | None = None):
        origin = urlsplit(issuer)
        url = urlsplit(resource)
        if (
            origin.scheme != "https" or not origin.hostname or origin.path
            or url.scheme != "https" or origin.netloc != url.netloc or not url.path.startswith("/mcp/")
            or any(parsed.username is not None or parsed.query or parsed.fragment for parsed in (origin, url))
        ):
            raise ValueError("OAuth issuer and resource must use the same HTTPS origin and a dedicated MCP path")
        if resource == issuer + "/mcp/connect":
            if (not write_memory_scope or not OAUTH_WRITE_SCOPE_PATTERN.fullmatch(write_memory_scope)
                    or os.environ.get("VAULT_ZETA_CONNECT_PROJECT") != write_memory_scope):
                raise ValueError("Connect requires the same project on the listener and issuer")
        elif write_memory_scope is not None and resource != write_resource(issuer, write_memory_scope):
            raise ValueError("OAuth write resource must use the URL bound to its exact memory scope")
        if write_memory_scope is None and url.path.startswith("/mcp/oauth-write/"):
            raise ValueError("The scoped OAuth write resource requires an explicit memory scope")
        material = json.loads(public_key.read_text(encoding="utf-8"))
        if (not isinstance(material, dict) or material.get("kty") != "RSA"
                or material.get("alg", "RS256") != "RS256" or material.get("use", "sig") != "sig"
                or any(key in material for key in ("d", "p", "q", "dp", "dq", "qi", "oth"))
                or not all(isinstance(material.get(key), str) and material[key] for key in ("n", "e"))):
            raise ValueError("OAuth requires an RSA public signature verification key")
        try:
            key = jwt.PyJWK.from_dict(material, algorithm="RS256")
        except (jwt.PyJWTError, ValueError, OverflowError):
            raise ValueError("Invalid OAuth public verification key") from None
        return cls(issuer, resource, key, write_memory_scope)

    @property
    def connect(self) -> bool:
        return self.resource == self.issuer + "/mcp/connect"

    @property
    def required_scopes(self) -> list[str]:
        return [READ_SCOPE, WRITE_SCOPE] if self.write_memory_scope is not None else [READ_SCOPE]

    @property
    def metadata_path(self) -> str:
        return "/.well-known/oauth-protected-resource" + urlsplit(self.resource).path

    @property
    def challenge(self) -> str:
        scope = " ".join(self.required_scopes)
        return f'Bearer resource_metadata="{self.issuer}{self.metadata_path}", scope="{scope}"'

    async def metadata(self, request):
        return JSONResponse({
            "resource": self.resource,
            "authorization_servers": [self.issuer],
            "bearer_methods_supported": ["header"],
            "scopes_supported": self.required_scopes,
            "resource_name": "Vault Zeta",
        })

    def check(self, token: str, access=None, request=None) -> int:
        try:
            decoded = jwt.decode_complete(
                token, self.key, algorithms=["RS256"], audience=self.resource, issuer=self.issuer,
                options={"require": ["iss", "aud", "sub", "iat", "exp"], "strict_aud": True},
            )
        except jwt.InvalidTokenError:
            return 401
        claims = decoded["payload"]
        if decoded["header"].get("typ") != "at+jwt" or claims["sub"] != "vault-owner":
            return 401
        scopes = claims.get("scope", "")
        required = {READ_SCOPE} if self.connect else set(self.required_scopes)
        if not isinstance(scopes, str) or not required <= set(scopes.split()):
            return 403
        decision = claims.get("vz_connect")
        if self.connect:
            if not access or not access.managed or not isinstance(decision, dict):
                return 401
            if WRITE_SCOPE not in scopes.split() and decision.get("actions") != ["memory.read"]:
                return 403
        elif decision is not None:
            return 401
        if access:
            key = claims.get("vz_grant")
            if not isinstance(key, str) or not key.startswith("oauth-") or not access.admit(
                key, request, write_scope=self.write_memory_scope, decision=decision
            ):
                return 403 if request and request.get("vault.approval_required") else 401
        return 200


class OAuthAccess:
    def __init__(self, app: ASGIApp, *, settings: OAuthResource, access=None) -> None:
        self.access = access
        self.app = app
        self.settings = settings

    async def __call__(self, scope: Scope, receive: Receive, send: Send) -> None:
        if scope["type"] != "http" or scope["path"] in (
            self.settings.metadata_path, "/.well-known/oauth-protected-resource",
        ):
            await self.app(scope, receive, send)
            return
        authorization = Headers(scope=scope).getlist("authorization")
        status = 401
        if len(authorization) == 1:
            scheme, _, token = authorization[0].partition(" ")
            if scheme.lower() == "bearer" and token:
                status = self.settings.check(token, self.access, scope)
        if status == 200:
            await self.app(scope, receive, send)
            return
        if scope.get("vault.approval_required"):
            # A fresh access token cannot grant owner approval.
            await PlainTextResponse("Owner approval required", status_code=403,
                                    headers={"Cache-Control": "no-store"})(scope, receive, send)
            return
        challenge = self.settings.challenge
        if status == 403:
            challenge += ', error="insufficient_scope"'
        response = PlainTextResponse(
            "Authentication required" if status == 401 else "Insufficient scope",
            status_code=status, headers={"WWW-Authenticate": challenge, "Cache-Control": "no-store"},
        )
        await response(scope, receive, send)
