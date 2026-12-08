"""Protected resource discovery and token verification for the OAuth MCP endpoint."""

from dataclasses import dataclass, field
from pathlib import Path
from urllib.parse import urlsplit

import jwt
from starlette.datastructures import Headers
from starlette.responses import JSONResponse, PlainTextResponse
from starlette.types import ASGIApp, Receive, Scope, Send

READ_SCOPE = "vault:read"
READ_TOOLS = frozenset({
    "memory_search", "memory_search_explain", "memory_list", "memory_lineage", "context_pack",
    "entity_get_memories", "task_list", "event_list", "mission_load", "mission_replay_events",
})


@dataclass(frozen=True)
class OAuthResource:
    issuer: str
    resource: str
    key: jwt.PyJWK = field(repr=False)

    @classmethod
    def load(cls, issuer: str, resource: str, public_key: Path):
        origin = urlsplit(issuer)
        url = urlsplit(resource)
        if (
            origin.scheme != "https" or not origin.hostname or origin.path
            or url.scheme != "https" or origin.netloc != url.netloc or not url.path.startswith("/mcp/")
            or any(parsed.username is not None or parsed.query or parsed.fragment for parsed in (origin, url))
        ):
            raise ValueError("OAuth issuer and resource must use the same HTTPS origin and a dedicated MCP path")
        return cls(issuer, resource, jwt.PyJWK.from_json(public_key.read_text(), algorithm="RS256"))

    @property
    def metadata_path(self) -> str:
        return "/.well-known/oauth-protected-resource" + urlsplit(self.resource).path

    @property
    def challenge(self) -> str:
        return f'Bearer resource_metadata="{self.issuer}{self.metadata_path}", scope="{READ_SCOPE}"'

    async def metadata(self, request):
        return JSONResponse({
            "resource": self.resource,
            "authorization_servers": [self.issuer],
            "bearer_methods_supported": ["header"],
            "scopes_supported": [READ_SCOPE],
            "resource_name": "Vault Zeta",
        })

    def check(self, token: str) -> int:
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
        return 200 if isinstance(scopes, str) and READ_SCOPE in scopes.split() else 403


class OAuthAccess:
    def __init__(self, app: ASGIApp, *, settings: OAuthResource) -> None:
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
                status = self.settings.check(token)
        if status == 200:
            await self.app(scope, receive, send)
            return
        challenge = self.settings.challenge
        if status == 403:
            challenge += ', error="insufficient_scope"'
        response = PlainTextResponse(
            "Authentication required" if status == 401 else "Insufficient scope",
            status_code=status, headers={"WWW-Authenticate": challenge, "Cache-Control": "no-store"},
        )
        await response(scope, receive, send)
