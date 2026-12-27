"""Operator-provisioned grants for dedicated Streamable HTTP agent listeners."""

import hashlib
import hmac
import json
import logging
import os
import stat
from datetime import UTC, datetime
from pathlib import Path
from typing import Annotated, Literal

from pydantic import AwareDatetime, BaseModel, ConfigDict, Field, StrictBool
from starlette.datastructures import Headers
from starlette.responses import PlainTextResponse

Label = Annotated[str, Field(pattern=r"^[A-Za-z0-9][A-Za-z0-9._:/-]{0,199}$")]
Action = Literal[
    "memory.read", "memory.write", "memory.update", "memory.delete", "mission.read", "mission.checkpoint"
]
TOOL_ACTION = {
    **dict.fromkeys(
        (
            "memory_get",
            "memory_search",
            "memory_search_explain",
            "memory_list",
            "memory_conflict_detect",
            "context_pack",
        ),
        "memory.read",
    ),
    "memory_store": "memory.write",
    "memory_batch_store": "memory.write",
    "memory_update": "memory.update",
    "memory_archive": "memory.delete",
    "memory_delete": "memory.delete",
    "mission_resume": "mission.read",
    "task_list": "mission.read",
    "mission_checkpoint": "mission.checkpoint",
}
LOG = logging.getLogger("vault_zeta.audit")


def configure_audit():
    if not LOG.handlers:
        LOG.addHandler(logging.StreamHandler())
    LOG.setLevel(logging.INFO)
    LOG.propagate = False


def audit(event, **fields):
    LOG.info(json.dumps({"event": event, **fields}, separators=(",", ":")))


class AgentGrant(BaseModel):
    model_config = ConfigDict(extra="forbid", frozen=True, hide_input_in_errors=True)
    agent: Label
    scope: Label
    mission: Label | None = None
    actions: frozenset[Action]
    expires_at: AwareDatetime
    revoked: StrictBool = False
    token_sha256: str = Field(pattern=r"^[a-f0-9]{64}$", repr=False)

    def permits(self, tool):
        return tool in {"agent_identity", "vault_health"} or TOOL_ACTION.get(tool) in self.actions


class AgentPolicy:
    def __init__(self, path: Path):
        self.path = path
        self.grant = self.load()
        if any(a.startswith("mission.") for a in self.grant.actions) and self.grant.mission is None:
            raise ValueError("Mission permissions require an exact mission ID")

    def load(self):
        # The deployment mounts the parent directory read-only for the service.
        fd = os.open(self.path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
        with os.fdopen(fd, "rb") as source:
            info = os.fstat(fd)
            if not stat.S_ISREG(info.st_mode) or info.st_mode & 0o022:
                raise ValueError("Grant must be a regular operator-controlled file")
            data = source.read(16385)
            if len(data) > 16384:
                raise ValueError("Grant file exceeds 16 KiB")
        return AgentGrant.model_validate_json(data)

    def accepts(self, token: str) -> bool:
        try:
            grant = self.load()
        except (OSError, ValueError):
            return False
        # A change in authority requires a new process and a new MCP session.
        return (
            grant == self.grant
            and not grant.revoked
            and grant.expires_at > datetime.now(UTC)
            and 32 <= len(token) <= 512
            and token.isascii()
            and hmac.compare_digest(grant.token_sha256, hashlib.sha256(token.encode()).hexdigest())
        )


class AgentAccess:
    def __init__(self, app, policy: AgentPolicy, access=None, key=None):
        self.access, self.key = access, key
        self.app, self.policy = app, policy

    async def __call__(self, scope, receive, send):
        if scope["type"] == "http":
            headers = Headers(scope=scope).getlist("authorization")
            scheme, _, value = headers[0].partition(" ") if len(headers) == 1 else ("", "", "")
            if scheme.lower() != "bearer" or not self.policy.accepts(value) or (
                self.access and not self.access.admit(self.key, scope)
            ):
                audit("authentication_rejected", listener=self.policy.grant.agent)
                await PlainTextResponse(
                    "Authentication required",
                    status_code=401,
                    headers={"WWW-Authenticate": 'Bearer realm="vault-zeta"', "Cache-Control": "no-store"},
                )(scope, receive, send)
                return
        await self.app(scope, receive, send)
