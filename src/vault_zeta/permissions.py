"""Owner approvals narrow authenticated grants. No secrets or caller-supplied identities."""

import hashlib
import json
import time
from contextvars import ContextVar
from dataclasses import dataclass
from pathlib import Path
from typing import Literal

from pydantic import BaseModel, ConfigDict, Field, StrictInt

from .agent_policy import TOOL_ACTION, Action, Label
from .history import record

# Extra tools are available only on specific existing listeners. Registration is
# still an upper bound. Unknown tools never become available automatically.
ACTIONS = {
    **TOOL_ACTION,
    "memory_lineage": "memory.read",
    "entity_get_memories": "memory.read",
    "memory_related": "memory.read",
    "memory_validate": "memory.write",
    "mission_load": "mission.read",
    "mission_replay_events": "mission.read",
    "event_list": "mission.read",
}
WRITER = {"memory.read", "memory.write", "memory.update"}


def binding(row):
    # Rotation timestamps and last activity change without changing authority.
    fields = ("key", "name", "method", "project", "mission", "ceiling", "expires", "pin", "read_vault")
    data = json.dumps([row.get(k) for k in fields], separators=(",", ":"))
    return hashlib.sha256(data.encode()).hexdigest()


def describe(row):
    """Normalize issuer and operator ceilings without parsing presentation strings."""
    if "connect" in row:
        decision = row["connect"]
        if (row["method"] != "OAuth" or row["read_vault"] is not False or row["write_scope"] is not None
                or not isinstance(decision, dict) or not decision["project"]
                or decision["project"] != row["scope"] or decision["name"] != row["name"]
                or decision["until"] != row["expires"] or decision["actions"] not in (
                    ["memory.read"], ["memory.read", "memory.write"],
                    ["memory.read", "memory.write", "memory.update"])):
            raise ValueError("Invalid project consent")
        row.update(project=decision["project"], ceiling=sorted(decision["actions"]),
                   principal="oauth/" + row["key"][6:])
    elif row["method"] == "OAuth":
        read, project = row["read_vault"], row["write_scope"]
        if type(read) is not bool or not (read or project):
            raise ValueError("Invalid OAuth resources")
        ceiling = set(WRITER) if project else {"memory.read", "mission.read"}
        row.update(project=project, ceiling=sorted(ceiling), principal="oauth/" + row["key"][6:])
    else:
        row["principal"] = "agent/" + row["name"]
        if row.get("pin"):
            row["ceiling"] = sorted(set(row["ceiling"]) | {"memory.pin"})
        if not row["project"]:
            raise ValueError("Individual tokens require a project")
    row["binding"] = binding(row)


class Approval(BaseModel):
    model_config = ConfigDict(extra="forbid", frozen=True, hide_input_in_errors=True)
    binding: str = Field(pattern="^[a-f0-9]{64}$")
    revision: str = Field(pattern="^[a-f0-9]{32}$")
    actions: frozenset[Action | Literal["memory.pin"]]
    project: Label | None
    until: StrictInt = Field(gt=0)

    def validate_for(self, row):
        if self.binding != row["binding"] or not self.actions <= set(row["ceiling"]):
            raise ValueError("Grant changed or action outside ceiling")
        if "memory.pin" in self.actions and "memory.read" not in self.actions:
            raise ValueError("Pinned reads also require memory.read")
        if row["project"] is not None and self.project != row["project"]:
            raise ValueError("Project mismatch")
        if self.project and "mission.read" in self.actions and not row.get("mission"):
            raise ValueError("Project-only readers cannot access vault-wide missions")
        if row["expires"] is not None and self.until > row["expires"]:
            raise ValueError("Approval exceeds credential lifetime")


@dataclass(frozen=True)
class Caller:
    principal: str
    actions: frozenset[str]
    project: str | None
    mission: str | None
    until: int
    history: Path | None
    reference: str
    hint_audience: str

    def note(self, event, tool=""):
        record(self.history, "listener", self.reference, event, tool)

    def permits(self, name):
        if time.time() >= self.until:
            return False
        if name in {"agent_identity", "vault_health", "vault_capabilities"}:
            return True
        if name == "credential_hints":
            return bool(self.project and self.hint_audience and "memory.read" in self.actions)
        if self.project and name in {"memory_lineage", "entity_get_memories"}:
            return False  # These reader tools cannot filter by project.
        return ACTIONS.get(name) in self.actions


current: ContextVar[Caller | None] = ContextVar("vault_caller", default=None)


async def bind_caller(ctx, call_next):
    # Use the request delivered with each MCP message, never connection state,
    # clientInfo, model parameters or the task that initialized the session.
    scope = getattr(ctx.request, "scope", {})
    token = current.set(scope.get("vault.caller"))
    try:
        return await call_next(ctx)
    finally:
        current.reset(token)
