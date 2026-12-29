"""The only credential data a managed listener can read. No key or secret fields."""

import hashlib
import os
import stat
import time
from pathlib import Path
from typing import Annotated, Literal

from pydantic import BaseModel, ConfigDict, Field, TypeAdapter, field_validator

from .agent_policy import Label
from .redact import assert_clean

MAX_BYTES = 4 * 1024 * 1024
CATALOG = "usage.json"


class Strict(BaseModel):
    model_config = ConfigDict(extra="forbid", frozen=True, strict=True, hide_input_in_errors=True)


class Target(Strict):
    project: Label
    environment: Literal["development", "test", "staging", "production"]
    service: str = Field(pattern=r"^[a-zA-Z0-9][a-zA-Z0-9 ._-]{0,63}$")
    purpose: str = Field(pattern=r"^[a-zA-Z0-9][a-zA-Z0-9 ,._/-]{0,95}$")
    kind: Literal["api-key", "bearer", "password", "client-secret"]
    destination: str = Field(
        max_length=300,
        pattern=r"^https://([a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z]{2,63}(/[A-Za-z0-9_-]+)*/?$",
    )

    @field_validator("project", "service", "purpose", "destination")
    @classmethod
    def clean(cls, value):
        if value != value.strip():
            raise ValueError("Unexpected whitespace")
        assert_clean(value, "credential usage")
        return value


class Hint(Strict):
    id: str = Field(pattern=r"^[a-f0-9]{32}$")
    target: Target
    expires: int = Field(gt=0, le=253402300799)
    audience: list[Annotated[str, Field(pattern=r"^[a-f0-9]{64}$")]] = Field(max_length=64)


def audience(key: str, revision: str) -> str:
    # A policy change or a replacement credential ends previous disclosures.
    return hashlib.sha256(f"usage:{key}:{revision}".encode()).hexdigest()


def directory() -> Path | None:
    setting = os.getenv("VAULT_ZETA_CREDENTIAL_HINTS")
    if setting is None:
        return None
    folder = Path(setting)
    if (
        not folder.is_absolute()
        or folder.is_symlink()
        or not folder.is_dir()
        or folder.stat().st_mode & 0o027
    ):
        raise ValueError("Use a protected, read-only for listeners, credential hints directory")
    return folder


_catalog = TypeAdapter(list[Hint])


def hints(folder, caller):
    if not caller or not caller.permits("credential_hints"):
        raise PermissionError("Credential hints require approved project access")
    if folder.is_symlink() or folder.stat().st_mode & 0o027:
        raise ValueError("Unsafe usage directory")
    fd = os.open(folder / CATALOG, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
    with os.fdopen(fd, "rb") as source:
        info = os.fstat(fd)
        if (
            not stat.S_ISREG(info.st_mode)
            or info.st_mode & 0o027
            or info.st_size > MAX_BYTES
            or info.st_uid != folder.stat().st_uid
            or info.st_nlink != 1
        ):
            raise ValueError("Unsafe usage catalog")
        rows = _catalog.validate_json(source.read(MAX_BYTES + 1))
    return [
        row.model_dump(exclude={"audience"})
        for row in rows
        if row.target.project == caller.project
        and caller.hint_audience in row.audience
        and time.time() < row.expires
    ]
