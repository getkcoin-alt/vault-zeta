"""Local, credential-free access inventory. Only the dashboard writes denial markers."""

import hashlib
import json
import os
import re
import tempfile
import time
from pathlib import Path

from .agent_policy import audit

KEY = re.compile(r"(oauth|token)-[a-f0-9]{64}")


def token_key(digest: str) -> str:
    return "token-" + hashlib.sha256(("vault-zeta:token:" + digest).encode()).hexdigest()


def publish(path: Path, data: dict):
    with tempfile.NamedTemporaryFile(dir=path.parent, delete=False) as output:
        temp = Path(output.name)
        try:
            output.write(json.dumps(data).encode())
            output.flush()
            os.fchmod(output.fileno(), 0o640)
            os.replace(temp, path)
        finally:
            temp.unlink(missing_ok=True)


class AccessDirectory:
    @classmethod
    def configured(cls):
        path = os.environ.get("VAULT_ZETA_ACCESS_DIR")
        return None if path is None else cls(Path(path))

    def __init__(self, root: Path):
        if not root.is_absolute() or not all((root / name).is_dir() for name in ("agents", "activity", "oauth", "revoked")):
            raise ValueError("Configure an absolute, initialized VAULT_ZETA_ACCESS_DIR")
        self.root = root
        self.registration = None

    def register(self, token, policy, scope, pin):
        if policy:
            grant = policy.grant
            name = grant.agent
            key = token_key(grant.token_sha256)
            actions = ", ".join(sorted(grant.actions)) or "Identity and health only"
            if grant.mission:
                scope += " · Mission " + grant.mission
        else:
            name = os.environ.get("VAULT_ZETA_AGENT_NAME", "" if scope else "Shared token")
            if not re.fullmatch(r"[a-zA-Z0-9][a-zA-Z0-9 ._-]{0,63}", name):
                raise ValueError("Set a unique VAULT_ZETA_AGENT_NAME for this listener")
            key = token_key(hashlib.sha256(token).hexdigest())
            actions = "Read, create, update" if scope else "Full access, including delete and restore"
            if pin:
                actions += " + one pinned read"
        slot = hashlib.sha256(name.encode()).hexdigest()
        self.registration = self.root / "agents" / (slot + ".json")
        publish(self.registration, {
            "key": key, "name": name, "method": "Agent grant" if policy else "Bearer token",
            "permissions": actions, "scope": scope or "Entire vault",
            "expires": int(grant.expires_at.timestamp()) if policy else None,
            "disabled": bool(policy and grant.revoked),
        })
        return key

    def revoked_at(self, key):
        if not KEY.fullmatch(key):
            raise ValueError("Invalid access key")
        # Only a missing entry in a readable denial directory means allowed.
        fd = os.open(self.root / "revoked", os.O_DIRECTORY | os.O_RDONLY)
        try:
            try:
                return int(os.stat(key, dir_fd=fd, follow_symlinks=False).st_mtime)
            except FileNotFoundError:
                return None
        finally:
            os.close(fd)

    def oauth_rows(self):
        rows = json.loads((self.root / "oauth" / "connections.json").read_text())
        if not isinstance(rows, list) or not all(row["key"].startswith("oauth-") for row in rows):
            raise ValueError("Invalid OAuth inventory")
        return rows

    def admit(self, key):
        try:
            if not isinstance(key, str) or self.revoked_at(key) is not None:
                return False
            if key.startswith("oauth-"):
                if not any(row["key"] == key and row["expires"] > time.time() for row in self.oauth_rows()):
                    return False
            elif not self.registration or json.loads(self.registration.read_text())["key"] != key:
                return False
            publish(self.root / "activity" / key, {})
            return True
        except (OSError, ValueError, KeyError, TypeError, AttributeError):
            audit("access_registry_unavailable")
            return False

    def inventory(self):
        rows = self.oauth_rows()
        for path in (self.root / "agents").iterdir():
            if path.suffix == ".json":
                row = json.loads(path.read_text())
                if not row["key"].startswith("token-"):
                    raise ValueError("Invalid agent registration")
                rows.append(row)
        result = {}
        for row in rows:
            key = row["key"]
            if key in result:
                raise ValueError("Duplicate credential in inventory")
            row["revoked"] = self.revoked_at(key)
            try:
                row["activity"] = int((self.root / "activity" / key).stat().st_mtime)
            except FileNotFoundError:
                row["activity"] = None
            result[key] = row
        return result

    def revoke(self, key):
        if not KEY.fullmatch(key):
            raise ValueError("Invalid access key")
        try:
            with (self.root / "revoked" / key).open("xb") as marker:
                os.fsync(marker.fileno())
            directory = os.open(self.root / "revoked", os.O_RDONLY | os.O_DIRECTORY)
            try:
                os.fsync(directory)
            finally:
                os.close(directory)
        except FileExistsError:
            return False
        audit("access_revoked", principal="owner", connection=key[-8:])
        return True
