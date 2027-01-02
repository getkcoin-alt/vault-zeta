"""Local, credential-free access inventory. Only the dashboard writes denial markers."""

import hashlib
import json
import os
import re
import secrets
import stat
import tempfile
import time
from pathlib import Path

from . import history
from .agent_policy import audit
from .credential_hints import audience
from .permissions import Approval, Caller, WRITER, describe

KEY = re.compile(r"(oauth|token)-[a-f0-9]{64}")


def token_key(digest: str) -> str:
    return "token-" + hashlib.sha256(("vault-zeta:token:" + digest).encode()).hexdigest()


def publish(path: Path, data: dict, *, durable=False):
    with tempfile.NamedTemporaryFile(dir=path.parent, delete=False) as output:
        temp = Path(output.name)
        try:
            output.write(json.dumps(data).encode())
            output.flush()
            os.fchmod(output.fileno(), 0o640)
            if durable:
                os.fsync(output.fileno())
            os.replace(temp, path)
            if durable:
                fd = os.open(path.parent, os.O_DIRECTORY | os.O_RDONLY)
                try:
                    os.fsync(fd)
                finally:
                    os.close(fd)
        finally:
            temp.unlink(missing_ok=True)


class AccessDirectory:
    @classmethod
    def configured(cls):
        path = os.environ.get("VAULT_ZETA_ACCESS_DIR")
        if path is None and "VAULT_ZETA_REQUIRE_APPROVAL" in os.environ:
            raise ValueError("Agent approvals require VAULT_ZETA_ACCESS_DIR")
        return None if path is None else cls(Path(path))

    def __init__(self, root: Path):
        if not root.is_absolute() or not all((root / name).is_dir() for name in ("agents", "activity", "oauth", "revoked")):
            raise ValueError("Configure an absolute, initialized VAULT_ZETA_ACCESS_DIR")
        self.root = root
        self.registration = None
        self.registered = None
        self.policies = root / "policies"
        mode = os.environ.get("VAULT_ZETA_REQUIRE_APPROVAL")
        self.managed = mode == "1"
        self.history = history.configured()
        if self.history and not self.managed:
            raise ValueError("Access history requires managed credentials")
        if mode not in (None, "1") or self.policies.is_symlink() or self.managed != self.policies.is_dir():
            raise ValueError("Configure VAULT_ZETA_REQUIRE_APPROVAL=1 and an initialized policies directory together")
        if self.managed and self.policies.stat().st_mode & 0o022:
            raise ValueError("Only the dashboard owner may write policies")

    def register(self, token, policy, scope, pin):
        project = scope
        if self.managed and not project:
            raise ValueError("Shared, unrestricted bearer access is disabled")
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
        self.registered = {
            "project": project, "mission": grant.mission if policy else None,
            "pin": pin, "ceiling": sorted(grant.actions if policy else WRITER),
            "key": key, "name": name, "method": "Agent grant" if policy else "Bearer token",
            "permissions": actions, "scope": scope or "Entire vault",
            "expires": int(grant.expires_at.timestamp()) if policy else None,
            "disabled": bool(policy and grant.revoked),
        }
        if self.managed:
            # Do not let a concurrent listener publish the same credential twice.
            import fcntl

            fd = os.open(self.root / "agents", os.O_DIRECTORY | os.O_RDONLY)
            try:
                fcntl.flock(fd, fcntl.LOCK_EX)
                self._publish_unique(key)
            finally:
                os.close(fd)
        else:
            publish(self.registration, self.registered)
        return key

    def _publish_unique(self, key):
        for existing in (self.root / "agents").glob("*.json"):
            if existing != self.registration and json.loads(existing.read_text())["key"] == key:
                raise ValueError("Every agent requires a different credential")
        publish(self.registration, self.registered)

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

    def approval(self, row):
        if "connect" in row:
            # Dedicated, immutable owner consent. Never substitute a dashboard
            # policy for a different grant or give the issuer policy write access.
            consent = row["connect"]
            policy = Approval(binding=row["binding"], revision=consent["revision"], actions=consent["actions"],
                              project=consent["project"], until=consent["until"])
            policy.validate_for(row)
            return policy
        if self.policies.is_symlink() or self.policies.stat().st_mode & 0o022:
            raise ValueError("Unsafe policy directory")
        path = self.policies / row["key"]
        try:
            fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
        except FileNotFoundError:
            return None
        with os.fdopen(fd, "rb") as source:
            info = os.fstat(fd)
            if not stat.S_ISREG(info.st_mode) or info.st_mode & 0o022 or info.st_size > 8192:
                raise ValueError("Invalid approval file")
            policy = Approval.model_validate_json(source.read(8193))
        if policy.binding != row["binding"]:
            return None  # Changed authority needs a new owner approval.
        policy.validate_for(row)
        return policy

    def approve(self, row, actions, project, until, *, renewal=False):
        if not self.managed or "connect" in row or not isinstance(actions, list) or len(actions) > 6:
            raise ValueError("Invalid permissions")
        policy = Approval(binding=row["binding"], revision=secrets.token_hex(16), actions=actions,
                          project=project, until=until)
        policy.validate_for(row)
        now = time.time()
        if not now < until <= now + 365 * 86400:
            raise ValueError("Choose a future deadline within one year")
        summary = f"{', '.join(sorted(policy.actions)) or 'identity only'} · {project or 'all projects'}"
        detail = f"{summary} · until {time.strftime('%Y-%m-%d %H:%M UTC', time.gmtime(until))}"
        history.record(self.history, "owner", row["key"], "Renewal requested" if renewal else "Edit requested", detail)
        publish(self.policies / row["key"], policy.model_dump(mode="json"), durable=True)
        audit("agent_approved", principal="owner", agent=row["principal"], actions=sorted(policy.actions),
              project=project, until=until)
        history.record(self.history, "owner", row["key"], "Approval renewed" if renewal else "Permissions saved", detail)

    def admit(self, key, request=None, *, write_scope=None, decision=None):
        try:
            if not isinstance(key, str):
                return False
            if self.revoked_at(key) is not None:
                history.record(self.history, "listener", key, "Revoked request")
                return False
            if key.startswith("oauth-"):
                matches = [r for r in self.oauth_rows() if r["key"] == key]
                if len(matches) != 1 or matches[0]["expires"] <= time.time():
                    return False
                row = matches[0]
                if decision is not None or "connect" in row:
                    if (not self.managed or not decision or decision != row.get("connect")
                            or not write_scope or decision["project"] != write_scope):
                        return False
                elif self.managed and (row["method"] != "OAuth" or (
                    not row["read_vault"] if write_scope is None else row["write_scope"] != write_scope
                )):
                    return False
            else:
                if not self.registration:
                    return False
                row = json.loads(self.registration.read_text())
                if row["key"] != key or row != self.registered:
                    return False
            if self.managed:
                describe(row)
                policy = self.approval(row)
                if request is None or row.get("disabled"):
                    return False
                if self.history and key.startswith("oauth-") and row.get("renewed"):
                    stamp = int(row["renewed"])
                    if 0 < stamp <= time.time() + 60:
                        history.record(self.history, "listener", key, "OAuth renewal observed",
                                       time.strftime("%Y-%m-%d %H:%M:%S UTC", time.gmtime(stamp)))
                if not policy or policy.until <= time.time():
                    request["vault.approval_required"] = True
                    history.record(self.history, "listener", key, "Approval expired" if policy else "Approval required")
                    audit("approval_required", principal=row["principal"])
                    return False
                actions = policy.actions
                if key.startswith("oauth-"):
                    actions = actions.intersection(WRITER if write_scope else {"memory.read", "mission.read"})
                request["vault.caller"] = Caller(row["principal"], actions, policy.project,
                                                 row.get("mission"), policy.until, self.history, key[-16:],
                                                 audience(key, policy.revision))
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
            if self.managed:
                try:
                    describe(row)
                    row["approval"] = self.approval(row)
                except (OSError, KeyError, ValueError, TypeError):
                    # Broken or pre-upgrade records remain revocable.
                    row["unavailable"] = True
                    row["approval"] = None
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
        try:
            history.record(self.history, "owner", key, "Revoked")
        except OSError:
            # A durable denial always takes precedence over optional history.
            pass
        return True
