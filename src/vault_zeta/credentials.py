"""Private owner store. Only trusted host code can resolve a value."""

import argparse
import json
import os
import secrets
import stat
import tempfile
import time
from contextlib import contextmanager
from pathlib import Path
from typing import Literal

from cryptography.fernet import Fernet, InvalidToken
from pydantic import Field, SecretStr

from .agent_policy import audit
from .credential_hints import CATALOG, MAX_BYTES, Hint, Strict, Target, directory

FILENAME = "credentials.enc"


class Changed(Exception):
    """The owner needs to reload before making this change."""


class Material(Strict):
    secret: SecretStr = Field(min_length=1, max_length=4096)
    account: SecretStr = Field(max_length=256)


class Descriptor(Hint):
    revision: int = Field(gt=0)
    updated: int


class Overview(Descriptor):
    state: str


class Entry(Descriptor):
    material: Material | None

    @property
    def state(self):
        if self.material is None:
            return "Retired"
        return "Expired" if time.time() >= self.expires else "Active"


class Book(Strict):
    format: Literal[1] = 1
    catalog: str | None
    entries: list[Entry] = Field(default_factory=list, max_length=500)


def _private(path):
    info = path.lstat()
    if not stat.S_ISDIR(info.st_mode) or info.st_uid != os.geteuid() or info.st_mode & 0o077:
        raise ValueError("Credential directories must be private and owned by this user")


def _check_catalog(folder):
    info = folder.lstat()
    if not stat.S_ISDIR(info.st_mode) or info.st_mode & 0o027 or info.st_uid != os.geteuid():
        raise ValueError("Use an operator-controlled hints directory")


def _read(path, limit):
    _private(path.parent)
    fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
    with os.fdopen(fd, "rb") as source:
        info = os.fstat(fd)
        if (
            not stat.S_ISREG(info.st_mode)
            or info.st_uid != os.geteuid()
            or info.st_mode & 0o077
            or info.st_nlink != 1
            or info.st_size > limit
        ):
            raise ValueError("Unsafe credential file")
        return source.read(limit + 1)


def _publish(path, data, mode, *, create=False):
    if len(data) > MAX_BYTES:
        raise ValueError("Credential store capacity exceeded")
    with tempfile.NamedTemporaryFile(dir=path.parent, delete=False) as output:
        temp = Path(output.name)
        try:
            output.write(data)
            output.flush()
            os.fchmod(output.fileno(), mode)
            os.fsync(output.fileno())
            if create:
                os.link(temp, path)  # Exclusive creation, including on concurrent initialization.
            else:
                os.replace(temp, path)
        finally:
            temp.unlink(missing_ok=True)
    fd = os.open(path.parent, os.O_DIRECTORY | os.O_RDONLY)
    try:
        os.fsync(fd)
    finally:
        os.close(fd)


class CredentialVault:
    def __init__(self, root: Path, key_file: Path, catalog: Path | None = None):
        self.file, self.key_file = root / FILENAME, key_file
        self.catalog = catalog / CATALOG if catalog else None
        for path in (root, key_file.parent):
            if not path.is_absolute():
                raise ValueError("Use absolute paths")
            _private(path)
        directories = [root.resolve(), key_file.parent.resolve()]
        if catalog is not None:
            if not catalog.is_absolute():
                raise ValueError("Use an absolute hints directory")
            _check_catalog(catalog)
            directories.append(catalog.resolve())
        for i, folder in enumerate(directories):
            for other in directories[:i]:
                if folder.is_relative_to(other) or other.is_relative_to(folder):
                    raise ValueError("Use separate directories for storage, key and hints")

    @classmethod
    def configured(cls):
        root = os.getenv("VAULT_ZETA_CREDENTIAL_DIR")
        key = os.getenv("VAULT_ZETA_CREDENTIAL_KEY_FILE")
        if root is None and key is None:
            return None
        if not root or not key:
            raise ValueError("Configure both the private directory and credential key file")
        return cls(Path(root), Path(key), directory())

    def initialize(self):
        # Called explicitly, never from an application startup or recovery path.
        if any(
            path and (path.exists() or path.is_symlink()) for path in (self.file, self.key_file, self.catalog)
        ):
            raise FileExistsError("Credential files already exist")
        key = Fernet.generate_key()
        _publish(self.key_file, key, 0o600, create=True)
        book = Book(catalog=str(self.catalog) if self.catalog else None)
        _publish(self.file, Fernet(key).encrypt(book.model_dump_json().encode()), 0o600, create=True)
        if self.catalog:
            _publish(self.catalog, b"[]", 0o640, create=True)

    @contextmanager
    def _locked(self, write=False):
        import fcntl

        fd = os.open(self.file.parent, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW)
        try:
            fcntl.flock(fd, fcntl.LOCK_EX if write else fcntl.LOCK_SH)
            try:
                box = Fernet(_read(self.key_file, 128))
                book = Book.model_validate_json(box.decrypt(_read(self.file, MAX_BYTES)))
                if book.catalog != (str(self.catalog) if self.catalog else None):
                    raise ValueError("Usage catalog mismatch")
            except (InvalidToken, ValueError, TypeError):
                raise OSError("Cannot open credential store") from None
            yield box, book
        finally:
            os.close(fd)

    def entries(self):
        with self._locked() as (_, book):
            return [Overview(**row.model_dump(exclude={"material"}), state=row.state) for row in book.entries]

    def _save(self, box, book):
        # Serialize secret fields explicitly only at the encryption boundary.
        data = book.model_dump()
        for entry, item in zip(book.entries, data["entries"], strict=True):
            if entry.material:
                item["material"] = {
                    "secret": entry.material.secret.get_secret_value(),
                    "account": entry.material.account.get_secret_value(),
                }
        encrypted = box.encrypt(json.dumps(data).encode())
        if len(encrypted) > MAX_BYTES:
            raise ValueError("Credential store capacity exceeded")
        if self.catalog:
            _check_catalog(self.catalog.parent)
            # Clear first under the same lock. A partial failure can hide hints,
            # never leave an old share published after a committed removal.
            _publish(self.catalog, b"[]", 0o640)
        _publish(self.file, encrypted, 0o600)
        if self.catalog:
            public = [
                Hint(id=e.id, target=e.target, expires=e.expires, audience=e.audience).model_dump()
                for e in book.entries
                if e.audience and e.state == "Active"
            ]
            _publish(self.catalog, json.dumps(public).encode(), 0o640)

    def change(
        self, operation, *, ref=None, revision=None, target=None, material=None, expires=None, share=None
    ):
        """Never retarget a value. Replacements and retirement remove every disclosure."""
        with self._locked(write=True) as (box, book):
            now = int(time.time())
            if operation == "create":
                if ref is not None or revision is not None or not isinstance(target, Target):
                    raise ValueError("Invalid target")
                if any(e.target == target and e.material for e in book.entries):
                    raise Changed("Already registered")
                if len(book.entries) >= 500:
                    raise ValueError("Full")
                ref, revision = secrets.token_hex(16), 0
            else:
                entry = next((e for e in book.entries if e.id == ref), None)
                if not entry or not entry.material or revision != entry.revision:
                    raise Changed("Stale entry")
                target = entry.target
                book.entries.remove(entry)
            audience = []
            if operation in ("create", "rotate"):
                if not isinstance(material, Material) or type(expires) is not int or expires <= now:
                    raise ValueError("Provide a new value and a future expiry")
                value = material.secret.get_secret_value()
                account = material.account.get_secret_value()
                # Reject unpaired JSON surrogates before persisting unreadable data.
                (value + account).encode("utf-8", errors="strict")
                if (
                    not value.strip()
                    or any(ord(c) < 32 for c in value + account)
                    or any(value in s or (account and account == s) for s in target.model_dump().values())
                ):
                    raise ValueError("Invalid value or usage contains the value")
            elif operation == "retire":
                material, expires = None, entry.expires
            elif operation == "share" and self.catalog and entry.state == "Active":
                material, expires, audience = entry.material, entry.expires, share
            else:
                raise ValueError("Invalid credential change")
            updated = Entry(
                id=ref,
                revision=revision + 1,
                updated=now,
                expires=expires,
                target=target,
                material=material,
                audience=audience,
            )
            book.entries.insert(0, updated)
            self._save(box, book)
            audit("credential_" + operation, principal="owner", reference=ref, revision=updated.revision)
            return updated.id

    def resolve(self, ref: str, expected: Target) -> Material:
        """Trusted host adapters supply their independently configured exact target."""
        with self._locked() as (_, book):
            for entry in book.entries:
                if entry.id == ref and entry.state == "Active" and entry.target == expected:
                    audit(
                        "credential_resolved", principal="host", reference=entry.id, revision=entry.revision
                    )
                    return entry.material
            audit("credential_resolution_denied", principal="host")
            raise PermissionError("No active credential for this target")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("operation", choices=["init", "check"])
    args = parser.parse_args()
    try:
        vault = CredentialVault.configured()
        if not vault:
            raise ValueError("Missing settings")
        if args.operation == "init":
            vault.initialize()
        print(f"Private credential store ready. {len(vault.entries())} entries.")
    except (OSError, ValueError):
        parser.exit(1, "Credential store unavailable. Check settings, permissions and existing files.\n")


if __name__ == "__main__":
    main()
