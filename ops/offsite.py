"""Pull a verified snapshot over SSH and retain only encrypted archives on the recovery host."""

import argparse
import fcntl
import hashlib
import io
import json
import os
import re
import runpy
import signal
import sqlite3
import stat
import subprocess
import sys
import tempfile
import time
import zipfile
from contextlib import closing
from datetime import UTC, datetime
from pathlib import Path

from cryptography.fernet import Fernet, InvalidToken
from vault_zeta.access import KEY, publish
from vault_zeta.history import ROLES
from vault_zeta.permissions import Approval

backup = runpy.run_path(str(Path(__file__).with_name("backup-production.py")))
DB_FILES = {"vault.db", "issuer.db", "SHA256SUMS"}
HISTORY_FILES = {role + ".db" for role in ROLES}
MAX_BYTES = 64 * 1024**2
MAX_AGE = 26 * 3600
FORMAT = "%Y%m%dT%H%M%S.%fZ"


def require(test):
    if not test:
        raise ValueError("Invalid recovery input")


def private(folder):
    require(folder.is_absolute() and not folder.is_symlink() and folder.is_dir())
    require(folder.stat().st_uid == os.getuid() and not folder.stat().st_mode & 0o077)


def cipher(path):
    require(path.is_absolute() and not path.is_symlink() and path.is_file())
    info = path.stat()
    require(info.st_uid == os.getuid() and not info.st_mode & 0o077 and info.st_size == 44)
    return Fernet(path.read_bytes())


def stamp(value):
    return int(datetime.strptime(value, FORMAT).replace(tzinfo=UTC).timestamp())


def validate_security(state):
    require(isinstance(state, dict) and set(state) == {"revoked", "policies"})
    require(isinstance(state["revoked"], list) and isinstance(state["policies"], dict))
    for key in state["revoked"]:
        require(KEY.fullmatch(key))
    for key, policy in state["policies"].items():
        require(KEY.fullmatch(key))
        Approval.model_validate(policy)


def security(root):
    state = {"policies": {}, "revoked": []}
    for name in state:
        folder = root / name
        require(folder.is_dir() and not folder.is_symlink())
        for item in sorted(folder.iterdir()):
            require(KEY.fullmatch(item.name) and stat.S_ISREG(item.lstat().st_mode))
            if name == "policies":
                require(item.stat().st_size <= 8192 and not item.stat().st_mode & 0o022)
                state[name][item.name] = json.loads(item.read_bytes())
            else:
                state[name].append(item.name)
    validate_security(state)
    return state


def package(vault, daily, access, history=None):
    require(re.fullmatch(r"[A-Za-z0-9_-]{1,64}", vault))
    latest = max(daily.glob("2*Z"), key=lambda p: stamp(p.name))
    require(not latest.is_symlink() and latest.is_dir())
    require(sum((latest / name).stat().st_size for name in DB_FILES) <= MAX_BYTES)
    backup["verify"](latest)
    metadata = {"format": 1, "vault": vault, "snapshot": latest.name, "history": history is not None}
    stream = io.BytesIO()
    with zipfile.ZipFile(stream, "w") as archive:
        for name in sorted(DB_FILES):
            archive.write(latest / name, name)
        if history is not None:
            with tempfile.TemporaryDirectory() as folder:
                for role in ROLES:
                    source = history / role / "events.db"
                    require(
                        not source.is_symlink() and source.is_file() and source.stat().st_size <= MAX_BYTES
                    )
                    temp = Path(folder) / (role + ".db")
                    with closing(backup["readonly"](source)) as src, closing(sqlite3.connect(temp)) as dst:
                        src.backup(dst)
                    archive.write(temp, temp.name)
        archive.writestr("access.json", json.dumps(security(access)))
        metadata["captured"] = int(time.time())
        archive.writestr("snapshot.json", json.dumps(metadata))
    data = stream.getvalue()
    require(len(data) <= MAX_BYTES)
    return data, metadata


def unpack(data, vault, dest):
    """Only materialize allowlisted filenames in a new private offline directory."""
    require(re.fullmatch(r"[A-Za-z0-9_-]{1,64}", vault))
    require(len(data) <= MAX_BYTES)
    with zipfile.ZipFile(io.BytesIO(data)) as archive:
        files = set(archive.namelist())
        required = DB_FILES | {"snapshot.json", "access.json"}
        require(files in (required, required | HISTORY_FILES) and len(archive.infolist()) == len(files))
        require(all(i.compress_type == zipfile.ZIP_STORED for i in archive.infolist()))
        require(sum(i.file_size for i in archive.infolist()) <= MAX_BYTES)
        meta = json.loads(archive.read("snapshot.json"))
        require(meta["format"] == 1 and meta["vault"] == vault and meta["history"] == (files != required))
        require(stamp(meta["snapshot"]) <= meta["captured"] <= time.time() + 60)
        state = json.loads(archive.read("access.json"))
        validate_security(state)
        for name in files - {"snapshot.json", "access.json"}:
            with (dest / name).open("xb") as out:
                out.write(archive.read(name))
    backup["verify"](dest)
    for name in files & HISTORY_FILES:
        with closing(backup["readonly"](dest / name)) as db:
            backup["check"](db)
            db.execute("SELECT id, at, ref, event, detail FROM events LIMIT 0")
    # No previous approval goes live, even for a still-valid recovered OAuth grant.
    (dest / "policies").mkdir(mode=0o700)
    (dest / "revoked").mkdir(mode=0o700)
    for key in state["revoked"]:
        (dest / "revoked" / key).touch(mode=0o600)
    (dest / "quarantined-approvals.json").write_text(json.dumps(state["policies"]))
    return meta


def decrypt(path, box):
    require(path.is_file() and not path.is_symlink() and path.stat().st_size <= 2 * MAX_BYTES)
    return box.decrypt(path.read_bytes())


def recover(archive, vault, box, into=None):
    """Rehearse or stage offline. Never replace a service directory or start an issuer."""
    base = into.parent if into else None
    if into:
        private(base)
        require(not into.exists() and not into.is_symlink())
    with tempfile.TemporaryDirectory(dir=base) as tmp:
        dest = Path(tmp) / "restore"
        dest.mkdir(mode=0o700)
        meta = unpack(decrypt(archive, box), vault, dest)
        if into:
            # Reconcile an older snapshot against every retained denial set in this vault.
            for newer in sorted(archive.parent.glob(vault + "-*.enc")):
                if newer == archive:
                    continue
                with zipfile.ZipFile(io.BytesIO(decrypt(newer, box))) as update:
                    require(json.loads(update.read("snapshot.json"))["vault"] == vault)
                    state = json.loads(update.read("access.json"))
                    validate_security(state)
                    for key in state["revoked"]:
                        (dest / "revoked" / key).touch(mode=0o600)
            # Reserve a fresh destination so a failed restore never overwrites an earlier one.
            into.mkdir(mode=0o700)
            dest.rename(into)
    return meta


def retain(data, vault, box, folder):
    """Read the encrypted copy back and restore both databases before publishing it."""
    private(folder)
    require(re.fullmatch(r"[A-Za-z0-9_-]{1,64}", vault))
    require(len(data) <= MAX_BYTES)
    with tempfile.TemporaryDirectory(dir=folder) as tmp:
        encrypted = Path(tmp) / "snapshot.enc"
        with encrypted.open("xb") as out:
            os.fchmod(out.fileno(), 0o600)
            out.write(box.encrypt(data))
            out.flush()
            os.fsync(out.fileno())
        meta = recover(encrypted, vault, box)
        require(0 <= time.time() - stamp(meta["snapshot"]) <= MAX_AGE)
        require(-60 <= time.time() - meta["captured"] <= 600)
        prefix = vault + "-"
        prior = sorted(folder.glob(prefix + "*.enc"))
        name = prefix + datetime.now(UTC).strftime(FORMAT) + ".enc"
        if prior:
            # Refuse a source rollback or a lost revocation. Never discard a good earlier copy.
            with (
                zipfile.ZipFile(io.BytesIO(decrypt(prior[-1], box))) as prev,
                zipfile.ZipFile(io.BytesIO(data)) as cur,
            ):
                old = json.loads(prev.read("snapshot.json"))
                require(old["vault"] == vault and stamp(old["snapshot"]) <= stamp(meta["snapshot"]))
                require(old["captured"] <= meta["captured"])
                require(
                    set(json.loads(prev.read("access.json"))["revoked"])
                    <= set(json.loads(cur.read("access.json"))["revoked"])
                )
            require(prior[-1].name < name)
        os.link(encrypted, folder / name)
        fd = os.open(folder, os.O_RDONLY | os.O_DIRECTORY)
        try:
            os.fsync(fd)
        finally:
            os.close(fd)
        return name, meta


def serve(args):
    """Only the authenticated pull host may acknowledge a completed restore."""
    try:
        data, meta = package(args.vault, args.daily, args.access, args.history)
        sys.stdout.buffer.write(len(data).to_bytes(8, "big") + data)
        sys.stdout.buffer.flush()
        require(sys.stdin.buffer.read(32) == hashlib.sha256(data).digest())
        publish(
            args.receipt,
            {"ok": True, "snapshot_at": stamp(meta["snapshot"]), "verified_at": int(time.time())},
            durable=True,
        )
    except Exception:
        publish(args.receipt, {"ok": False}, durable=True)
        raise


def pull(args):
    require(re.fullmatch(r"[a-zA-Z0-9][a-zA-Z0-9_.@-]*", args.host))
    require(re.fullmatch(r"/[A-Za-z0-9/_.-]+", args.exporter))
    box = cipher(args.key)
    private(args.directory)
    require(not args.key.resolve().is_relative_to(args.directory.resolve()))
    command = [
        "ssh",
        "-T",
        "-oBatchMode=yes",
        "-oStrictHostKeyChecking=yes",
        "-oConnectTimeout=15",
        "-oServerAliveInterval=15",
        "-oServerAliveCountMax=3",
        "-oForwardAgent=no",
        "-oClearAllForwardings=yes",
        args.host,
        args.exporter,
    ]
    start = time.monotonic()
    with (args.directory / ".lock").open("a") as lock:
        fcntl.flock(lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
        with subprocess.Popen(command, stdin=subprocess.PIPE, stdout=subprocess.PIPE) as proc:
            try:
                header = proc.stdout.read(8)
                length = int.from_bytes(header, "big")
                require(len(header) == 8 and 0 < length <= MAX_BYTES)
                data = proc.stdout.read(length)
                require(len(data) == length)
                name, meta = retain(data, args.vault, box, args.directory)
                proc.stdin.write(hashlib.sha256(data).digest())
                proc.stdin.close()
                require(proc.wait(timeout=30) == 0)
            finally:
                if proc.poll() is None:
                    proc.kill()
    return {
        "archive": name,
        "elapsed_seconds": round(time.monotonic() - start, 3),
        "snapshot_age_seconds": int(time.time()) - stamp(meta["snapshot"]),
    }


def timeout(signum, frame):
    raise TimeoutError("Recovery job exceeded its time budget")


def main():
    os.umask(0o077)
    parser = argparse.ArgumentParser(description=__doc__)
    commands = parser.add_subparsers(dest="command", required=True)
    for task in ("serve", "pull", "verify", "restore", "keygen"):
        sub = commands.add_parser(task)
        if task != "keygen":
            sub.add_argument("--vault", required=True)
        if task != "serve":
            sub.add_argument("--key", type=Path, required=True)
        if task == "serve":
            for field in ("daily", "access", "history", "receipt"):
                sub.add_argument("--" + field, type=Path, required=field != "history")
        if task == "pull":
            sub.add_argument("--host", required=True)
            sub.add_argument("--exporter", required=True)
            sub.add_argument("--directory", type=Path, required=True)
        if task in ("restore", "verify"):
            sub.add_argument("--archive", type=Path, required=True)
        if task == "restore":
            sub.add_argument("--into", type=Path, required=True)
    args = parser.parse_args()
    signal.signal(signal.SIGALRM, timeout)
    signal.alarm(300)
    try:
        result = {}
        if args.command == "keygen":
            private(args.key.parent)
            with args.key.open("xb") as key:
                key.write(Fernet.generate_key())
        elif args.command == "serve":
            serve(args)
            return 0
        elif args.command == "pull":
            result = pull(args)
        else:
            result = recover(args.archive, args.vault, cipher(args.key), getattr(args, "into", None))
    except (
        ValueError,
        KeyError,
        TypeError,
        OSError,
        RuntimeError,
        InvalidToken,
        zipfile.BadZipFile,
        sqlite3.Error,
        subprocess.SubprocessError,
    ) as exc:
        print(
            json.dumps({"operation": args.command, "ok": False, "error": type(exc).__name__}), file=sys.stderr
        )
        return 1
    finally:
        signal.alarm(0)
    print(json.dumps({"operation": args.command, "ok": True, **result}))
    return 0


if __name__ == "__main__":
    sys.exit(main())
