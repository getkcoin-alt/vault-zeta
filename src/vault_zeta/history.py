"""Optional access history. Owner and listener databases have independent writers."""

import argparse
import os
import re
import sqlite3
import time
from contextlib import closing
from pathlib import Path

from .agent_policy import audit

ROLES = ("owner", "listener")
LIMIT = 10000


def initialize(root):
    """Run once as operator before making each role directory writable to its service."""
    root.mkdir(mode=0o750, parents=True, exist_ok=True)
    for role in ROLES:
        folder = root / role
        folder.mkdir(mode=0o750)
        file = folder / "events.db"
        with closing(sqlite3.connect(file)) as db:
            db.executescript("""
                CREATE TABLE events (
                    id INTEGER PRIMARY KEY, at INTEGER NOT NULL, ref TEXT NOT NULL,
                    event TEXT NOT NULL, detail TEXT NOT NULL
                );
                CREATE INDEX by_ref ON events(ref,id);
            """)
        file.chmod(0o640)


def database(root, role, *, write=False):
    path = root / role / "events.db"
    if (
        not root.is_absolute()
        or root.is_symlink()
        or path.parent.is_symlink()
        or path.is_symlink()
        or not path.is_file()
        or path.stat().st_mode & 0o007
    ):
        raise OSError("Invalid audit storage")
    mode = "rw" if write else "ro"
    return sqlite3.connect(f"{path.as_uri()}?mode={mode}", uri=True, timeout=1)


def configured():
    base = os.environ.get("VAULT_ZETA_HISTORY_DIR")
    if base is None:
        return None
    root = Path(base)
    if not root.is_absolute() or not root.is_dir() or root.is_symlink():
        raise ValueError("Configure an absolute private access history directory")
    return root


def record(root, role, key, event, detail=""):
    """Use only server-selected labels, tool names and owner settings. No messages or arguments."""
    if root is None:
        return
    try:
        with closing(database(root, role, write=True)) as db, db:
            if event == "OAuth renewal observed":
                db.execute("BEGIN IMMEDIATE")
                # Token rotation is observed on the first authenticated request after an exchange.
                prior = db.execute(
                    "SELECT detail FROM events WHERE ref=? AND event=? ORDER BY id DESC LIMIT 1",
                    (key[-16:], event),
                ).fetchone()
                if prior == (detail,):
                    return
            db.execute(
                "INSERT INTO events(at,ref,event,detail) VALUES(?,?,?,?)",
                (int(time.time()), key[-16:], event, detail),
            )
            db.execute("DELETE FROM events WHERE id <= last_insert_rowid() - ?", (LIMIT,))
    except (sqlite3.Error, OSError):
        # Never log arguments, credential material or the database exception.
        audit("access_history_unavailable", role=role, event_type=event)
        raise OSError("Access history unavailable") from None


def recent(root, ref=None, limit=50):
    """Return a bounded timeline and repeated, authenticated denials over ten minutes."""
    if ref and not re.fullmatch("[0-9a-f]{16}", ref):
        raise ValueError("Invalid reference")
    rows, alerts = [], []
    for role in ROLES:
        with closing(database(root, role)) as db:
            sql = "SELECT at,id,ref,event,detail FROM events"
            params = ()
            if ref:
                sql += " WHERE ref=?"
                params = (ref,)
            for at, seq, key, event, detail in db.execute(
                sql + " ORDER BY id DESC LIMIT ?", (*params, limit)
            ):
                rows.append((at, seq, role, key, event, detail))
            if role == "listener":
                alerts = db.execute(
                    """
                    SELECT ref, count(*) FROM events
                    WHERE at >= ? AND event IN ('Approval required','Approval expired','Permission denied',
                                                 'Scope denied','Revoked request')
                    GROUP BY ref HAVING count(*) >= 3 ORDER BY count(*) DESC LIMIT 10
                """,
                    (int(time.time()) - 600,),
                ).fetchall()
    return sorted(rows, reverse=True)[:limit], alerts


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("root", type=Path)
    initialize(parser.parse_args().root)
