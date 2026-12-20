"""Provision an operator-managed listener. Tokens are written exclusively to a private file."""

import argparse
import hashlib
import os
import secrets
import tempfile
from datetime import UTC, datetime, timedelta
from pathlib import Path

from vault_zeta.agent_policy import AgentGrant, AgentPolicy


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    commands = parser.add_subparsers(dest="command", required=True)
    issue = commands.add_parser("issue")
    issue.add_argument("--agent", required=True)
    issue.add_argument("--scope", required=True)
    issue.add_argument("--mission")
    issue.add_argument("--hours", type=int, default=24)
    issue.add_argument("--action", action="append", default=[])
    issue.add_argument("--token-out", type=Path, required=True)
    for command in (issue, commands.add_parser("revoke")):
        command.add_argument("--policy", type=Path, required=True)
    args = parser.parse_args()
    os.umask(0o077)
    if args.command == "revoke":
        grant = AgentPolicy(args.policy).grant.model_copy(update={"revoked": True})
        with tempfile.NamedTemporaryFile(dir=args.policy.parent, delete=False) as f:
            f.write(grant.model_dump_json().encode())
            f.flush()
            os.fsync(f.fileno())
        os.replace(f.name, args.policy)
        return
    if not 1 <= args.hours <= 8760 or (
        not args.mission and any(a.startswith("mission.") for a in args.action)
    ):
        parser.error("Choose 1–8760 hours and an exact mission for mission actions")
    token = secrets.token_urlsafe(48)
    grant = AgentGrant(
        agent=args.agent,
        scope=args.scope,
        mission=args.mission,
        actions=args.action,
        expires_at=datetime.now(UTC) + timedelta(hours=args.hours),
        token_sha256=hashlib.sha256(token.encode()).hexdigest(),
    )
    with args.token_out.open("x") as secret:
        secret.write(token + "\n")
    try:
        with args.policy.open("x") as policy:
            policy.write(grant.model_dump_json() + "\n")
    except BaseException:
        args.token_out.unlink()
        raise


if __name__ == "__main__":
    main()
