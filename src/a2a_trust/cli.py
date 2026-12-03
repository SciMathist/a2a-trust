"""Command line for a2a-trust: ``sidecar`` runs a sidecar, ``audit`` checks a ledger.

This is the edge of the program, so it reads the wall clock here.
"""

from __future__ import annotations

import argparse
import asyncio
import json
import logging
import sys
from collections.abc import Sequence
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

from a2a_trust.identity.certificates import (
    CertificateRejectedError,
    VerifiedIdentity,
    load_pem_chain,
    verify_identity_certificate,
)
from a2a_trust.identity.fingerprint import CertFingerprint
from a2a_trust.identity.names import ANSName, InvalidANSNameError
from a2a_trust.identity.trust_store import TrustStore
from a2a_trust.ledger.auditor import AuditReport, audit
from a2a_trust.ledger.records import Entry, EntryKind, Envelope, RecordError
from a2a_trust.ledger.store import FileLogStore, LogCorruptError
from a2a_trust.sidecar.app import serve
from a2a_trust.sidecar.config import ConfigError, load_config


class CommandError(Exception):
    """A user error; its message is printed without a traceback."""


def main(argv: Sequence[str] | None = None) -> int:
    """Run one command; return the process exit code."""
    args = _parser().parse_args(argv)
    try:
        return args.run(args)
    except (CommandError, ConfigError) as error:
        print(f"error: {error}", file=sys.stderr)
        return 2


def _parser() -> argparse.ArgumentParser:
    """Build the argument parser."""
    parser = argparse.ArgumentParser(prog="a2a-trust")
    commands = parser.add_subparsers(required=True)
    sidecar = commands.add_parser("sidecar", help="run a sidecar")
    sidecar.add_argument("--config", type=Path, required=True)
    sidecar.set_defaults(run=_run_sidecar)
    check = commands.add_parser("audit", help="audit an agent's ledger")
    check.add_argument("--log", type=Path, required=True, help="the agent's ledger.jsonl")
    check.add_argument("--agent", required=True, help="the agent's ANSName")
    check.add_argument("--trust-root", type=Path, required=True)
    check.add_argument(
        "--cert", type=Path, action="append", default=[], help="a certificate chain (repeat)"
    )
    check.add_argument(
        "--peer-log", type=Path, action="append", default=[], help="a peer's ledger (repeat)"
    )
    check.add_argument("--at", help="verify certificates at this ISO time (default: now)")
    check.set_defaults(run=_run_audit)
    return parser


def _run_sidecar(args: argparse.Namespace) -> int:
    """Handle ``sidecar``."""
    logging.basicConfig(level=logging.INFO)
    config = load_config(args.config)
    try:
        asyncio.run(serve(config))
    except KeyboardInterrupt:
        pass
    return 0


def _run_audit(args: argparse.Namespace) -> int:
    """Handle ``audit``; exit 1 if the log has problems."""
    try:
        agent = ANSName.parse(args.agent)
    except InvalidANSNameError:
        raise CommandError("--agent is not an ANSName") from None
    at = datetime.fromisoformat(args.at) if args.at else datetime.now(UTC)
    identities = _identities(args.cert, args.trust_root, at)
    held = [env for path in args.peer_log for env in _held(_read(path), agent)]
    report = audit(agent, _read(args.log), held, identities)
    print(json.dumps(_report_json(report), indent=2))
    return 0 if report.clean else 1


def _identities(
    paths: Sequence[Path], root: Path, at: datetime
) -> dict[CertFingerprint, VerifiedIdentity]:
    """Verify each certificate chain against the trust root at ``at``."""
    try:
        trust = TrustStore.from_pem(root.read_bytes())
        found = {}
        for path in paths:
            identity = verify_identity_certificate(load_pem_chain(path.read_bytes()), trust, at)
            found[identity.fingerprint] = identity
    except (OSError, ValueError, CertificateRejectedError) as exc:
        raise CommandError(f"cannot use certificate: {exc}") from None
    return found


def _read(path: Path) -> list[dict[str, Any]]:
    """Read a ledger file without changing it."""
    if not path.is_file():
        raise CommandError(f"no such log: {path}")
    store = FileLogStore(path)
    try:
        return store.read()
    except LogCorruptError as exc:
        raise CommandError(f"log is corrupt: {exc}") from None
    finally:
        store.close()


def _held(records: list[dict[str, Any]], sender: ANSName) -> list[Envelope]:
    """Return the envelopes from ``sender`` that a peer's log received."""
    held = []
    for record in records:
        if record.get("t") != "entry":
            continue
        try:
            entry = Entry.from_json({k: v for k, v in record.items() if k != "t"})
        except RecordError:
            raise CommandError("peer log has a malformed entry") from None
        env = entry.envelope
        if entry.kind is EntryKind.RECV and env is not None and env.sender == sender:
            held.append(env)
    return held


def _report_json(report: AuditReport) -> dict[str, Any]:
    """Return the report as JSON-ready data."""
    return {
        "clean": report.clean,
        "problems": [{"code": f.code.value, "where": f.where} for f in report.problems],
        "notes": [{"code": f.code.value, "where": f.where} for f in report.notes],
    }
