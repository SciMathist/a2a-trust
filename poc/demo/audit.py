"""Audit the PoC ledgers: each side's log against the envelopes the other side holds."""

from __future__ import annotations

from datetime import UTC, datetime
from typing import Any

from a2a_trust.identity.certificates import (
    VerifiedIdentity,
    load_pem_chain,
    verify_identity_certificate,
)
from a2a_trust.identity.fingerprint import CertFingerprint
from a2a_trust.identity.names import ANSName
from a2a_trust.identity.trust_store import TrustStore
from a2a_trust.ledger.auditor import AuditReport, audit
from a2a_trust.ledger.records import Entry, EntryKind, Envelope
from a2a_trust.ledger.store import FileLogStore
from mock_ans.ca import CERT_FILE
from mock_ans.cli import AGENT_CHAIN_FILE

from .layout import Layout, SideSpec

LOG_FILE = "ledger.jsonl"


def read_log(layout: Layout, side: SideSpec) -> list[dict[str, Any]]:
    """Return the records of one side's ledger, or none if it has no ledger yet."""
    path = layout.ledger_dir(side) / LOG_FILE
    if not path.exists():
        return []
    store = FileLogStore(path)
    try:
        return store.read()
    finally:
        store.close()


def held_envelopes(records: list[dict[str, Any]], sender: ANSName) -> list[Envelope]:
    """Return the envelopes from ``sender`` that a log received; peers keep these."""
    held = []
    for record in records:
        if record.get("t") != "entry":
            continue
        entry = Entry.from_json({k: v for k, v in record.items() if k != "t"})
        env = entry.envelope
        if entry.kind is EntryKind.RECV and env is not None and env.sender == sender:
            held.append(env)
    return held


def identities(layout: Layout) -> dict[CertFingerprint, VerifiedIdentity]:
    """Verify both agents' certificates against the mock ANS root, now."""
    trust = TrustStore.from_pem((layout.ans_dir / CERT_FILE).read_bytes())
    now = datetime.now(UTC)
    found = {}
    for side in layout.sides:
        chain = load_pem_chain((layout.identity_dir(side) / AGENT_CHAIN_FILE).read_bytes())
        identity = verify_identity_certificate(chain, trust, now)
        found[identity.fingerprint] = identity
    return found


def audit_side(
    layout: Layout, side: SideSpec, records: list[dict[str, Any]] | None = None
) -> AuditReport:
    """Audit ``side``'s log (or ``records`` in its place) with the other side's evidence."""
    name = ANSName.parse(side.ans_name)
    peer_records = read_log(layout, layout.peer_of(side))
    return audit(
        name,
        read_log(layout, side) if records is None else records,
        held_envelopes(peer_records, name),
        identities(layout),
    )


def summary(report: AuditReport) -> str:
    """Return a one-line summary: clean, or the distinct problem codes."""
    if report.clean:
        notes = f", {len(report.notes)} note(s)" if report.notes else ""
        return f"clean{notes}"
    codes = sorted({f.code.value for f in report.problems})
    return f"{len(report.problems)} problem(s): {', '.join(codes)}"
