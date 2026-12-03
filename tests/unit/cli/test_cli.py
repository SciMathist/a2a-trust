"""Test the a2a-trust command line."""

import json
from pathlib import Path

import pytest
from cryptography.hazmat.primitives.serialization import Encoding
from support.agents import ROOT, A, B
from support.pki import NOW
from support.sidecars import Pair, rpc

from a2a_trust.cli import main
from a2a_trust.sidecar.app import LOG_FILE


@pytest.fixture
def certs(tmp_path: Path) -> list[str]:
    """Write both certificates and the root; return the audit arguments for them."""
    paths = []
    for name, cert in (
        ("a", A.identity.certificate),
        ("b", B.identity.certificate),
        ("root", ROOT.cert),
    ):
        path = tmp_path / f"{name}.pem"
        path.write_bytes(cert.public_bytes(Encoding.PEM))
        paths.append(path)
    return [
        "--cert", str(paths[0]), "--cert", str(paths[1]),
        "--trust-root", str(paths[2]), "--at", NOW.isoformat(),
    ]  # fmt: skip


@pytest.mark.anyio
async def test_audit_of_an_honest_exchange_is_clean(
    pair: Pair, certs: list[str], capsys: pytest.CaptureFixture[str]
) -> None:
    """Auditing alpha's log with beta's log as held evidence prints a clean report."""
    await pair.send(rpc())
    await pair.settle()
    alpha_log = pair.alpha.config.ledger_dir / LOG_FILE
    beta_log = pair.beta.config.ledger_dir / LOG_FILE

    args = ["--log", str(alpha_log), "--agent", str(A.name), "--peer-log", str(beta_log)]

    code = main(["audit", *args, *certs])

    assert code == 0
    assert json.loads(capsys.readouterr().out)["clean"] is True


@pytest.mark.anyio
async def test_audit_of_a_damaged_log_fails(
    pair: Pair, certs: list[str], capsys: pytest.CaptureFixture[str]
) -> None:
    """A log with an entry removed gives exit code 1 and lists problems."""
    await pair.send(rpc())
    await pair.settle()
    pair.close()
    log = pair.alpha.config.ledger_dir / LOG_FILE
    lines = log.read_text(encoding="utf-8").splitlines(keepends=True)
    log.write_text("".join(lines[1:]), encoding="utf-8")

    code = main(["audit", "--log", str(log), "--agent", str(A.name), *certs])

    assert code == 1
    assert json.loads(capsys.readouterr().out)["problems"]


def test_audit_with_a_bad_agent_name_is_an_error(certs: list[str], tmp_path: Path) -> None:
    """A wrong ANSName is reported, not raised."""
    assert main(["audit", "--log", str(tmp_path / "x"), "--agent", "nope", *certs]) == 2


def test_audit_of_a_missing_log_is_an_error(certs: list[str], tmp_path: Path) -> None:
    """A missing log is reported, not raised."""
    assert main(["audit", "--log", str(tmp_path / "x"), "--agent", str(A.name), *certs]) == 2


def test_sidecar_with_a_bad_config_is_an_error(tmp_path: Path) -> None:
    """The sidecar command stops with exit code 2 on a bad config."""
    config = tmp_path / "sidecar.toml"
    config.write_text("ans_name = 1\n", encoding="utf-8")

    assert main(["sidecar", "--config", str(config)]) == 2
