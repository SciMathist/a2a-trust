"""Test the mock ANS command line against the in-process app."""

from pathlib import Path
from unittest.mock import patch

import pytest
from cryptography import x509
from starlette.testclient import TestClient
from support.pki import ANS_NAME, make_key

from a2a_trust.identity.certificates import load_pem_chain, verify_identity_certificate
from a2a_trust.identity.names import ANSName
from a2a_trust.identity.trust_store import TrustStore
from mock_ans.ca import CERT_FILE, KEY_FILE
from mock_ans.cli import (
    AGENT_CHAIN_FILE,
    AGENT_ID_FILE,
    AGENT_KEY_FILE,
    API_KEY_FILE,
    REGISTRATIONS_FILE,
    CommandError,
    init,
    load_app,
    main,
    register_agent,
    revoke_agent,
    save_agent,
)
from mock_ans.registry import RevocationReason

NAME = ANSName.parse(ANS_NAME)
ENDPOINT = "https://invoice.agents.example/"


def _api_key(directory: Path) -> str:
    """Read the API key that ``init`` wrote."""
    return (directory / API_KEY_FILE).read_text(encoding="ascii").strip()


def test_init_writes_ca_and_api_key(tmp_path: Path) -> None:
    """``init`` creates the root key, root certificate and API key."""
    assert main(["--dir", str(tmp_path), "init"]) == 0

    assert {p.name for p in tmp_path.iterdir()} == {KEY_FILE, CERT_FILE, API_KEY_FILE}
    assert len(_api_key(tmp_path)) >= 32


def test_second_init_fails_without_overwriting(tmp_path: Path) -> None:
    """Running ``init`` twice fails and keeps the first root key."""
    main(["--dir", str(tmp_path), "init"])
    first_key = (tmp_path / KEY_FILE).read_bytes()

    assert main(["--dir", str(tmp_path), "init"]) == 1
    assert (tmp_path / KEY_FILE).read_bytes() == first_key


def test_register_then_revoke_through_the_cli_functions(tmp_path: Path) -> None:
    """A registered agent gets a chain that verifies; revocation shows after a restart."""
    init(tmp_path)
    root = x509.load_pem_x509_certificate((tmp_path / CERT_FILE).read_bytes())
    key = make_key(10)

    with TestClient(load_app(tmp_path)) as http:
        agent = register_agent(http, _api_key(tmp_path), key, NAME, ENDPOINT, "Invoice")
        chain = load_pem_chain(agent.chain_pem)
        identity = verify_identity_certificate(
            chain, TrustStore((root,)), chain[0].not_valid_before_utc
        )
        revoke_agent(http, _api_key(tmp_path), agent.agent_id, RevocationReason.SUPERSEDED)

    assert identity.ans_name == NAME
    assert (tmp_path / REGISTRATIONS_FILE).exists()
    with TestClient(load_app(tmp_path)) as restarted:
        assert restarted.get(f"/v1/agents/{agent.agent_id}").json()["status"] == "REVOKED"


def test_register_with_wrong_key_raises_command_error(tmp_path: Path) -> None:
    """An RA refusal becomes a ``CommandError`` with the HTTP status only."""
    init(tmp_path)

    with TestClient(load_app(tmp_path)) as http, pytest.raises(CommandError, match="401"):
        register_agent(http, "wrong", make_key(10), NAME, ENDPOINT, "Invoice")


def test_save_agent_writes_files_once(tmp_path: Path) -> None:
    """The agent's key, chain and id are written, and never overwritten."""
    init(tmp_path / "ca")
    key = make_key(10)
    with TestClient(load_app(tmp_path / "ca")) as http:
        agent = register_agent(http, _api_key(tmp_path / "ca"), key, NAME, ENDPOINT, "Invoice")
    out = tmp_path / "agent"

    save_agent(out, key, agent)

    assert (out / AGENT_ID_FILE).read_text(encoding="ascii") == agent.agent_id
    assert (out / AGENT_CHAIN_FILE).read_bytes() == agent.chain_pem
    assert b"PRIVATE KEY" in (out / AGENT_KEY_FILE).read_bytes()
    with pytest.raises(FileExistsError):
        save_agent(out, key, agent)


def test_register_rejects_bad_ans_name_before_any_request(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    """A malformed ANSName fails with exit code 1 and a fixed message."""
    init(tmp_path)

    code = main(
        ["--dir", str(tmp_path), "register", "--ans-name", "ans://bad", "--out", str(tmp_path)]
    )

    assert code == 1
    assert "not a valid ANSName" in capsys.readouterr().err


@pytest.mark.parametrize(("extra", "host"), [([], "127.0.0.1"), (["--host", "0.0.0.0"], "0.0.0.0")])
def test_serve_listens_on_localhost_unless_told_otherwise(
    tmp_path: Path, extra: list[str], host: str
) -> None:
    """``serve`` binds 127.0.0.1 by default; ``--host`` changes it for a second machine."""
    main(["--dir", str(tmp_path), "init"])

    with patch("mock_ans.cli.uvicorn.run") as run:
        main(["--dir", str(tmp_path), "serve", *extra])

    assert run.call_args.kwargs["host"] == host
