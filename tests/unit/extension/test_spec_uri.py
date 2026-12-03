"""Check that the extension spec, its published copy and the code agree on the URI."""

from pathlib import Path

from a2a_trust.extension import EXTENSION_URI

ROOT = Path(__file__).resolve().parents[3]
SPEC = ROOT / "spec" / "a2a-trust-extension-v1.md"
PUBLISHED = ROOT / "docs" / "ext" / "v1" / "index.md"


def test_spec_names_the_code_uri() -> None:
    """The spec's URI row is the URI the code declares."""
    assert f"| URI | `{EXTENSION_URI}` |" in SPEC.read_text(encoding="utf-8")


def test_published_copy_matches_the_spec() -> None:
    """The page GitHub Pages serves at the URI is the spec, unchanged."""
    assert PUBLISHED.read_bytes() == SPEC.read_bytes()


def test_uri_ends_in_the_major_version() -> None:
    """The URI names version 1, as the spec's versioning rule requires."""
    assert EXTENSION_URI.endswith("/ext/v1")
