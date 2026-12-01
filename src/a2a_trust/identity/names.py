"""Parse and format ANSNames of the form ``ans://v{major}.{minor}.{patch}.{agentHost}``."""

from __future__ import annotations

import re
from dataclasses import dataclass

SCHEME = "ans://"
MAX_HOST_LENGTH = 253
MAX_NAME_LENGTH = 320

_NUMBER = r"(0|[1-9][0-9]{0,8})"
_NAME_RE = re.compile(rf"v{_NUMBER}\.{_NUMBER}\.{_NUMBER}\.(.+)", re.ASCII)
_LABEL_RE = re.compile(r"[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?", re.ASCII)
_NUMERIC_RE = re.compile(r"[0-9]+", re.ASCII)


class InvalidANSNameError(ValueError):
    """Raised when a value is not a valid ANSName."""


@dataclass(frozen=True)
class ANSName:
    """A versioned ANS agent name.

    The host is kept in its canonical lower-case form, so two equal names are
    equal as strings.
    """

    major: int
    minor: int
    patch: int
    agent_host: str

    def __post_init__(self) -> None:
        """Validate the version numbers and the host.

        Raises:
            InvalidANSNameError: If a version number is negative or the host is not a
                lower-case DNS name with at least two labels.
        """
        if min(self.major, self.minor, self.patch) < 0:
            raise InvalidANSNameError("version numbers must not be negative")
        _check_host(self.agent_host)

    @classmethod
    def parse(cls, text: str) -> ANSName:
        """Parse an ANSName string.

        Raises:
            InvalidANSNameError: If ``text`` is not exactly one well-formed ANSName.
        """
        if len(text) > MAX_NAME_LENGTH or not text.startswith(SCHEME):
            raise InvalidANSNameError("not an ANSName")
        match = _NAME_RE.fullmatch(text[len(SCHEME) :])
        if match is None:
            raise InvalidANSNameError("not an ANSName")
        major, minor, patch, host = match.groups()
        return cls(int(major), int(minor), int(patch), host)

    @property
    def version(self) -> str:
        """Return the version as ``{major}.{minor}.{patch}``."""
        return f"{self.major}.{self.minor}.{self.patch}"

    def __str__(self) -> str:
        """Return the canonical ANSName string."""
        return f"{SCHEME}v{self.version}.{self.agent_host}"


def _check_host(host: str) -> None:
    """Raise ``InvalidANSNameError`` unless ``host`` is a canonical DNS host name."""
    if not host or len(host) > MAX_HOST_LENGTH:
        raise InvalidANSNameError("host length out of range")
    labels = host.split(".")
    if len(labels) < 2:
        raise InvalidANSNameError("host needs at least two labels")
    if not all(_LABEL_RE.fullmatch(label) for label in labels):
        raise InvalidANSNameError("host is not a lower-case DNS name")
    if _NUMERIC_RE.fullmatch(labels[-1]):
        raise InvalidANSNameError("host must not end in a numeric label")
