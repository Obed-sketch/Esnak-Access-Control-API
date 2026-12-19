"""Shared types used by every access-control model in this package.

Keeping Subject / Object / Decision in one place means each model module
can focus on its own rules instead of re-defining plumbing.
"""

from dataclasses import dataclass, field
from enum import IntEnum


class SecurityLevel(IntEnum):
    """Confidentiality levels for Bell-LaPadula, ordered low to high.

    IntEnum is used on purpose: the ordering IS the security rule.
    ``SecurityLevel.SECRET > SecurityLevel.CONFIDENTIAL`` is True, so the
    model code can compare levels with plain ``<`` / ``>=`` operators.
    """

    UNCLASSIFIED = 0
    CONFIDENTIAL = 1
    SECRET = 2
    TOP_SECRET = 3


class IntegrityLevel(IntEnum):
    """Integrity levels for Biba, ordered low (least trusted) to high."""

    UNTRUSTED = 0
    LOW = 1
    HIGH = 2
    CRITICAL = 3


def parse_security_level(value):
    """Turn an API string such as ``"Secret"`` into a SecurityLevel.

    Accepts any casing and spaces or underscores ("top secret",
    "TOP_SECRET"). Raises ValueError for anything unrecognised so the
    HTTP layer can answer 400 instead of silently guessing.
    """
    key = str(value).strip().upper().replace(" ", "_")
    try:
        return SecurityLevel[key]
    except KeyError:
        raise ValueError(f"Unknown security level: {value!r}")


def parse_integrity_level(value):
    """Turn an API string such as ``"high"`` into an IntegrityLevel."""
    key = str(value).strip().upper().replace(" ", "_")
    try:
        return IntegrityLevel[key]
    except KeyError:
        raise ValueError(f"Unknown integrity level: {value!r}")


@dataclass
class Subject:
    """A person (or process) requesting access.

    clearance:   highest confidentiality level the subject is cleared for.
    categories:  compartments the subject has a need-to-know for
                 (e.g. {"NUC", "CRYPTO"}). A subject may only touch an
                 object whose compartments are a subset of these.
    integrity:   the subject's Biba integrity level.
    """

    name: str
    clearance: SecurityLevel = SecurityLevel.UNCLASSIFIED
    categories: set = field(default_factory=set)
    integrity: IntegrityLevel = IntegrityLevel.LOW


@dataclass
class Object:
    """A file, record or resource being protected.

    classification: the confidentiality level of the data itself.
    categories:     compartments stamped on the data.
    integrity:      the object's Biba integrity level.
    """

    name: str
    classification: SecurityLevel = SecurityLevel.UNCLASSIFIED
    categories: set = field(default_factory=set)
    integrity: IntegrityLevel = IntegrityLevel.LOW


@dataclass
class Decision:
    """The answer every model returns.

    allowed: True / False.
    model:   which model made the call (echoed in the API response).
    reason:  the exact rule that decided it, written for a human auditor.
    """

    allowed: bool
    model: str
    reason: str

    def to_dict(self):
        return {"allowed": self.allowed, "model": self.model, "reason": self.reason}
