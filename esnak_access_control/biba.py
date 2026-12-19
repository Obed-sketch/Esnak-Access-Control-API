"""Biba — the integrity model. (Bonus model: the mirror image of BLP.)

Bell-LaPadula protects confidentiality with "no read up, no write
down". Biba protects INTEGRITY with the exact opposite flow rules:

1. Simple Integrity Property — NO READ DOWN.
   A high-integrity subject may not read low-integrity data, because
   untrusted data would contaminate trusted decisions.

2. *-Integrity Property — NO WRITE UP.
   A low-integrity subject may not write to a high-integrity object,
   because untrusted input must not modify trusted data.

Think of it as: dirty data must never flow into clean systems, and
clean systems must never base decisions on dirty data.
"""

from .models import Decision, Object, Subject

MODEL = "Biba"


def check_read(subject: Subject, obj: Object) -> Decision:
    """Simple Integrity Property: no read down."""
    # The object's integrity must be at or above the subject's,
    # otherwise the subject would be consuming less-trusted data.
    if obj.integrity < subject.integrity:
        return Decision(
            False,
            MODEL,
            f"DENIED by Simple Integrity Property (no read down): "
            f"object integrity {obj.integrity.name} is below subject "
            f"integrity {subject.integrity.name}; trusted processes "
            f"must not consume less-trusted data.",
        )
    return Decision(
        True,
        MODEL,
        f"ALLOWED by Simple Integrity Property: object integrity "
        f"{obj.integrity.name} >= subject integrity "
        f"{subject.integrity.name}.",
    )


def check_write(subject: Subject, obj: Object) -> Decision:
    """*-Integrity Property: no write up."""
    # The subject's integrity must be at or above the object's,
    # otherwise untrusted input would modify trusted data.
    if subject.integrity < obj.integrity:
        return Decision(
            False,
            MODEL,
            f"DENIED by *-Integrity Property (no write up): subject "
            f"integrity {subject.integrity.name} is below object "
            f"integrity {obj.integrity.name}; less-trusted subjects "
            f"must not modify more-trusted data.",
        )
    return Decision(
        True,
        MODEL,
        f"ALLOWED by *-Integrity Property: subject integrity "
        f"{subject.integrity.name} >= object integrity "
        f"{obj.integrity.name}.",
    )


def check_access(subject: Subject, obj: Object, action: str) -> Decision:
    """Single entry point used by the HTTP API."""
    action = str(action).strip().lower()
    if action == "read":
        return check_read(subject, obj)
    if action == "write":
        return check_write(subject, obj)
    return Decision(False, MODEL, f"Unknown action {action!r}: use 'read' or 'write'.")
