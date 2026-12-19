"""Bell-LaPadula (BLP) — the confidentiality model.

Developed for military/government systems. It answers one question:
"could this access leak classified information to someone not cleared
for it?" Three properties do the work:

1. Simple Security Property  — NO READ UP.
   A subject may read an object only if the subject's clearance is at
   or above the object's classification.

2. *-Property (Star Property) — NO WRITE DOWN.
   A subject may write to an object only if the object's classification
   is at or above the subject's clearance. This stops a cleared user
   (or malware running as one) from copying secrets into a low-level
   file where uncleared people could read them.

3. Strong *-Property — write only at your own level.
   A stricter variant: read and write are both allowed only when the
   subject's level EQUALS the object's level.

On top of the levels sits the discretionary / need-to-know check:
the object's compartments (categories) must be a subset of the
subject's compartments. Being cleared SECRET does not grant access to
a SECRET//NUC compartment you have no need to know.
"""

from .models import Decision, Object, Subject

MODEL = "Bell-LaPadula"


def _categories_ok(subject: Subject, obj: Object) -> bool:
    """Need-to-know: every compartment on the object must be one the
    subject is cleared into."""
    return obj.categories.issubset(subject.categories)


def check_read(subject: Subject, obj: Object) -> Decision:
    """Simple Security Property: no read up + need-to-know."""
    # Rule 1a: the subject's clearance must dominate the object's level.
    if subject.clearance < obj.classification:
        return Decision(
            False,
            MODEL,
            f"DENIED by Simple Security Property (no read up): subject "
            f"clearance {subject.clearance.name} is below object "
            f"classification {obj.classification.name}.",
        )
    # Rule 1b: need-to-know — compartments must be a subset.
    if not _categories_ok(subject, obj):
        missing = sorted(obj.categories - subject.categories)
        return Decision(
            False,
            MODEL,
            f"DENIED by need-to-know (discretionary check): subject "
            f"lacks compartment(s) {missing} required by the object.",
        )
    return Decision(
        True,
        MODEL,
        f"ALLOWED by Simple Security Property: clearance "
        f"{subject.clearance.name} >= classification "
        f"{obj.classification.name} and all compartments are covered.",
    )


def check_write(subject: Subject, obj: Object, strong_star: bool = False) -> Decision:
    """*-Property: no write down. With strong_star=True, the Strong
    *-Property applies instead: the levels must be exactly equal."""
    if strong_star:
        # Strong *-Property: read/write only at exactly your own level.
        if subject.clearance != obj.classification:
            return Decision(
                False,
                MODEL,
                f"DENIED by Strong *-Property: writes require equal "
                f"levels, but subject is {subject.clearance.name} and "
                f"object is {obj.classification.name}.",
            )
    else:
        # Rule 2: the object's level must dominate the subject's level,
        # otherwise information would flow DOWN to a lower level.
        if obj.classification < subject.clearance:
            return Decision(
                False,
                MODEL,
                f"DENIED by *-Property (no write down): object "
                f"classification {obj.classification.name} is below "
                f"subject clearance {subject.clearance.name}; writing "
                f"here could leak higher-level data downward.",
            )
    # Need-to-know applies to writes too.
    if not _categories_ok(subject, obj):
        missing = sorted(obj.categories - subject.categories)
        return Decision(
            False,
            MODEL,
            f"DENIED by need-to-know (discretionary check): subject "
            f"lacks compartment(s) {missing} required by the object.",
        )
    rule = "Strong *-Property" if strong_star else "*-Property"
    return Decision(
        True,
        MODEL,
        f"ALLOWED by {rule}: no downward information flow and all "
        f"compartments are covered.",
    )


def check_access(subject: Subject, obj: Object, action: str,
                 strong_star: bool = False) -> Decision:
    """Single entry point used by the HTTP API.

    action: "read" or "write". strong_star only affects writes (and,
    per the Strong *-Property definition, reads are also level-equal —
    the API exposes it on writes, the common audit question).
    """
    action = str(action).strip().lower()
    if action == "read":
        return check_read(subject, obj)
    if action == "write":
        return check_write(subject, obj, strong_star=strong_star)
    return Decision(False, MODEL, f"Unknown action {action!r}: use 'read' or 'write'.")
