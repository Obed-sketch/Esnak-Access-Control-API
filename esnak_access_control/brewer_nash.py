"""Brewer-Nash — the Chinese Wall model (conflict of interest).

Built for consultancies, law firms and banks: firms that serve
COMPETING clients must never let one client's data leak to a team
working for its competitor.

Vocabulary:

- Every dataset belongs to one COMPANY (e.g. "Bank A").
- Companies that compete sit in the same CONFLICT-OF-INTEREST (COI)
  CLASS (e.g. COI class "Retail Banking" = {Bank A, Bank B, Bank C}).
- SANITIZED data (public filings, anonymised statistics) carries no
  company secrets and is exempt from the wall.

Rules implemented here:

1. Simple Security Rule (read): a subject may read a company's dataset
   only if they have NOT previously read a dataset of a DIFFERENT
   company in the same COI class. The moment you read Bank A's data,
   the wall goes up against Bank B and Bank C. History matters — that
   is what makes this model dynamic.

2. *-Property (write): a subject may write to a company's dataset only
   if they could read it AND they have never read ANY other company's
   unsanitized dataset at all. Otherwise a consultant could copy
   Client X's secrets into Client Y's files — information flow across
   the wall in the other direction.
"""

from .models import Decision

MODEL = "Brewer-Nash (Chinese Wall)"


class ChineseWall:
    """Tracks COI classes and each subject's access history.

    dataset_company: {dataset name: company name}
    coi_classes:     {class name: {company names that conflict}}
    sanitized:       {dataset names exempt from the wall}
    history:         {subject name: {dataset names read}} — the memory
                     that makes the wall dynamic.
    """

    def __init__(self, dataset_company=None, coi_classes=None, sanitized=None):
        self.dataset_company = dict(dataset_company or {})
        self.coi_classes = {k: set(v) for k, v in (coi_classes or {}).items()}
        self.sanitized = set(sanitized or ())
        self.history = {}

    # -- helpers -------------------------------------------------------

    def _class_of(self, company):
        """Return the COI class a company belongs to, or None."""
        for class_name, companies in self.coi_classes.items():
            if company in companies:
                return class_name
        return None

    def _companies_read(self, subject):
        """Companies whose unsanitized datasets the subject has read."""
        companies = set()
        for dataset in self.history.get(subject, set()):
            if dataset not in self.sanitized and dataset in self.dataset_company:
                companies.add(self.dataset_company[dataset])
        return companies

    # -- the checks ----------------------------------------------------

    def check_read(self, subject, dataset, record=True) -> Decision:
        """Simple Security Rule. On ALLOW the read is recorded in the
        subject's history, which is what raises the wall afterwards."""
        if dataset not in self.dataset_company:
            return Decision(False, MODEL,
                            f"DENIED: dataset {dataset!r} is not "
                            f"registered in this Chinese Wall policy.")
        # Sanitized data is exempt: no secrets, no wall.
        if dataset in self.sanitized:
            if record:
                self.history.setdefault(subject, set()).add(dataset)
            return Decision(True, MODEL,
                            f"ALLOWED: dataset {dataset!r} is sanitized "
                            f"data; sanitized data is exempt from the "
                            f"Chinese Wall.")
        company = self.dataset_company[dataset]
        coi_class = self._class_of(company)
        # The wall: has the subject already read a COMPETITOR in the
        # same COI class?
        if coi_class is not None:
            for other in self._companies_read(subject):
                if other != company and other in self.coi_classes[coi_class]:
                    return Decision(
                        False, MODEL,
                        f"DENIED by the Simple Security Rule (Chinese "
                        f"Wall): {subject!r} has already accessed data "
                        f"for {other!r}, a competitor of {company!r} in "
                        f"COI class {coi_class!r}. The wall is up.")
        if record:
            self.history.setdefault(subject, set()).add(dataset)
        return Decision(True, MODEL,
                        f"ALLOWED: no conflict — {subject!r} has not "
                        f"accessed a competitor of {company!r} in COI "
                        f"class {coi_class!r}.")

    def check_write(self, subject, dataset) -> Decision:
        """*-Property: no information flow across the wall by writing."""
        if dataset not in self.dataset_company:
            return Decision(False, MODEL,
                            f"DENIED: dataset {dataset!r} is not "
                            f"registered in this Chinese Wall policy.")
        if dataset in self.sanitized:
            return Decision(True, MODEL,
                            f"ALLOWED: dataset {dataset!r} is sanitized "
                            f"data; writes to sanitized data are exempt.")
        company = self.dataset_company[dataset]
        # Condition 1: the subject must be able to READ the target
        # (checked without recording a new read).
        read_check = self.check_read(subject, dataset, record=False)
        if not read_check.allowed:
            return Decision(False, MODEL,
                            f"DENIED by *-Property: the write fails the "
                            f"read rule first — {read_check.reason}")
        # Condition 2: the subject must hold NO other company's data.
        # Anything they have read elsewhere could flow into this file.
        others = self._companies_read(subject) - {company}
        if others:
            return Decision(False, MODEL,
                            f"DENIED by *-Property (no flow across the "
                            f"wall): {subject!r} has accessed data for "
                            f"{sorted(others)}, which could leak into "
                            f"{company!r}'s dataset through this write.")
        return Decision(True, MODEL,
                        f"ALLOWED by *-Property: {subject!r} holds only "
                        f"{company!r} data, so nothing foreign can flow "
                        f"into this dataset.")

    def check_access(self, subject, dataset, action) -> Decision:
        action = str(action).strip().lower()
        if action == "read":
            return self.check_read(subject, dataset)
        if action == "write":
            return self.check_write(subject, dataset)
        return Decision(False, MODEL,
                        f"Unknown action {action!r}: use 'read' or 'write'.")
