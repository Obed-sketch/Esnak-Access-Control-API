"""Clark-Wilson — the commercial integrity model.

Where BLP/Biba guard classified data with levels, Clark-Wilson guards
business data with WELL-FORMED TRANSACTIONS. Its vocabulary:

- CDI  (Constrained Data Item):   data that must stay valid — ledgers,
  account balances, inventory. CDIs may ONLY be changed by a TP.
- UDI  (Unconstrained Data Item): raw, untrusted input — a typed-in
  invoice, an uploaded file. UDIs are outside the integrity rules until
  a TP validates and converts them into CDIs.
- TP   (Transformation Procedure): a certified program/procedure — the
  ONLY way a CDI may change. Like a stored procedure with an audit.
- IVP  (Integrity Verification Procedure): a check that confirms CDIs
  are in a valid state (e.g. "the books balance").

Enforcement rules implemented here:

C1/C2  CDIs are only modified by certified TPs, and IVPs verify them.
E1     Only a TP may modify a CDI — direct user edits are denied.
E2     Access triples: a request is a (user, TP, CDI) triple and is
       allowed only if that exact triple is authorised.
E3     The user must be authenticated (a known, registered user).
E4 / Separation of duties: the person who CERTIFIED a TP may not be
       the person who EXECUTES it on a CDI. Certifier != executor.
"""

from .models import Decision

MODEL = "Clark-Wilson"


class ClarkWilsonSystem:
    """Holds the certification and authorisation state for one client
    environment. In the HTTP API a fresh system is built from the JSON
    payload of each request, so requests stay stateless."""

    def __init__(self):
        self.users = set()                 # registered (authenticated) users
        self.cdis = set()                  # names of Constrained Data Items
        self.udis = set()                  # names of Unconstrained Data Items
        self.tps = {}                      # tp name -> certifier name
        self.triples = set()               # {(user, tp, cdi)} authorised access
        self.ivp_results = {}              # cdi name -> last IVP passed? (bool)

    # -- registration helpers (used by demos, tests and the API) -------

    def add_user(self, user):
        self.users.add(user)

    def add_cdi(self, cdi):
        self.cdis.add(cdi)

    def add_udi(self, udi):
        self.udis.add(udi)

    def certify_tp(self, tp, certifier):
        """C2: a TP is certified by a security officer / auditor."""
        self.tps[tp] = certifier

    def authorise(self, user, tp, cdi):
        """E2: grant one access triple (user, TP, CDI)."""
        self.triples.add((user, tp, cdi))

    def record_ivp(self, cdi, passed):
        """C1: store the result of the latest IVP run against a CDI."""
        self.ivp_results[cdi] = bool(passed)

    # -- the checks ----------------------------------------------------

    def execute(self, user, tp, cdi) -> Decision:
        """Decide whether `user` may run transformation `tp` on `cdi`.

        The ifs run in audit order: identity first, then the object
        type, then certification, then the triple, then duties.
        """
        # E3: the user must be a known, authenticated identity.
        if user not in self.users:
            return Decision(False, MODEL,
                            f"DENIED by E3 (authentication): user {user!r} "
                            f"is not a registered, authenticated user.")
        # E1: TPs operate on CDIs. A UDI is not a valid target until a
        # TP has converted it (see convert_udi).
        if cdi in self.udis:
            return Decision(False, MODEL,
                            f"DENIED by E1: {cdi!r} is an Unconstrained "
                            f"Data Item (UDI). UDIs cannot be transformed "
                            f"directly; a TP must validate and convert "
                            f"them into a CDI first.")
        if cdi not in self.cdis:
            return Decision(False, MODEL,
                            f"DENIED: {cdi!r} is not a registered CDI in "
                            f"this system.")
        # C2: the TP itself must be certified.
        if tp not in self.tps:
            return Decision(False, MODEL,
                            f"DENIED by C2 (certification): TP {tp!r} is "
                            f"not a certified Transformation Procedure; "
                            f"only certified TPs may modify a CDI.")
        # E4, separation of duties: certifier of the TP != its executor.
        if self.tps[tp] == user:
            return Decision(False, MODEL,
                            f"DENIED by separation of duties: {user!r} "
                            f"certified TP {tp!r} and therefore may not "
                            f"also execute it.")
        # E2: the exact (user, TP, CDI) triple must be authorised.
        if (user, tp, cdi) not in self.triples:
            return Decision(False, MODEL,
                            f"DENIED by E2 (access triple): the triple "
                            f"(user={user!r}, TP={tp!r}, CDI={cdi!r}) is "
                            f"not authorised.")
        return Decision(True, MODEL,
                        f"ALLOWED: certified TP {tp!r} executed by "
                        f"authorised user {user!r} on CDI {cdi!r} under "
                        f"a valid access triple.")

    def direct_edit(self, user, cdi) -> Decision:
        """E1: a user trying to edit a CDI WITHOUT going through a TP."""
        if cdi in self.cdis:
            return Decision(False, MODEL,
                            f"DENIED by E1: CDIs may only be modified "
                            f"by a certified Transformation Procedure; "
                            f"direct edits by {user!r} are not permitted.")
        return Decision(False, MODEL,
                        f"DENIED: {cdi!r} is not a registered CDI in "
                        f"this system.")

    def convert_udi(self, user, tp, udi) -> Decision:
        """The one legal path for raw input: a certified TP validates a
        UDI and converts it into a CDI."""
        if udi not in self.udis:
            return Decision(False, MODEL,
                            f"DENIED: {udi!r} is not a registered UDI.")
        if tp not in self.tps:
            return Decision(False, MODEL,
                            f"DENIED by C2 (certification): TP {tp!r} is "
                            f"not certified to convert UDIs.")
        if self.tps[tp] == user:
            return Decision(False, MODEL,
                            f"DENIED by separation of duties: {user!r} "
                            f"certified TP {tp!r} and may not execute it.")
        # Conversion succeeds: the item joins the protected CDI set.
        self.udis.discard(udi)
        self.cdis.add(udi)
        return Decision(True, MODEL,
                        f"ALLOWED: TP {tp!r} validated UDI {udi!r} and "
                        f"converted it into a CDI; it is now protected "
                        f"data.")

    def verify_integrity(self, cdi) -> Decision:
        """C1: report the latest IVP result recorded for a CDI."""
        if cdi not in self.cdis:
            return Decision(False, MODEL,
                            f"DENIED: {cdi!r} is not a registered CDI in "
                            f"this system.")
        if cdi not in self.ivp_results:
            return Decision(False, MODEL,
                            f"DENIED by C1: no Integrity Verification "
                            f"Procedure (IVP) result on record for CDI "
                            f"{cdi!r}; integrity is unverified.")
        if not self.ivp_results[cdi]:
            return Decision(False, MODEL,
                            f"DENIED by C1: the latest IVP for CDI "
                            f"{cdi!r} FAILED; the data is not in a "
                            f"verified valid state.")
        return Decision(True, MODEL,
                        f"ALLOWED by C1: the latest IVP for CDI "
                        f"{cdi!r} passed; integrity is verified.")
