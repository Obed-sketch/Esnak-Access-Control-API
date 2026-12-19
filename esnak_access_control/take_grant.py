"""Take-Grant — the rights-propagation (safety) model.

The system is a directed graph. Nodes are subjects and objects; an
edge X --{rights}--> Y means "X holds these rights over Y". Rights:

    t = take    g = grant    r = read    w = write

Two rules let rights MOVE through the graph:

- TAKE rule:  if X holds 't' over Y, and Y holds right a over Z,
              then X can TAKE right a over Z.      (X --t--> Y --a--> Z)
- GRANT rule: if X holds 'g' over Z, and X holds right a over Y,
              then X can GRANT right a over Y to Z. (X --g--> Z, X --a--> Y)

The safety question — "can right a ever leak from where it is to node
Z?" — is the CAN-SHARE question: can_share(a, X, Z) is True when the
take/grant rules, applied repeatedly, can put right a over Z into X's
hands. If can_share is False, the configuration is provably safe
against that leak.

Implementation note: can_share is computed as a fixpoint. We copy the
graph, then apply the take and grant rules in a loop until a full pass
adds no new rights. Every application is an explicit conditional, and
the graph sizes in client assessments are small, so the loop always
terminates quickly.
"""

from .models import Decision

MODEL = "Take-Grant"

ALL_RIGHTS = {"t", "g", "r", "w"}


class TakeGrantGraph:
    """edges: {(source, target): set of rights}"""

    def __init__(self):
        self.nodes = set()
        self.edges = {}

    def add_node(self, node):
        self.nodes.add(node)

    def add_edge(self, source, target, rights):
        """Give `source` the listed rights over `target`."""
        rights = set(rights)
        unknown = rights - ALL_RIGHTS
        if unknown:
            raise ValueError(f"Unknown right(s): {sorted(unknown)}")
        self.nodes.add(source)
        self.nodes.add(target)
        self.edges.setdefault((source, target), set()).update(rights)

    def rights_of(self, source, target):
        return set(self.edges.get((source, target), set()))

    # -- propagation ---------------------------------------------------

    def _propagate(self):
        """Apply the take and grant rules until nothing changes.

        Returns a working copy of the edges with every derivable right
        filled in. The original graph is not modified.
        """
        edges = {pair: set(rights) for pair, rights in self.edges.items()}

        def has(src, dst, right):
            return right in edges.get((src, dst), set())

        changed = True
        while changed:
            changed = False
            for x in self.nodes:
                for y in self.nodes:
                    for z in self.nodes:
                        # TAKE rule: X --t--> Y and Y --a--> Z
                        #            => X gains a over Z.
                        if has(x, y, "t"):
                            for a in list(edges.get((y, z), set())):
                                if not has(x, z, a):
                                    edges.setdefault((x, z), set()).add(a)
                                    changed = True
                        # GRANT rule: X --g--> Z and X --a--> Y
                        #             => Z gains a over Y.
                        if has(x, z, "g"):
                            for a in list(edges.get((x, y), set())):
                                if not has(z, y, a):
                                    edges.setdefault((z, y), set()).add(a)
                                    changed = True
        return edges

    # -- the safety question -------------------------------------------

    def can_share(self, right, source, target) -> Decision:
        """Can `source` ever obtain `right` over `target` through the
        take/grant rules? This is the Take-Grant safety check."""
        if right not in ALL_RIGHTS:
            return Decision(False, MODEL,
                            f"Unknown right {right!r}: use one of "
                            f"t (take), g (grant), r (read), w (write).")
        if source not in self.nodes or target not in self.nodes:
            return Decision(False, MODEL,
                            f"DENIED: {source!r} or {target!r} is not a "
                            f"node in this Take-Grant graph.")
        # Fast path: the right is already held directly.
        if right in self.rights_of(source, target):
            return Decision(True, MODEL,
                            f"UNSAFE (can share): {source!r} already "
                            f"holds right {right!r} over {target!r} "
                            f"directly.")
        # Full check: propagate every derivable right, then look again.
        derived = self._propagate()
        if right in derived.get((source, target), set()):
            return Decision(True, MODEL,
                            f"UNSAFE (can share): right {right!r} over "
                            f"{target!r} can reach {source!r} through a "
                            f"chain of take/grant rules, even though it "
                            f"is not held directly today.")
        return Decision(False, MODEL,
                        f"SAFE: no chain of take/grant rules can move "
                        f"right {right!r} over {target!r} to "
                        f"{source!r}; the configuration provably "
                        f"prevents this leak.")
