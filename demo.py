"""Demo: realistic Esnak client scenarios for every model.

Run:  python demo.py

Each scenario prints the decision and the exact rule behind it — the
same output an auditor would see from the HTTP API.
"""

from esnak_access_control import bell_lapadula, biba
from esnak_access_control.brewer_nash import ChineseWall
from esnak_access_control.clark_wilson import ClarkWilsonSystem
from esnak_access_control.models import (IntegrityLevel, Object,
                                         SecurityLevel, Subject)
from esnak_access_control.take_grant import TakeGrantGraph


def show(title, decision):
    verdict = "ALLOW" if decision.allowed else "DENY "
    print(f"[{verdict}] {title}\n         -> {decision.reason}\n")


print("=" * 72)
print("BELL-LAPADULA — a defence contractor's document store")
print("=" * 72)
analyst = Subject("Ama Serwaa", SecurityLevel.SECRET, {"NUC", "CRYPTO"})
intern = Subject("Kofi Boateng", SecurityLevel.CONFIDENTIAL, set())
war_plan = Object("war-plan.pdf", SecurityLevel.SECRET, {"NUC"})
memo = Object("cafeteria-memo.txt", SecurityLevel.CONFIDENTIAL, set())

show("Analyst (SECRET, NUC) reads the SECRET//NUC war plan",
     bell_lapadula.check_read(analyst, war_plan))
show("Intern (CONFIDENTIAL) tries to read the SECRET war plan",
     bell_lapadula.check_read(intern, war_plan))
show("Analyst (SECRET) tries to write notes into a CONFIDENTIAL memo",
     bell_lapadula.check_write(analyst, memo))
show("Analyst writes at exactly her level (Strong *-Property)",
     bell_lapadula.check_write(analyst, war_plan, strong_star=True))

print("=" * 72)
print("BIBA — a water utility's control network (bonus model)")
print("=" * 72)
scada = Subject("SCADA Controller", integrity=IntegrityLevel.CRITICAL)
sensor_feed = Object("public-weather-feed", integrity=IntegrityLevel.UNTRUSTED)
show("SCADA controller (CRITICAL) tries to read an UNTRUSTED feed",
     biba.check_read(scada, sensor_feed))
show("SCADA controller writes to a HIGH integrity control log",
     biba.check_write(scada, Object("control-log",
                                    integrity=IntegrityLevel.HIGH)))

print("=" * 72)
print("CLARK-WILSON — a credit union's ledger")
print("=" * 72)
cw = ClarkWilsonSystem()
cw.add_user("Efua Mensah")       # teller
cw.add_user("Yaw Darko")         # auditor / certifier
cw.add_cdi("general-ledger")
cw.add_udi("handwritten-deposit-slip")
cw.certify_tp("post-transaction", certifier="Yaw Darko")
cw.authorise("Efua Mensah", "post-transaction", "general-ledger")
cw.record_ivp("general-ledger", passed=True)

show("Teller posts to the ledger through the certified TP",
     cw.execute("Efua Mensah", "post-transaction", "general-ledger"))
show("Teller tries to edit the ledger directly, no TP",
     cw.direct_edit("Efua Mensah", "general-ledger"))
show("The certifier (auditor) tries to run his own TP",
     cw.execute("Yaw Darko", "post-transaction", "general-ledger"))
show("A TP converts a handwritten deposit slip (UDI) into a CDI",
     cw.convert_udi("Efua Mensah", "post-transaction",
                    "handwritten-deposit-slip"))
show("IVP check: do the books balance?",
     cw.verify_integrity("general-ledger"))

print("=" * 72)
print("BREWER-NASH (CHINESE WALL) — an advisory firm with rival bank clients")
print("=" * 72)
wall = ChineseWall(
    dataset_company={
        "bank-a-files": "Bank A", "bank-b-files": "Bank B",
        "airline-x-files": "Airline X",
        "industry-stats-2026": "Public Statistics Office",
    },
    coi_classes={
        "Retail Banking": {"Bank A", "Bank B"},
        "Airlines": {"Airline X", "Airline Y"},
    },
    sanitized={"industry-stats-2026"},
)
consultant = "Akosua Frimpong"
show("Consultant reads Bank A's files (first access)",
     wall.check_read(consultant, "bank-a-files"))
show("Consultant then tries Bank B — a competitor in the same COI class",
     wall.check_read(consultant, "bank-b-files"))
show("Consultant reads sanitized industry statistics (exempt)",
     wall.check_read(consultant, "industry-stats-2026"))
show("Consultant tries to write into Airline X's files while holding "
     "Bank A data", wall.check_write(consultant, "airline-x-files"))

print("=" * 72)
print("TAKE-GRANT — can a contractor's read right leak to an outsider?")
print("=" * 72)
graph = TakeGrantGraph()
graph.add_edge("lead-engineer", "project-repo", ["r", "w"])
graph.add_edge("lead-engineer", "contractor", ["g"])       # can grant
graph.add_edge("temp-worker", "contractor", ["t"])          # can take from
graph.add_edge("temp-worker", "public-forum", ["w"])

show("Can the contractor obtain READ over the project repo? "
     "(lead can grant it)",
     graph.can_share("r", "contractor", "project-repo"))
show("Can the temp worker obtain READ over the project repo? "
     "(grant + take chain)",
     graph.can_share("r", "temp-worker", "project-repo"))
show("Can the public forum obtain READ over the project repo? "
     "(no take/grant path)",
     graph.can_share("r", "public-forum", "project-repo"))
