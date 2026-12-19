# Esnak Access Control Models API

A small, dependency-free API that enforces the classic formal
access-control models used in security audits and client engagements.
Every decision is made by explicit conditional rules, and every answer
names the exact rule that allowed or denied the request — the way an
auditor needs to see it.

Built with the Python standard library only (`http.server`). No pip
installs, no frameworks.

## The models

### Bell-LaPadula — confidentiality
For classified environments. **No read up** (Simple Security Property),
**no write down** (\*-Property), an optional **Strong \*-Property**
(write only at exactly your own level), and a **need-to-know**
discretionary check on compartments. Levels:
Unclassified < Confidential < Secret < Top Secret.

### Biba — integrity *(bonus model, the mirror of Bell-LaPadula)*
**No read down** (Simple Integrity Property) and **no write up**
(\*-Integrity Property), so untrusted data can never contaminate
trusted systems or decisions.

### Clark-Wilson — commercial integrity
Business data changes only through **certified Transformation
Procedures (TPs)** acting on **Constrained Data Items (CDIs)**.
Raw input is an **Unconstrained Data Item (UDI)** until a TP validates
it. Enforcement covers access triples **(user, TP, CDI)**, **Integrity
Verification Procedures (IVPs)**, and **separation of duties** — the
person who certifies a TP may never execute it.

### Brewer-Nash — Chinese Wall (conflict of interest)
For firms serving competing clients. Datasets belong to companies;
companies sit in **conflict-of-interest (COI) classes**. Once a subject
reads one company's data, the wall denies every competitor in the same
class. **Sanitized** data is exempt. The write rule stops information
flowing across the wall in the other direction.

### Take-Grant — rights propagation safety
The system is a directed graph of subjects/objects with rights
`t` (take), `g` (grant), `r` (read), `w` (write). The API answers the
**can-share** safety question: could a given right ever reach a given
node through the take and grant rules? If not, the configuration is
provably safe against that leak.

## Run it

```bash
python -m esnak_access_control.server          # http://127.0.0.1:8000
python -m esnak_access_control.server 8080     # custom port
python demo.py                                 # narrated client scenarios
python -m unittest discover -s tests -v        # test suite
```

## Endpoints

All checks are `POST` with a JSON body and return:

```json
{ "allowed": true, "model": "Bell-LaPadula", "reason": "the rule that decided it" }
```

### POST /check/bell-lapadula

```bash
curl -s -X POST http://127.0.0.1:8000/check/bell-lapadula \
  -H "Content-Type: application/json" \
  -d '{
        "subject": {"name": "Ama Serwaa", "clearance": "Secret",
                    "categories": ["NUC"]},
        "object":  {"name": "war-plan.pdf", "classification": "Secret",
                    "categories": ["NUC"]},
        "action": "read"
      }'
```

```json
{ "allowed": true, "model": "Bell-LaPadula",
  "reason": "ALLOWED by Simple Security Property: clearance SECRET >= classification SECRET and all compartments are covered." }
```

Add `"strong_star": true` to apply the Strong \*-Property to writes.

### POST /check/biba

Same shape as Bell-LaPadula, using `"integrity"` values
(`Untrusted`, `Low`, `High`, `Critical`) on subject and object.

```bash
curl -s -X POST http://127.0.0.1:8000/check/biba \
  -H "Content-Type: application/json" \
  -d '{
        "subject": {"name": "SCADA Controller", "integrity": "Critical"},
        "object":  {"name": "public-weather-feed", "integrity": "Untrusted"},
        "action": "read"
      }'
```

```json
{ "allowed": false, "model": "Biba",
  "reason": "DENIED by Simple Integrity Property (no read down): ..." }
```

### POST /check/clark-wilson

The full client state travels with the request (users, CDIs, UDIs,
certified TPs, authorised triples), keeping the API stateless.
`operation` is one of `execute`, `direct_edit`, `convert_udi`,
`verify_integrity`.

```bash
curl -s -X POST http://127.0.0.1:8000/check/clark-wilson \
  -H "Content-Type: application/json" \
  -d '{
        "users": ["Efua Mensah", "Yaw Darko"],
        "cdis": ["general-ledger"],
        "udis": ["handwritten-deposit-slip"],
        "tps": [{"name": "post-transaction", "certifier": "Yaw Darko"}],
        "triples": [{"user": "Efua Mensah", "tp": "post-transaction",
                     "cdi": "general-ledger"}],
        "operation": "execute",
        "user": "Efua Mensah", "tp": "post-transaction",
        "cdi": "general-ledger"
      }'
```

```json
{ "allowed": true, "model": "Clark-Wilson",
  "reason": "ALLOWED: certified TP 'post-transaction' executed by authorised user 'Efua Mensah' on CDI 'general-ledger' under a valid access triple." }
```

### POST /check/brewer-nash

Include the subject's prior `history` — the wall is dynamic, so past
reads decide future ones.

```bash
curl -s -X POST http://127.0.0.1:8000/check/brewer-nash \
  -H "Content-Type: application/json" \
  -d '{
        "dataset_company": {"bank-a-files": "Bank A",
                            "bank-b-files": "Bank B"},
        "coi_classes": {"Retail Banking": ["Bank A", "Bank B"]},
        "sanitized": [],
        "history": {"Akosua Frimpong": ["bank-a-files"]},
        "subject": "Akosua Frimpong",
        "dataset": "bank-b-files",
        "action": "read"
      }'
```

```json
{ "allowed": false, "model": "Brewer-Nash (Chinese Wall)",
  "reason": "DENIED by the Simple Security Rule (Chinese Wall): 'Akosua Frimpong' has already accessed data for 'Bank A', a competitor of 'Bank B' in COI class 'Retail Banking'. The wall is up." }
```

### POST /check/take-grant

```bash
curl -s -X POST http://127.0.0.1:8000/check/take-grant \
  -H "Content-Type: application/json" \
  -d '{
        "edges": [
          {"from": "lead-engineer", "to": "project-repo", "rights": ["r", "w"]},
          {"from": "lead-engineer", "to": "contractor", "rights": ["g"]}
        ],
        "right": "r", "from": "contractor", "to": "project-repo"
      }'
```

```json
{ "allowed": true, "model": "Take-Grant",
  "reason": "UNSAFE (can share): right 'r' over 'project-repo' can reach 'contractor' through a chain of take/grant rules, even though it is not held directly today." }
```

`allowed: true` in Take-Grant means the right **can** propagate — i.e.
the leak is possible and the configuration is unsafe for that pair.
`allowed: false` carries a `SAFE:` reason.

## Project layout

```
esnak_access_control/
    models.py          shared types: Subject, Object, Decision, levels
    bell_lapadula.py   confidentiality (no read up / no write down)
    biba.py            integrity (no read down / no write up)
    clark_wilson.py    well-formed transactions, TPs, CDIs, SoD
    brewer_nash.py     Chinese Wall, COI classes, access history
    take_grant.py      rights graph + can-share safety check
    server.py          the HTTP API (stdlib http.server)
demo.py                narrated scenarios per model
tests/                 unittest suite (stdlib only)
```

## Notes

- All example people and companies are fictional training data.
- The rule checks live in the model modules as plain conditionals, so
  the code doubles as teaching material: open a module and read the
  policy top to bottom.
