"""HTTP API for the Esnak Access Control Models.

Standard library only (http.server). Run:

    python -m esnak_access_control.server          # port 8000
    python -m esnak_access_control.server 8080     # custom port

Endpoints (all POST, JSON in / JSON out):

    POST /check/bell-lapadula
    POST /check/biba
    POST /check/clark-wilson
    POST /check/brewer-nash
    POST /check/take-grant
    GET  /            -> service info and endpoint list
    GET  /health      -> {"status": "ok"}

Every check returns: {"allowed": bool, "model": str, "reason": str}
where `reason` names the exact rule that decided the outcome.
"""

import json
import sys
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

from . import bell_lapadula, biba
from .brewer_nash import ChineseWall
from .clark_wilson import ClarkWilsonSystem
from .models import (Object, Subject, parse_integrity_level,
                     parse_security_level)
from .take_grant import TakeGrantGraph


# ----------------------------------------------------------------------
# Request builders: turn JSON payloads into model objects.
# ----------------------------------------------------------------------

def _subject(payload):
    s = payload.get("subject", {})
    return Subject(
        name=s.get("name", "unknown"),
        clearance=parse_security_level(s.get("clearance", "Unclassified")),
        categories=set(s.get("categories", [])),
        integrity=parse_integrity_level(s.get("integrity", "Low")),
    )


def _object(payload):
    o = payload.get("object", {})
    return Object(
        name=o.get("name", "unknown"),
        classification=parse_security_level(o.get("classification", "Unclassified")),
        categories=set(o.get("categories", [])),
        integrity=parse_integrity_level(o.get("integrity", "Low")),
    )


def _clark_wilson_system(payload):
    """Rebuild one client's Clark-Wilson state from the request body,
    so the API stays stateless between calls."""
    system = ClarkWilsonSystem()
    for user in payload.get("users", []):
        system.add_user(user)
    for cdi in payload.get("cdis", []):
        system.add_cdi(cdi)
    for udi in payload.get("udis", []):
        system.add_udi(udi)
    for tp in payload.get("tps", []):
        system.certify_tp(tp["name"], tp["certifier"])
    for triple in payload.get("triples", []):
        system.authorise(triple["user"], triple["tp"], triple["cdi"])
    for cdi, passed in payload.get("ivp_results", {}).items():
        system.record_ivp(cdi, passed)
    return system


def _chinese_wall(payload):
    """Rebuild the wall — including prior access history — from JSON."""
    wall = ChineseWall(
        dataset_company=payload.get("dataset_company", {}),
        coi_classes=payload.get("coi_classes", {}),
        sanitized=payload.get("sanitized", []),
    )
    for subject, datasets in payload.get("history", {}).items():
        wall.history[subject] = set(datasets)
    return wall


def _take_grant_graph(payload):
    graph = TakeGrantGraph()
    for edge in payload.get("edges", []):
        graph.add_edge(edge["from"], edge["to"], edge.get("rights", []))
    return graph


# ----------------------------------------------------------------------
# Route handlers: one function per model.
# ----------------------------------------------------------------------

def handle_bell_lapadula(payload):
    decision = bell_lapadula.check_access(
        _subject(payload), _object(payload),
        payload.get("action", "read"),
        strong_star=bool(payload.get("strong_star", False)),
    )
    return decision.to_dict()


def handle_biba(payload):
    decision = biba.check_access(
        _subject(payload), _object(payload), payload.get("action", "read")
    )
    return decision.to_dict()


def handle_clark_wilson(payload):
    system = _clark_wilson_system(payload)
    operation = str(payload.get("operation", "execute")).strip().lower()
    if operation == "execute":
        decision = system.execute(payload["user"], payload["tp"], payload["cdi"])
    elif operation == "direct_edit":
        decision = system.direct_edit(payload["user"], payload["cdi"])
    elif operation == "convert_udi":
        decision = system.convert_udi(payload["user"], payload["tp"], payload["udi"])
    elif operation == "verify_integrity":
        decision = system.verify_integrity(payload["cdi"])
    else:
        return {"allowed": False, "model": "Clark-Wilson",
                "reason": f"Unknown operation {operation!r}: use execute, "
                          f"direct_edit, convert_udi or verify_integrity."}
    return decision.to_dict()


def handle_brewer_nash(payload):
    wall = _chinese_wall(payload)
    decision = wall.check_access(
        payload.get("subject", "unknown"),
        payload.get("dataset", ""),
        payload.get("action", "read"),
    )
    return decision.to_dict()


def handle_take_grant(payload):
    graph = _take_grant_graph(payload)
    decision = graph.can_share(
        payload.get("right", ""), payload.get("from", ""), payload.get("to", "")
    )
    return decision.to_dict()


ROUTES = {
    "/check/bell-lapadula": handle_bell_lapadula,
    "/check/biba": handle_biba,
    "/check/clark-wilson": handle_clark_wilson,
    "/check/brewer-nash": handle_brewer_nash,
    "/check/take-grant": handle_take_grant,
}


# ----------------------------------------------------------------------
# HTTP plumbing.
# ----------------------------------------------------------------------

class Handler(BaseHTTPRequestHandler):
    server_version = "EsnakAccessControl/1.0"

    def _send_json(self, status, body):
        data = json.dumps(body, indent=2).encode("utf-8")
        self.send_response(status)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(data)))
        self.end_headers()
        self.wfile.write(data)

    def do_GET(self):
        if self.path == "/health":
            self._send_json(200, {"status": "ok"})
        elif self.path == "/":
            self._send_json(200, {
                "service": "Esnak Access Control Models API",
                "endpoints": sorted(ROUTES.keys()),
                "response_format": {"allowed": "bool", "model": "str",
                                    "reason": "str"},
            })
        else:
            self._send_json(404, {"error": f"No route for GET {self.path}"})

    def do_POST(self):
        handler = ROUTES.get(self.path)
        if handler is None:
            self._send_json(404, {"error": f"No route for POST {self.path}",
                                  "endpoints": sorted(ROUTES.keys())})
            return
        try:
            length = int(self.headers.get("Content-Length", 0))
            payload = json.loads(self.rfile.read(length) or b"{}")
            self._send_json(200, handler(payload))
        except (ValueError, KeyError, TypeError) as exc:
            # Bad input is a client error, never a server crash.
            self._send_json(400, {"allowed": False,
                                  "error": f"Bad request: {exc}"})

    def log_message(self, format, *args):  # keep the console quiet
        pass


def main(argv=None):
    argv = sys.argv[1:] if argv is None else argv
    port = int(argv[0]) if argv else 8000
    server = ThreadingHTTPServer(("127.0.0.1", port), Handler)
    print(f"Esnak Access Control Models API listening on http://127.0.0.1:{port}")
    try:
        server.serve_forever()
    except KeyboardInterrupt:
        print("\nShutting down.")


if __name__ == "__main__":
    main()
