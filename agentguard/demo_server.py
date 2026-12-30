#!/usr/bin/env python3
"""Standalone AgentGuard HK interactive API demo server (Python stdlib only)."""
from __future__ import annotations

import argparse
import json
from dataclasses import asdict
from http import HTTPStatus
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from typing import Any, Dict

from .reconciler import LedgerRecord, MultiRailReconciler, check_hkma_lerm_band
from .risk_firewall import AgentGuardFirewall, PaymentIntent


def make_handler(firewall: AgentGuardFirewall):
    class Handler(BaseHTTPRequestHandler):
        def log_message(self, fmt: str, *args: Any) -> None:
            return

        def _json(self, code: int, body: Dict[str, Any]) -> None:
            raw = json.dumps(body, indent=2).encode("utf-8")
            self.send_response(code)
            self.send_header("Content-Type", "application/json; charset=utf-8")
            self.send_header("Content-Length", str(len(raw)))
            self.end_headers()
            self.wfile.write(raw)

        def do_GET(self) -> None:  # noqa: N802
            if self.path == "/api/health":
                self._json(HTTPStatus.OK, {"ok": True, "service": "agentguard_hk"})
                return
            if self.path == "/api/audit-verify":
                ok, bad_idx = firewall.verify_audit_chain()
                self._json(HTTPStatus.OK, {"ok": ok, "bad_index": bad_idx, "entries": len(firewall.get_audit_log())})
                return
            if self.path.startswith("/api/lerm-band"):
                self._json(HTTPStatus.OK, check_hkma_lerm_band(firewall.policy.usd_to_hkd_rate))
                return
            self._json(HTTPStatus.OK, {
                "service": "AgentGuard HK",
                "endpoints": ["/api/health", "/api/evaluate", "/api/reconcile", "/api/audit-verify", "/api/lerm-band"],
            })

        def do_POST(self) -> None:  # noqa: N802
            length = int(self.headers.get("Content-Length") or "0")
            body = json.loads(self.rfile.read(length).decode("utf-8")) if length > 0 else {}
            if self.path == "/api/evaluate":
                intent = PaymentIntent(
                    intent_id=str(body.get("intent_id", "demo-001")),
                    agent_id=str(body.get("agent_id", "treasury-agent-1")),
                    rail=str(body.get("rail", "FPS_HKD")),
                    amount=float(body.get("amount", 0.0)),
                    currency=str(body.get("currency", "HKD")),
                    recipient_id=str(body.get("recipient_id", "fps:+85290000001")),
                    purpose=str(body.get("purpose", "vendor settlement")),
                    memo=str(body.get("memo", "")),
                    is_new_recipient=bool(body.get("is_new_recipient", False)),
                    has_prompt_injection_signal=bool(body.get("has_prompt_injection_signal", False)),
                    human_approved=bool(body.get("human_approved", False)),
                )
                self._json(HTTPStatus.OK, asdict(firewall.evaluate(intent)))
                return
            if self.path == "/api/reconcile":
                rec = MultiRailReconciler(hkd_per_usd=float(body.get("hkd_per_usd", 7.80)))
                internal = [LedgerRecord(**r) for r in body.get("internal", [])]
                external = [LedgerRecord(**r) for r in body.get("external", [])]
                self._json(HTTPStatus.OK, asdict(rec.reconcile(internal, external)))
                return
            self._json(HTTPStatus.NOT_FOUND, {"ok": False, "error": "not found"})

    return Handler


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--host", default="127.0.0.1")
    ap.add_argument("--port", type=int, default=8090)
    args = ap.parse_args()
    srv = ThreadingHTTPServer((args.host, args.port), make_handler(AgentGuardFirewall()))
    print(f"AgentGuard HK API demo listening on http://{args.host}:{args.port}")
    try:
        srv.serve_forever()
    except KeyboardInterrupt:
        pass
    finally:
        srv.server_close()
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
