#!/usr/bin/env python3
"""Standalone AgentGuard HK interactive API demo server (Python stdlib only)."""
from __future__ import annotations

import argparse
import json
from dataclasses import asdict
from http import HTTPStatus
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from typing import Any, Dict
from urllib.parse import parse_qs, urlparse

from .reconciler import LedgerRecord, MultiRailReconciler, check_hkma_lerm_band
from .risk_firewall import AgentGuardFirewall, PaymentIntent

MAX_BODY_BYTES = 1_048_576  # 1 MiB


def make_handler(firewall: AgentGuardFirewall):
    class Handler(BaseHTTPRequestHandler):
        def log_message(self, fmt: str, *args: Any) -> None:
            return

        def _json(self, code: int, body: Dict[str, Any]) -> None:
            raw = json.dumps(body, indent=2, allow_nan=False).encode("utf-8")
            self.send_response(code)
            self.send_header("Content-Type", "application/json; charset=utf-8")
            self.send_header("Content-Length", str(len(raw)))
            self.end_headers()
            self.wfile.write(raw)

        def do_GET(self) -> None:  # noqa: N802
            parsed = urlparse(self.path)
            if parsed.path == "/api/health":
                self._json(HTTPStatus.OK, {"ok": True, "service": "agentguard_hk"})
                return
            if parsed.path == "/api/audit-verify":
                ok, bad_idx, count = firewall.verify_audit_chain_with_count()
                self._json(HTTPStatus.OK, {"ok": ok, "bad_index": bad_idx, "entries": count})
                return
            if parsed.path == "/api/lerm-band":
                qs = parse_qs(parsed.query)
                rate_raw = (qs.get("rate") or [None])[0]
                try:
                    rate = float(rate_raw) if rate_raw is not None else firewall.policy.usd_to_hkd_rate
                    self._json(HTTPStatus.OK, check_hkma_lerm_band(rate))
                except (ValueError, TypeError) as exc:
                    self._json(HTTPStatus.BAD_REQUEST, {"ok": False, "error": str(exc)})
                return
            self._json(HTTPStatus.OK, {
                "service": "AgentGuard HK",
                "endpoints": ["/api/health", "/api/evaluate", "/api/approve", "/api/reconcile", "/api/audit-verify", "/api/lerm-band?rate=7.80"],
            })

        def do_POST(self) -> None:  # noqa: N802
            parsed = urlparse(self.path)
            try:
                length = int(self.headers.get("Content-Length") or "0")
                if length < 0 or length > MAX_BODY_BYTES:
                    self._json(HTTPStatus.REQUEST_ENTITY_TOO_LARGE, {"ok": False, "error": "body exceeds 1 MiB limit"})
                    return
                raw = self.rfile.read(length).decode("utf-8") if length > 0 else "{}"
                body = json.loads(raw)
                if not isinstance(body, dict):
                    raise ValueError("JSON body must be an object")
            except (ValueError, TypeError, UnicodeDecodeError) as exc:
                self._json(HTTPStatus.BAD_REQUEST, {"ok": False, "error": f"invalid request body: {exc}"})
                return

            try:
                if parsed.path == "/api/evaluate":
                    # Never trust caller-supplied human_approved on /api/evaluate.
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
                        human_approved=False,
                    )
                    self._json(HTTPStatus.OK, asdict(firewall.evaluate(intent, trust_caller_human_approved=False)))
                    return
                if parsed.path == "/api/approve":
                    hold_id = str(body.get("hold_id") or "")
                    secret = str(body.get("approval_secret") or "")
                    self._json(HTTPStatus.OK, asdict(firewall.approve_hold(hold_id, secret)))
                    return
                if parsed.path == "/api/reconcile":
                    rec = MultiRailReconciler(hkd_per_usd=float(body.get("hkd_per_usd", 7.80)))
                    internal = [LedgerRecord(**r) for r in body.get("internal", [])]
                    external = [LedgerRecord(**r) for r in body.get("external", [])]
                    self._json(HTTPStatus.OK, asdict(rec.reconcile(internal, external)))
                    return
            except PermissionError as exc:
                self._json(HTTPStatus.FORBIDDEN, {"ok": False, "error": str(exc)})
                return
            except (KeyError, ValueError, TypeError) as exc:
                self._json(HTTPStatus.BAD_REQUEST, {"ok": False, "error": str(exc)})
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
