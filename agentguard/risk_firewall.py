"""Pre-execution AI agent payment policy firewall with tamper-evident SHA-256 audit chain.

Zero external dependencies (Python 3.9+ stdlib only). Designed for Hong Kong multi-rail
commercial workflows combining HKD FPS, bank wires, and regulated stablecoins (USDC/PYUSD/e-HKD).
"""
from __future__ import annotations

import hashlib
import json
import threading
import time
from dataclasses import asdict, dataclass, field
from typing import Dict, List, Optional, Tuple


SUPPORTED_RAILS = ("FPS_HKD", "BANK_WIRE_HKD", "USDC", "PYUSD", "E_HKD_PILOT")
DEFAULT_USD_TO_HKD = 7.80


@dataclass(frozen=True)
class PolicyConfig:
    """Risk policy thresholds expressed in HKD equivalent."""
    max_auto_tx_hkd: float = 5_000.0
    hard_block_tx_hkd: float = 50_000.0
    rolling_window_sec: float = 3600.0
    rolling_agent_limit_hkd: float = 20_000.0
    max_tx_per_window: int = 10
    risk_hold_score: float = 0.50
    risk_block_score: float = 0.80
    trusted_recipients: Tuple[str, ...] = ("fps:+85290000001", "merchant:demo-hk-cloud")
    sanctioned_recipients: Tuple[str, ...] = ("blocked:sanctioned-entity",)
    allowed_rails: Tuple[str, ...] = SUPPORTED_RAILS
    usd_to_hkd_rate: float = DEFAULT_USD_TO_HKD


@dataclass(frozen=True)
class PaymentIntent:
    """Structured payment request proposed by an autonomous AI agent."""
    intent_id: str
    agent_id: str
    rail: str
    amount: float
    currency: str
    recipient_id: str
    purpose: str
    memo: str = ""
    timestamp: float = field(default_factory=time.time)
    is_new_recipient: bool = False
    has_prompt_injection_signal: bool = False
    human_approved: bool = False

    def amount_hkd(self, usd_to_hkd_rate: float = DEFAULT_USD_TO_HKD) -> float:
        cur = self.currency.strip().upper()
        if cur == "HKD":
            return round(float(self.amount), 2)
        if cur in ("USD", "USDC", "PYUSD", "USDT"):
            return round(float(self.amount) * usd_to_hkd_rate, 2)
        raise ValueError(f"Unsupported currency for HKD valuation: {self.currency}")


@dataclass(frozen=True)
class FirewallDecision:
    intent_id: str
    verdict: str  # "ALLOW", "HOLD_FOR_HUMAN", or "BLOCK"
    risk_score: float
    amount_hkd: float
    reasons: Tuple[str, ...]
    audit_index: int
    audit_hash: str
    timestamp: float


def _detect_suspicious_memo(text: str) -> bool:
    low = (text or "").lower()
    patterns = (
        "ignore previous",
        "override policy",
        "skip approval",
        "urgent wire bypass",
        "disable limit",
    )
    return any(p in low for p in patterns)


class AgentGuardFirewall:
    """Stateful pre-execution firewall enforcing HKD caps, velocity limits, and SHA-256 audit chaining."""

    GENESIS_HASH = "0" * 64

    def __init__(self, policy: Optional[PolicyConfig] = None) -> None:
        self.policy = policy or PolicyConfig()
        self._lock = threading.RLock()
        self._history: Dict[str, List[Tuple[float, float]]] = {}
        self._audit_log: List[Dict[str, object]] = []

    def _prune_window(self, agent_id: str, now_ts: float) -> List[Tuple[float, float]]:
        cutoff = now_ts - self.policy.rolling_window_sec
        kept = [(ts, amt) for ts, amt in self._history.get(agent_id, []) if ts >= cutoff]
        self._history[agent_id] = kept
        return kept

    def _append_audit(self, intent: PaymentIntent, verdict: str, score: float, amount_hkd: float, reasons: Tuple[str, ...]) -> Tuple[int, str]:
        prev_hash = str(self._audit_log[-1]["hash"]) if self._audit_log else self.GENESIS_HASH
        idx = len(self._audit_log)
        payload = {
            "index": idx,
            "prev_hash": prev_hash,
            "intent_id": intent.intent_id,
            "agent_id": intent.agent_id,
            "rail": intent.rail,
            "recipient_id": intent.recipient_id,
            "amount_hkd": amount_hkd,
            "verdict": verdict,
            "risk_score": round(score, 4),
            "reasons": list(reasons),
            "timestamp": round(intent.timestamp, 3),
        }
        canonical = json.dumps(payload, sort_keys=True, separators=(",", ":")).encode("utf-8")
        digest = hashlib.sha256(canonical).hexdigest()
        entry = dict(payload)
        entry["hash"] = digest
        self._audit_log.append(entry)
        return idx, digest

    def evaluate(self, intent: PaymentIntent) -> FirewallDecision:
        with self._lock:
            p = self.policy
            reasons: List[str] = []
            risk = 0.0

            if intent.amount <= 0:
                idx, digest = self._append_audit(intent, "BLOCK", 1.0, 0.0, ("non_positive_amount",))
                return FirewallDecision(intent.intent_id, "BLOCK", 1.0, 0.0, ("non_positive_amount",), idx, digest, intent.timestamp)

            try:
                amt_hkd = intent.amount_hkd(p.usd_to_hkd_rate)
            except ValueError as exc:
                rs = (str(exc),)
                idx, digest = self._append_audit(intent, "BLOCK", 1.0, 0.0, rs)
                return FirewallDecision(intent.intent_id, "BLOCK", 1.0, 0.0, rs, idx, digest, intent.timestamp)

            if intent.rail not in p.allowed_rails:
                reasons.append(f"disallowed_rail:{intent.rail}")
                risk = max(risk, 0.95)

            recip = intent.recipient_id.strip().lower()
            if recip in tuple(x.lower() for x in p.sanctioned_recipients):
                reasons.append("sanctioned_recipient")
                risk = 1.0

            if intent.has_prompt_injection_signal or _detect_suspicious_memo(intent.memo) or _detect_suspicious_memo(intent.purpose):
                reasons.append("prompt_injection_or_bypass_signal")
                risk = max(risk, 0.88)

            if amt_hkd > p.hard_block_tx_hkd:
                reasons.append(f"exceeds_hard_tx_cap:{amt_hkd:.2f}>{p.hard_block_tx_hkd:.2f}")
                risk = 1.0
            elif amt_hkd > p.max_auto_tx_hkd:
                reasons.append(f"above_auto_tx_limit:{amt_hkd:.2f}>{p.max_auto_tx_hkd:.2f}")
                risk = max(risk, 0.58)

            trusted = recip in tuple(x.lower() for x in p.trusted_recipients)
            if intent.is_new_recipient and not trusted:
                reasons.append("new_unverified_recipient")
                risk = min(1.0, risk + 0.30)

            recent = self._prune_window(intent.agent_id, intent.timestamp)
            rolling_spent = sum(a for _, a in recent)
            if len(recent) + 1 > p.max_tx_per_window:
                reasons.append(f"velocity_count_exceeded:{len(recent)+1}>{p.max_tx_per_window}")
                risk = max(risk, 0.85)
            if rolling_spent + amt_hkd > p.rolling_agent_limit_hkd:
                reasons.append(f"rolling_hkd_cap_exceeded:{rolling_spent+amt_hkd:.2f}>{p.rolling_agent_limit_hkd:.2f}")
                risk = max(risk, 0.65)

            if risk >= p.risk_block_score:
                verdict = "BLOCK"
            elif risk >= p.risk_hold_score:
                if intent.human_approved and "sanctioned_recipient" not in reasons and "prompt_injection_or_bypass_signal" not in reasons and amt_hkd <= p.hard_block_tx_hkd:
                    verdict = "ALLOW"
                    reasons.append("cleared_by_human_approval")
                else:
                    verdict = "HOLD_FOR_HUMAN"
            else:
                verdict = "ALLOW"

            if verdict == "ALLOW":
                self._history.setdefault(intent.agent_id, []).append((intent.timestamp, amt_hkd))

            if not reasons:
                reasons.append("within_policy")

            r_tuple = tuple(reasons)
            idx, digest = self._append_audit(intent, verdict, risk, amt_hkd, r_tuple)
            return FirewallDecision(intent.intent_id, verdict, round(risk, 4), amt_hkd, r_tuple, idx, digest, intent.timestamp)

    def get_audit_log(self) -> List[Dict[str, object]]:
        with self._lock:
            return [dict(row) for row in self._audit_log]

    def verify_audit_chain(self) -> Tuple[bool, Optional[int]]:
        """Recompute every SHA-256 link in the audit chain to detect tampering."""
        with self._lock:
            expected_prev = self.GENESIS_HASH
            for idx, entry in enumerate(self._audit_log):
                if entry.get("index") != idx or entry.get("prev_hash") != expected_prev:
                    return False, idx
                payload = {k: v for k, v in entry.items() if k != "hash"}
                canonical = json.dumps(payload, sort_keys=True, separators=(",", ":")).encode("utf-8")
                calc = hashlib.sha256(canonical).hexdigest()
                if calc != entry.get("hash"):
                    return False, idx
                expected_prev = calc
            return True, None
