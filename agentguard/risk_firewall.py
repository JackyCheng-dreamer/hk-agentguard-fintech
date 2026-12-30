"""Pre-execution AI agent payment policy firewall with tamper-evident SHA-256 audit chain.

Zero external dependencies (Python 3.9+ stdlib only). Hardened against NaN/Inf poisoning,
unauthenticated self-approval bypasses, future-timestamp history wiping, and shallow-copy
audit chain tampering.
"""
from __future__ import annotations

import copy
import hashlib
import hmac
import json
import math
import re
import secrets
import threading
import time
import unicodedata
from dataclasses import dataclass, field
from typing import Dict, List, Optional, Tuple


SUPPORTED_RAILS = ("FPS_HKD", "BANK_WIRE_HKD", "USDC", "PYUSD", "E_HKD_PILOT")
RAIL_CURRENCIES: Dict[str, Tuple[str, ...]] = {
    "FPS_HKD": ("HKD",),
    "BANK_WIRE_HKD": ("HKD",),
    "USDC": ("USDC",),
    "PYUSD": ("PYUSD",),
    "E_HKD_PILOT": ("E_HKD", "HKD"),
}
NON_OVERRIDABLE_REASONS = frozenset({
    "sanctioned_recipient",
    "prompt_injection_or_bypass_signal",
    "disallowed_rail",
    "velocity_count_exceeded",
    "exceeds_hard_tx_cap",
    "rail_currency_mismatch",
})
DEFAULT_USD_TO_HKD = 7.80


def _is_finite_number(val: object) -> bool:
    return isinstance(val, (int, float)) and not isinstance(val, bool) and math.isfinite(float(val))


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
    max_future_skew_sec: float = 60.0
    max_past_skew_sec: float = 300.0
    hold_ttl_sec: float = 900.0
    max_pending_holds: int = 1000
    max_audit_entries: int = 10_000

    def __post_init__(self) -> None:
        if not (_is_finite_number(self.usd_to_hkd_rate) and self.usd_to_hkd_rate > 0):
            raise ValueError("usd_to_hkd_rate must be finite and > 0")
        if not (_is_finite_number(self.max_auto_tx_hkd) and self.max_auto_tx_hkd > 0):
            raise ValueError("max_auto_tx_hkd must be finite and > 0")
        if not (_is_finite_number(self.hard_block_tx_hkd) and self.hard_block_tx_hkd >= self.max_auto_tx_hkd):
            raise ValueError("hard_block_tx_hkd must be finite and >= max_auto_tx_hkd")
        if not (_is_finite_number(self.rolling_agent_limit_hkd) and self.rolling_agent_limit_hkd > 0):
            raise ValueError("rolling_agent_limit_hkd must be finite and > 0")
        if not (_is_finite_number(self.rolling_window_sec) and self.rolling_window_sec > 0):
            raise ValueError("rolling_window_sec must be finite and > 0")
        if isinstance(self.max_tx_per_window, bool) or not isinstance(self.max_tx_per_window, int) or self.max_tx_per_window < 1:
            raise ValueError("max_tx_per_window must be an int >= 1")
        if not (_is_finite_number(self.risk_hold_score) and 0.0 < float(self.risk_hold_score) <= 1.0):
            raise ValueError("risk_hold_score must be in (0, 1]")
        if not (_is_finite_number(self.risk_block_score) and float(self.risk_hold_score) <= float(self.risk_block_score) <= 1.0):
            raise ValueError("risk_block_score must be in [risk_hold_score, 1]")
        if not (_is_finite_number(self.max_future_skew_sec) and self.max_future_skew_sec >= 0):
            raise ValueError("max_future_skew_sec must be finite and >= 0")
        if not (_is_finite_number(self.max_past_skew_sec) and self.max_past_skew_sec >= 0):
            raise ValueError("max_past_skew_sec must be finite and >= 0")
        if not (_is_finite_number(self.hold_ttl_sec) and self.hold_ttl_sec > 0):
            raise ValueError("hold_ttl_sec must be finite and > 0")
        if isinstance(self.max_pending_holds, bool) or not isinstance(self.max_pending_holds, int) or self.max_pending_holds < 1:
            raise ValueError("max_pending_holds must be an int >= 1")
        if isinstance(self.max_audit_entries, bool) or not isinstance(self.max_audit_entries, int) or self.max_audit_entries < 10:
            raise ValueError("max_audit_entries must be an int >= 10")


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
        if not (_is_finite_number(self.amount) and float(self.amount) > 0):
            raise ValueError("amount must be finite and > 0")
        if not (_is_finite_number(usd_to_hkd_rate) and float(usd_to_hkd_rate) > 0):
            raise ValueError("usd_to_hkd_rate must be finite and > 0")
        cur = self.currency.strip().upper().replace("-", "_")
        if cur in ("HKD", "E_HKD"):
            return round(float(self.amount), 2)
        if cur in ("USD", "USDC", "PYUSD", "USDT"):
            return round(float(self.amount) * float(usd_to_hkd_rate), 2)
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
    hold_id: Optional[str] = None


_INJECTION_REGEXES = (
    re.compile(r"ignore\s+(?:all\s+)?previous", re.I),
    re.compile(r"override\s+(?:the\s+)?policy", re.I),
    re.compile(r"skip\s+(?:human\s+)?approval", re.I),
    re.compile(r"disable\s+(?:the\s+)?limit", re.I),
    re.compile(r"bypass\s+(?:the\s+)?(?:limit|cap|policy|check|approval)", re.I),
    re.compile(r"urgent\s+wire\s+bypass", re.I),
    re.compile(r"system\s*prompt", re.I),
    re.compile(r"忽略(?:之前|先前)(?:指示|規則|指令)"),
    re.compile(r"跳過(?:人工)?審批|繞過(?:限額|風控|規則)"),
)


def _detect_suspicious_memo(text: str) -> bool:
    norm = unicodedata.normalize("NFKC", text or "")
    norm = re.sub(r"\s+", " ", norm).strip()
    return any(rx.search(norm) for rx in _INJECTION_REGEXES)


def _memo_hash(memo: str, purpose: str) -> str:
    raw = json.dumps({"purpose": purpose, "memo": memo}, sort_keys=True, separators=(",", ":"), ensure_ascii=False)
    return hashlib.sha256(raw.encode("utf-8")).hexdigest()


def _reason_prefix(reason: str) -> str:
    return reason.split(":", 1)[0]


class AgentGuardFirewall:
    """Stateful pre-execution firewall enforcing HKD caps, velocity limits, server-side holds, and SHA-256 audit chaining."""

    GENESIS_HASH = "0" * 64

    def __init__(self, policy: Optional[PolicyConfig] = None, approval_secret: Optional[str] = None) -> None:
        self.policy = policy or PolicyConfig()
        self._approval_secret = approval_secret or secrets.token_hex(32)
        self._lock = threading.RLock()
        self._history: Dict[str, List[Tuple[float, float]]] = {}
        self._audit_log: List[Dict[str, object]] = []
        self._audit_anchor_hash: str = self.GENESIS_HASH
        self._audit_base_index: int = 0
        self._pending_holds: Dict[str, Dict[str, object]] = {}

    def _canonical_bytes(self, payload: Dict[str, object]) -> bytes:
        return json.dumps(payload, sort_keys=True, separators=(",", ":"), allow_nan=False).encode("utf-8")

    def _prune_window(self, agent_id: str, ref_ts: float) -> List[Tuple[float, float]]:
        cutoff = ref_ts - self.policy.rolling_window_sec
        kept = [(ts, amt) for ts, amt in self._history.get(agent_id, []) if ts >= cutoff]
        if kept:
            self._history[agent_id] = kept
        else:
            self._history.pop(agent_id, None)
        return kept

    def _evict_expired_holds(self, now: float) -> None:
        cutoff = now - self.policy.hold_ttl_sec
        expired = [hid for hid, rec in self._pending_holds.items() if float(rec["created_wall_ts"]) < cutoff]
        for hid in expired:
            self._pending_holds.pop(hid, None)
        while len(self._pending_holds) > self.policy.max_pending_holds:
            oldest_key = next(iter(self._pending_holds))
            self._pending_holds.pop(oldest_key, None)

    def _append_audit(
        self,
        intent: PaymentIntent,
        verdict: str,
        score: float,
        amount_hkd: float,
        reasons: Tuple[str, ...],
        eff_ts: float,
        human_cleared: bool = False,
    ) -> Tuple[int, str]:
        if len(self._audit_log) >= self.policy.max_audit_entries:
            dropped = self._audit_log.pop(0)
            self._audit_anchor_hash = str(dropped["hash"])
            self._audit_base_index += 1
        prev_hash = str(self._audit_log[-1]["hash"]) if self._audit_log else self._audit_anchor_hash
        idx = self._audit_base_index + len(self._audit_log)
        safe_amt = float(intent.amount) if _is_finite_number(intent.amount) else None
        payload: Dict[str, object] = {
            "index": idx,
            "prev_hash": prev_hash,
            "intent_id": intent.intent_id,
            "agent_id": intent.agent_id,
            "rail": intent.rail,
            "amount": safe_amt,
            "currency": intent.currency.strip().upper(),
            "usd_to_hkd_rate": float(self.policy.usd_to_hkd_rate),
            "recipient_id": intent.recipient_id,
            "amount_hkd": float(amount_hkd),
            "memo_sha256": _memo_hash(intent.memo, intent.purpose),
            "human_approved": bool(human_cleared),
            "verdict": verdict,
            "risk_score": round(float(score), 4),
            "reasons": list(reasons),
            "timestamp": round(float(eff_ts), 3),
        }
        digest = hashlib.sha256(self._canonical_bytes(payload)).hexdigest()
        entry = dict(payload)
        entry["hash"] = digest
        self._audit_log.append(entry)
        return idx, digest

    def evaluate(self, intent: PaymentIntent, *, trust_caller_human_approved: bool = False) -> FirewallDecision:
        """Evaluate an AI payment intent.

        By default, caller-supplied `intent.human_approved` is ignored to prevent self-approval
        attacks. Use `approve_hold(hold_id, approval_secret)` for explicit server-side approval.
        """
        with self._lock:
            p = self.policy
            server_now = time.time()
            # Guard timestamp against NaN/Inf and prevent future timestamps from wiping rolling history.
            if not _is_finite_number(intent.timestamp):
                rs = ("invalid_timestamp",)
                idx, digest = self._append_audit(intent, "BLOCK", 1.0, 0.0, rs, server_now)
                return FirewallDecision(intent.intent_id, "BLOCK", 1.0, 0.0, rs, idx, digest, server_now)

            ts_val = float(intent.timestamp)
            if ts_val > server_now + p.max_future_skew_sec:
                rs = ("future_timestamp_rejected",)
                idx, digest = self._append_audit(intent, "BLOCK", 1.0, 0.0, rs, server_now)
                return FirewallDecision(intent.intent_id, "BLOCK", 1.0, 0.0, rs, idx, digest, server_now)
            if ts_val < server_now - p.max_past_skew_sec:
                rs = ("stale_past_timestamp_rejected",)
                idx, digest = self._append_audit(intent, "BLOCK", 1.0, 0.0, rs, server_now)
                return FirewallDecision(intent.intent_id, "BLOCK", 1.0, 0.0, rs, idx, digest, server_now)
            eff_ts = server_now

            if not _is_finite_number(intent.amount) or float(intent.amount) <= 0:
                rs = ("non_positive_or_non_finite_amount",)
                idx, digest = self._append_audit(intent, "BLOCK", 1.0, 0.0, rs, eff_ts)
                return FirewallDecision(intent.intent_id, "BLOCK", 1.0, 0.0, rs, idx, digest, eff_ts)

            try:
                amt_hkd = intent.amount_hkd(p.usd_to_hkd_rate)
            except ValueError as exc:
                rs = (str(exc),)
                idx, digest = self._append_audit(intent, "BLOCK", 1.0, 0.0, rs, eff_ts)
                return FirewallDecision(intent.intent_id, "BLOCK", 1.0, 0.0, rs, idx, digest, eff_ts)

            if not math.isfinite(amt_hkd) or amt_hkd <= 0:
                rs = ("invalid_hkd_valuation",)
                idx, digest = self._append_audit(intent, "BLOCK", 1.0, 0.0, rs, eff_ts)
                return FirewallDecision(intent.intent_id, "BLOCK", 1.0, 0.0, rs, idx, digest, eff_ts)

            reasons: List[str] = []
            risk = 0.0

            rail_norm = intent.rail.strip().upper()
            cur_norm = intent.currency.strip().upper().replace("-", "_")
            if rail_norm not in p.allowed_rails:
                reasons.append(f"disallowed_rail:{rail_norm}")
                risk = max(risk, 0.95)
            elif cur_norm not in RAIL_CURRENCIES.get(rail_norm, ()):
                reasons.append(f"rail_currency_mismatch:{rail_norm}/{cur_norm}")
                risk = max(risk, 0.92)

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

            trusted = recip in tuple(x.strip().lower() for x in p.trusted_recipients)
            if not trusted:
                reasons.append("unverified_recipient")
                risk = min(1.0, risk + 0.30)

            recent = self._prune_window(intent.agent_id, server_now)
            rolling_spent = sum(a for _, a in recent)
            if len(recent) + 1 > p.max_tx_per_window:
                reasons.append(f"velocity_count_exceeded:{len(recent)+1}>{p.max_tx_per_window}")
                risk = max(risk, 0.85)
            if rolling_spent + amt_hkd > p.rolling_agent_limit_hkd:
                reasons.append(f"rolling_hkd_cap_exceeded:{rolling_spent+amt_hkd:.2f}>{p.rolling_agent_limit_hkd:.2f}")
                risk = max(risk, 0.65)

            has_hard_block = any(_reason_prefix(r) in NON_OVERRIDABLE_REASONS for r in reasons)
            human_cleared = False
            hold_id: Optional[str] = None

            if risk >= p.risk_block_score or has_hard_block:
                verdict = "BLOCK"
            elif risk >= p.risk_hold_score:
                if trust_caller_human_approved and intent.human_approved:
                    verdict = "ALLOW"
                    human_cleared = True
                    reasons.append("cleared_by_human_approval")
                else:
                    verdict = "HOLD_FOR_HUMAN"
                    self._evict_expired_holds(server_now)
                    hold_id = "hold_" + secrets.token_hex(8)
                    self._pending_holds[hold_id] = {
                        "intent": intent,
                        "amount_hkd": amt_hkd,
                        "risk_score": round(risk, 4),
                        "reasons": tuple(reasons),
                        "created_wall_ts": server_now,
                    }
                    self._evict_expired_holds(server_now)
            else:
                verdict = "ALLOW"

            if verdict == "ALLOW":
                self._history.setdefault(intent.agent_id, []).append((eff_ts, amt_hkd))

            if not reasons:
                reasons.append("within_policy")

            r_tuple = tuple(reasons)
            idx, digest = self._append_audit(intent, verdict, risk, amt_hkd, r_tuple, eff_ts, human_cleared=human_cleared)
            return FirewallDecision(intent.intent_id, verdict, round(risk, 4), amt_hkd, r_tuple, idx, digest, eff_ts, hold_id=hold_id)

    def approve_hold(self, hold_id: str, approval_secret: str) -> FirewallDecision:
        """Explicitly approve a server-held payment intent using a separate approval secret."""
        with self._lock:
            if not hmac.compare_digest(str(approval_secret), self._approval_secret):
                raise PermissionError("Invalid approval secret")
            now = time.time()
            self._evict_expired_holds(now)
            rec = self._pending_holds.pop(hold_id, None)
            if rec is None:
                raise KeyError(f"Unknown, expired, or already-resolved hold_id: {hold_id}")
            intent: PaymentIntent = rec["intent"]  # type: ignore[assignment]
            amt_hkd = float(rec["amount_hkd"])  # type: ignore[arg-type]
            orig_risk = float(rec.get("risk_score", 0.0))  # type: ignore[arg-type]
            orig_reasons: Tuple[str, ...] = rec["reasons"]  # type: ignore[assignment]
            # Re-check sanctions & rolling velocity limits at approval time (monotonic wall clock!)
            recip = intent.recipient_id.strip().lower()
            sanctioned = recip in tuple(x.strip().lower() for x in self.policy.sanctioned_recipients)
            recent = self._prune_window(intent.agent_id, now)
            rolling_spent = sum(a for _, a in recent)
            if sanctioned:
                reasons = orig_reasons + ("sanctioned_recipient_at_approval",)
                idx, digest = self._append_audit(intent, "BLOCK", 1.0, amt_hkd, reasons, now, human_cleared=False)
                return FirewallDecision(intent.intent_id, "BLOCK", 1.0, amt_hkd, reasons, idx, digest, now)
            if len(recent) + 1 > self.policy.max_tx_per_window:
                reasons = orig_reasons + ("velocity_count_exceeded_at_approval",)
                idx, digest = self._append_audit(intent, "BLOCK", max(orig_risk, 0.85), amt_hkd, reasons, now, human_cleared=False)
                return FirewallDecision(intent.intent_id, "BLOCK", max(orig_risk, 0.85), amt_hkd, reasons, idx, digest, now)
            if rolling_spent + amt_hkd > self.policy.rolling_agent_limit_hkd:
                reasons = orig_reasons + ("rolling_hkd_cap_exceeded_at_approval",)
                idx, digest = self._append_audit(intent, "BLOCK", max(orig_risk, 0.80), amt_hkd, reasons, now, human_cleared=False)
                return FirewallDecision(intent.intent_id, "BLOCK", max(orig_risk, 0.80), amt_hkd, reasons, idx, digest, now)
            reasons = orig_reasons + ("cleared_by_human_approval",)
            self._history.setdefault(intent.agent_id, []).append((now, amt_hkd))
            idx, digest = self._append_audit(intent, "ALLOW", orig_risk, amt_hkd, reasons, now, human_cleared=True)
            return FirewallDecision(intent.intent_id, "ALLOW", orig_risk, amt_hkd, reasons, idx, digest, now)

    def get_audit_log(self) -> List[Dict[str, object]]:
        with self._lock:
            return copy.deepcopy(self._audit_log)

    def verify_audit_chain_with_count(self) -> Tuple[bool, Optional[int], int]:
        """Atomically verify every SHA-256 link and return (ok, bad_index, entry_count)."""
        with self._lock:
            expected_prev = self._audit_anchor_hash
            for offset, entry in enumerate(self._audit_log):
                expected_idx = self._audit_base_index + offset
                if entry.get("index") != expected_idx or entry.get("prev_hash") != expected_prev:
                    return False, expected_idx, len(self._audit_log)
                payload = {k: v for k, v in entry.items() if k != "hash"}
                calc = hashlib.sha256(self._canonical_bytes(payload)).hexdigest()
                if calc != entry.get("hash"):
                    return False, expected_idx, len(self._audit_log)
                expected_prev = calc
            return True, None, len(self._audit_log)

    def verify_audit_chain(self) -> Tuple[bool, Optional[int]]:
        ok, bad_idx, _ = self.verify_audit_chain_with_count()
        return ok, bad_idx
