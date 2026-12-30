"""Multi-rail HKD (FPS/Bank) <-> Stablecoin (USDC/PYUSD/e-HKD) reconciler & HKMA LERS band monitor."""
from __future__ import annotations

import math
from dataclasses import dataclass
from typing import Dict, List, Optional


HKMA_STRONG_SIDE = 7.75
HKMA_MIDPOINT = 7.80
HKMA_WEAK_SIDE = 7.85
RAIL_CURRENCIES = {
    "FPS_HKD": ("HKD",),
    "BANK_WIRE_HKD": ("HKD",),
    "USDC": ("USDC",),
    "PYUSD": ("PYUSD",),
    "E_HKD_PILOT": ("E_HKD", "HKD"),
}


def _is_finite_pos(val: object) -> bool:
    return isinstance(val, (int, float)) and not isinstance(val, bool) and math.isfinite(float(val)) and float(val) > 0.0


def check_hkma_lerm_band(hkd_per_usd: float) -> Dict[str, object]:
    """Monitor HKMA Linked Exchange Rate System (7.7500 - 7.8500 HKD/USD).

    All bps margins and breaches are consistently expressed relative to the 7.80 midpoint.
    """
    if not _is_finite_pos(hkd_per_usd):
        raise ValueError(f"hkd_per_usd must be finite and > 0, got {hkd_per_usd!r}")
    rate = float(hkd_per_usd)
    if rate < HKMA_STRONG_SIDE:
        status = "BREACH_STRONG_SIDE"
        distance_bps = round((HKMA_STRONG_SIDE - rate) / HKMA_MIDPOINT * 10000.0, 2)
    elif rate > HKMA_WEAK_SIDE:
        status = "BREACH_WEAK_SIDE"
        distance_bps = round((rate - HKMA_WEAK_SIDE) / HKMA_MIDPOINT * 10000.0, 2)
    elif rate == HKMA_STRONG_SIDE or rate == HKMA_WEAK_SIDE:
        status = "AT_CONVERTIBILITY_UNDERTAKING"
        distance_bps = 0.0
    elif rate <= 7.76 or rate >= 7.84:
        status = "NEAR_CONVERTIBILITY_BAND"
        distance_bps = round(min(rate - HKMA_STRONG_SIDE, HKMA_WEAK_SIDE - rate) / HKMA_MIDPOINT * 10000.0, 2)
    else:
        status = "WITHIN_BAND"
        distance_bps = round(min(rate - HKMA_STRONG_SIDE, HKMA_WEAK_SIDE - rate) / HKMA_MIDPOINT * 10000.0, 2)
    return {
        "hkd_per_usd": round(rate, 6),
        "strong_side": HKMA_STRONG_SIDE,
        "midpoint": HKMA_MIDPOINT,
        "weak_side": HKMA_WEAK_SIDE,
        "status": status,
        "margin_or_breach_bps": distance_bps,
        "bps_denominator": HKMA_MIDPOINT,
    }


@dataclass(frozen=True)
class LedgerRecord:
    tx_ref: str
    rail: str  # "FPS_HKD", "BANK_WIRE_HKD", "USDC", "PYUSD", "E_HKD_PILOT"
    direction: str  # "IN" or "OUT"
    amount: float
    currency: str
    counterparty: str
    timestamp: float

    def __post_init__(self) -> None:
        d_norm = str(self.direction).strip().upper()
        if d_norm not in ("IN", "OUT"):
            raise ValueError(f"direction must be IN or OUT, got {self.direction!r}")
        if not _is_finite_pos(self.amount):
            raise ValueError(f"amount must be finite and > 0, got {self.amount!r}")
        if not (isinstance(self.timestamp, (int, float)) and not isinstance(self.timestamp, bool) and math.isfinite(float(self.timestamp))):
            raise ValueError(f"timestamp must be finite, got {self.timestamp!r}")
        r_norm = str(self.rail).strip().upper()
        c_norm = str(self.currency).strip().upper().replace("-", "_")
        if r_norm not in RAIL_CURRENCIES:
            raise ValueError(f"Unknown settlement rail: {self.rail!r}")
        if c_norm not in RAIL_CURRENCIES[r_norm]:
            raise ValueError(f"Currency {self.currency!r} incompatible with rail {self.rail!r}")


@dataclass(frozen=True)
class ReconciliationReport:
    matched_count: int
    matched_pairs: List[Dict[str, object]]
    unmatched_internal: List[str]
    unmatched_external: List[str]
    total_internal_hkd: float
    total_external_hkd: float
    net_variance_hkd: float
    fx_band_check: Dict[str, object]


def _is_finite_nonneg(val: object) -> bool:
    return isinstance(val, (int, float)) and not isinstance(val, bool) and math.isfinite(float(val)) and float(val) >= 0.0


class MultiRailReconciler:
    """Matches internal agent ledger entries against external FPS/Bank and on-chain settlement feeds."""

    def __init__(
        self,
        hkd_per_usd: float = 7.80,
        amount_tolerance_hkd: float = 1.0,
        time_tolerance_sec: float = 300.0,
        allow_cross_rail: bool = False,
    ) -> None:
        if not _is_finite_pos(hkd_per_usd):
            raise ValueError("hkd_per_usd must be finite and > 0")
        if not _is_finite_nonneg(amount_tolerance_hkd):
            raise ValueError("amount_tolerance_hkd must be finite non-bool and >= 0")
        if not _is_finite_nonneg(time_tolerance_sec):
            raise ValueError("time_tolerance_sec must be finite non-bool and >= 0")
        self.hkd_per_usd = float(hkd_per_usd)
        self.amount_tolerance_hkd = float(amount_tolerance_hkd)
        self.time_tolerance_sec = float(time_tolerance_sec)
        self.allow_cross_rail = bool(allow_cross_rail)

    def _to_hkd(self, rec: LedgerRecord) -> float:
        cur = rec.currency.strip().upper().replace("-", "_")
        if cur in ("HKD", "E_HKD"):
            return round(float(rec.amount), 2)
        if cur in ("USD", "USDC", "PYUSD", "USDT"):
            return round(float(rec.amount) * self.hkd_per_usd, 2)
        raise ValueError(f"Unsupported currency: {rec.currency}")

    def reconcile(self, internal: List[LedgerRecord], external: List[LedgerRecord]) -> ReconciliationReport:
        # Exact maximum-cardinality bipartite matching (Kuhn's augmenting path), preferring lowest (adiff, tdiff)
        int_hkd = [self._to_hkd(r) for r in internal]
        ext_hkd = [self._to_hkd(r) for r in external]
        adj: List[List[tuple[float, float, int]]] = [[] for _ in internal]
        for i, irec in enumerate(internal):
            idir = irec.direction.strip().upper()
            irail = irec.rail.strip().upper()
            icp = irec.counterparty.strip().lower()
            for j, erec in enumerate(external):
                if erec.direction.strip().upper() != idir:
                    continue
                if not self.allow_cross_rail and erec.rail.strip().upper() != irail:
                    continue
                if erec.counterparty.strip().lower() != icp:
                    continue
                tdiff = abs(float(erec.timestamp) - float(irec.timestamp))
                if tdiff > self.time_tolerance_sec:
                    continue
                adiff = abs(ext_hkd[j] - int_hkd[i])
                if adiff <= self.amount_tolerance_hkd:
                    adj[i].append((adiff, tdiff, j))
            adj[i].sort()

        match_ext_to_int: Dict[int, int] = {}

        def _try_augment(i_node: int, seen_ext: set[int]) -> bool:
            for _adiff, _tdiff, j_node in adj[i_node]:
                if j_node in seen_ext:
                    continue
                seen_ext.add(j_node)
                prev_i = match_ext_to_int.get(j_node)
                if prev_i is None or _try_augment(prev_i, seen_ext):
                    match_ext_to_int[j_node] = i_node
                    return True
            return False

        # Process most constrained nodes first for optimal tie quality & fast convergence
        order = sorted(range(len(internal)), key=lambda i: (len(adj[i]), adj[i][0][0] if adj[i] else float("inf"), i))
        for i_node in order:
            if adj[i_node]:
                _try_augment(i_node, set())

        used_int = set(match_ext_to_int.values())
        used_ext = set(match_ext_to_int.keys())
        matched_pairs: List[Dict[str, object]] = []
        for j, i in sorted(match_ext_to_int.items(), key=lambda kv: kv[1]):
            irec, erec = internal[i], external[j]
            irail = irec.rail.strip().upper()
            erail = erec.rail.strip().upper()
            matched_pairs.append({
                "internal_ref": irec.tx_ref,
                "external_ref": erec.tx_ref,
                "rail": irail if irail == erail else f"{irail}<->{erail}",
                "amount_hkd": int_hkd[i],
                "variance_hkd": round(ext_hkd[j] - int_hkd[i], 2),
            })

        unmatched_internal = [r.tx_ref for i, r in enumerate(internal) if i not in used_int]
        unmatched_external = [e.tx_ref for j, e in enumerate(external) if j not in used_ext]
        total_int = round(sum(int_hkd[i] * (1.0 if r.direction.strip().upper() == "IN" else -1.0) for i, r in enumerate(internal)), 2)
        total_ext = round(sum(ext_hkd[j] * (1.0 if e.direction.strip().upper() == "IN" else -1.0) for j, e in enumerate(external)), 2)

        return ReconciliationReport(
            matched_count=len(matched_pairs),
            matched_pairs=matched_pairs,
            unmatched_internal=unmatched_internal,
            unmatched_external=unmatched_external,
            total_internal_hkd=total_int,
            total_external_hkd=total_ext,
            net_variance_hkd=round(total_ext - total_int, 2),
            fx_band_check=check_hkma_lerm_band(self.hkd_per_usd),
        )
