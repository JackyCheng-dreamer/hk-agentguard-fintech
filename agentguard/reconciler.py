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
        if r_norm in RAIL_CURRENCIES and c_norm not in RAIL_CURRENCIES[r_norm]:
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


class MultiRailReconciler:
    """Matches internal agent ledger entries against external FPS/Bank and on-chain settlement feeds."""

    def __init__(self, hkd_per_usd: float = 7.80, amount_tolerance_hkd: float = 1.0, time_tolerance_sec: float = 300.0) -> None:
        if not _is_finite_pos(hkd_per_usd):
            raise ValueError("hkd_per_usd must be finite and > 0")
        self.hkd_per_usd = float(hkd_per_usd)
        self.amount_tolerance_hkd = float(amount_tolerance_hkd)
        self.time_tolerance_sec = float(time_tolerance_sec)

    def _to_hkd(self, rec: LedgerRecord) -> float:
        cur = rec.currency.strip().upper().replace("-", "_")
        if cur in ("HKD", "E_HKD"):
            return round(float(rec.amount), 2)
        if cur in ("USD", "USDC", "PYUSD", "USDT"):
            return round(float(rec.amount) * self.hkd_per_usd, 2)
        raise ValueError(f"Unsupported currency: {rec.currency}")

    def reconcile(self, internal: List[LedgerRecord], external: List[LedgerRecord]) -> ReconciliationReport:
        used_ext = set()
        matched_pairs: List[Dict[str, object]] = []
        unmatched_internal: List[str] = []

        for irec in internal:
            ihkd = self._to_hkd(irec)
            idir = irec.direction.strip().upper()
            irail = irec.rail.strip().upper()
            best_idx: Optional[int] = None
            best_key = (float("inf"), float("inf"))
            for idx, erec in enumerate(external):
                if idx in used_ext:
                    continue
                if erec.direction.strip().upper() != idir:
                    continue
                if erec.rail.strip().upper() != irail:
                    continue
                if erec.counterparty.strip().lower() != irec.counterparty.strip().lower():
                    continue
                tdiff = abs(float(erec.timestamp) - float(irec.timestamp))
                if tdiff > self.time_tolerance_sec:
                    continue
                ehkd = self._to_hkd(erec)
                adiff = abs(ehkd - ihkd)
                if adiff <= self.amount_tolerance_hkd and (adiff, tdiff) < best_key:
                    best_key = (adiff, tdiff)
                    best_idx = idx

            if best_idx is not None:
                used_ext.add(best_idx)
                erec = external[best_idx]
                matched_pairs.append({
                    "internal_ref": irec.tx_ref,
                    "external_ref": erec.tx_ref,
                    "rail": irail,
                    "amount_hkd": ihkd,
                    "variance_hkd": round(self._to_hkd(erec) - ihkd, 2),
                })
            else:
                unmatched_internal.append(irec.tx_ref)

        unmatched_external = [e.tx_ref for i, e in enumerate(external) if i not in used_ext]
        total_int = round(sum(self._to_hkd(r) * (1.0 if r.direction.strip().upper() == "IN" else -1.0) for r in internal), 2)
        total_ext = round(sum(self._to_hkd(r) * (1.0 if r.direction.strip().upper() == "IN" else -1.0) for r in external), 2)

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
