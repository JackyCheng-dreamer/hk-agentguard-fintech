# AgentGuard HK · AI Agent 支付風控防火牆與多軌港元對帳引擎

**Real-Time AI Agent Payment Risk Firewall & Multi-Rail `HKD`/FPS ↔ Regulated Stablecoin Reconciliation Engine**

[![License](https://img.shields.io/badge/license-Apache%202.0-blue.svg)](./LICENSE)
[![Python](https://img.shields.io/badge/python-3.9%2B-green.svg)](#quickstart)

## Problem Statement (痛點)
As autonomous AI agents execute commercial payments across Hong Kong Faster Payment System (`FPS_HKD`), bank wires (`BANK_WIRE_HKD`), and regulated stablecoins (`USDC`, `PYUSD`, `e-HKD` pilot rails), SMEs and FinTech institutions face three acute operational risks:
1. **Unbounded Agent Spend & Prompt Injection:** Compromised memos or runaway loops can drain corporate `HKD` treasury balances before humans react.
2. **Auditability Gaps:** HKMA-aligned compliance teams require tamper-evident decision traces showing *why* an AI-initiated transfer was allowed, held, or blocked.
3. **Cross-Rail Reconciliation Drift:** Matching instant `FPS_HKD` payouts against `USD`/stablecoin settlements across Hong Kong's Linked Exchange Rate System (`7.7500–7.8500 HKD/USD`) is error-prone when done in spreadsheets.

## Solution Architecture
1. **`agentguard/risk_firewall.py`:** Deterministic + heuristic pre-execution firewall enforcing `HKD` single-tx limits, rolling velocity windows, recipient trust/sanction screening, prompt-injection memo detection, human-in-the-loop holds (`HOLD_FOR_HUMAN`), and a **SHA-256 hash-chained immutable audit ledger**.
2. **`agentguard/reconciler.py`:** Multi-rail `HKD` ↔ stablecoin matching engine (`FPS_HKD`, `BANK_WIRE_HKD`, `USDC`, `PYUSD`, `E_HKD_PILOT`) with real-time **HKMA Linked Exchange Rate System (`7.75–7.85`) band monitoring**.
3. **`agentguard/demo_server.py`:** Zero-dependency HTTP JSON API (`/api/health`, `/api/evaluate`, `/api/reconcile`, `/api/audit-verify`, `/api/lerm-band`).

## Quickstart
```bash
# Run unit tests (zero external dependencies, Python 3.9+)
python3 -m unittest discover -s tests -p "test_*.py" -v

# Start local API demo server
python3 -m agentguard.demo_server --host 127.0.0.1 --port 8090
```

## Pitch Deck
See [docs/PITCH_DECK_10_SLIDES.md](./docs/PITCH_DECK_10_SLIDES.md) (aligned with the 11-slide HK Grant Visual Deck for HKSTP Ideation Cohort 27-24, HKU TEC SEED, and Cyberport CCMF; Techathon+ Open Group requires 2–6 team members).

## Security & Synthetic Data Notice
All phone numbers, merchant IDs, and transaction records inside this repository are **100% synthetic demo fixtures**. Zero real customer PII, credentials, or private keys are stored in this repository.
