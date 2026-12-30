# AgentGuard HK — 10-Slide Pitch Deck
**AI Agent Payment Risk Firewall & Multi-Rail HKD/FPS ↔ Stablecoin Reconciliation Engine**  
*Prepared for: HKSTP Ideation Programme (Cohort 27-24) · Hong Kong Techathon+ 2027 · CityU HK Tech 300 · Cyberport CCMF*

---

## Slide 1 — Cover
- **Product:** **AgentGuard HK**
- **Tagline:** Trust, Risk Firewall & Real-Time `HKD`/Stablecoin Reconciliation for Autonomous AI Commerce.
- **Live Open-Source MVP:** `https://github.com/JackyCheng-dreamer/hk-agentguard-fintech` (`Apache 2.0`, Python stdlib, `100%` tested).

## Slide 2 — The Problem in Hong Kong FinTech
- Hong Kong SMEs, cross-border e-commerce platforms, and regulated institutions are adopting AI agents for procurement, treasury, and vendor settlement.
- Existing payment stacks assume **human clicks** — they fail against prompt-injection invoices, runaway velocity loops, and fragmented `FPS_HKD` ↔ `USDC`/`PYUSD`/`e-HKD` reconciliation.

## Slide 3 — Our Solution
- **Pre-Execution Policy Firewall (`risk_firewall.py`):** Evaluates every agent payment intent in `<1 ms` (`ALLOW`, `HOLD_FOR_HUMAN`, `BLOCK`) with rolling `HKD` velocity caps and sanction/injection guards.
- **Tamper-Evident Audit Chain:** Every verdict is SHA-256 hash-chained from genesis for instant regulatory verification.
- **Multi-Rail Reconciler + HKMA LERS Monitor (`reconciler.py`):** Matches `FPS_HKD`, bank wires, and `USD`-pegged stablecoins while monitoring the **`7.7500–7.8500 HKD/USD`** convertibility band.

## Slide 4 — Why Hong Kong Now?
- Direct alignment with **HKMA Fintech 2030**, Hong Kong's **Faster Payment System (FPS)** dominance, **stablecoin licensing framework**, and **e-HKD+** pilot direction.
- Hong Kong sits at the exact bridge between `HKD` banking rails and global `USD`/stablecoin commerce.

## Slide 5 — Product Architecture & Demo API
- Zero-dependency core (`Python 3.9+` stdlib) deployable on-prem, private VPC, or bank sandbox.
- REST API endpoints:
  - `POST /api/evaluate` — Pre-execution risk check + audit hash
  - `POST /api/reconcile` — Multi-rail `HKD` ↔ stablecoin matching
  - `GET /api/audit-verify` — Cryptographic chain tamper audit
  - `GET /api/lerm-band` — HKMA `7.75–7.85` band distance alert

## Slide 6 — Technical Moat & Verification
- Deterministic policy guarantees (hard `HKD` caps cannot be bypassed by LLM jailbreaks).
- Cryptographic SHA-256 tamper detection proven in automated test suite (`tests/test_agentguard.py`).
- Low-latency quantitative risk architecture adaptable to enterprise HFT/treasury throughput.

## Slide 7 — Business Model (B2B SaaS + Enterprise Licensing)
- **Starter (HK SMEs / AI Builders):** `HK$0` open-source core + `HK$1,500/mo` hosted dashboard & alerts.
- **Growth (Payment Platforms / Web3 Desks):** `HK$12,000/mo` SLA API, webhook approvals, and multi-entity reconciliation.
- **Enterprise (Banks / Licensed Virtual Asset Entities):** Annual on-prem compliance license + custom HKMA reporting packs (`HK$300k+/yr`).

## Slide 8 — Go-To-Market & Pilot Strategy (Hong Kong → GBA)
- **Phase 1 (Months 1–3):** Signed pilot LOIs with 3 Hong Kong Web3/cross-border e-commerce SMEs (scaling to 5 paying pilots in M7–M9) managing `FPS_HKD` + `USDC` payouts.
- **Phase 2 (Months 4–6):** Integrate bank CSV/ISO 20022 connectors & Slack/Lark/WhatsApp 1-tap human approval holds.
- **Phase 3 (Months 7–12):** Expand to GBA cross-border trade corridors (`HKD` ↔ `CNY`/digital-asset settlement governance).

## Slide 9 — 12-Month Milestones & Use of `HK$100,000` Seed Grant
- **M1–M3 (`HK$30,000`):** Cloud/security infra, ISO 20022 & FPS sandbox adapter, signed pilot LOIs with 3 HK SMEs.
- **M4–M6 (`HK$35,000`):** Human-in-the-loop approval UI (mobile/WebAuthn), RBAC, external security review & pen-test.
- **M7–M9 (`HK$20,000`):** Live `HKD` ↔ `USDC`/`PYUSD` automated reconciliation dashboard for 5 paying pilot accounts.
- **M10–M12 (`HK$15,000`):** HK company incorporation/compliance readiness & Cyberport/HKSTP Incubation graduation.

## Slide 10 — Competitive Advantage & Call to Action
- Unlike generic LLM guardrails, **AgentGuard HK** speaks native **Hong Kong `HKD` / `FPS` / `7.75–7.85` LERS / multi-rail settlement** semantics.
- Working Apache-2.0 MVP ready for judge inspection today at `github.com/JackyCheng-dreamer/hk-agentguard-fintech`.
