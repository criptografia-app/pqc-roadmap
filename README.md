<p align="center"><img src="assets/banner.svg" alt="pqc-roadmap — CRIPTOGRAFIA, a Sec/AI-first company" width="100%"></p>

<p align="center">
  <a href="https://criptografia.app"><img src="https://raw.githubusercontent.com/criptografia-app/www.criptografia.app/main/assets/img/logo-turing.png" alt="CRIPTOGRAFIA logo" width="84"></a>
</p>

<h1 align="center">pqc-roadmap</h1>

<p align="center"><strong>From crypto inventory to a phased post-quantum migration plan.</strong><br>
Turn a declared inventory into a CBOM-style table + Discover → Assess → Pilot → Migrate → Complete roadmap vs 2030 / 2035.</p>

<p align="center"><img alt="status: beta · pre-revenue" src="https://img.shields.io/badge/status-beta%20%C2%B7%20pre-revenue-e09040?style=flat-square&labelColor=04060a"> <img alt="output: CBOM + roadmap" src="https://img.shields.io/badge/output-CBOM%20%2B%20roadmap-F7C948?style=flat-square&labelColor=04060a"> <img alt="python: 3.10+ stdlib" src="https://img.shields.io/badge/python-3.10%2B%20stdlib-3776AB?style=flat-square&labelColor=04060a"> <img alt="standards: ML-KEM · ML-DSA" src="https://img.shields.io/badge/standards-ML-KEM%20%C2%B7%20ML-DSA-19f59a?style=flat-square&labelColor=04060a"> <img alt="license: MIT" src="https://img.shields.io/badge/license-MIT-c8a448?style=flat-square&labelColor=04060a"></p>

<p align="center">
  <a href="https://criptografia.app"><strong>criptografia.app</strong></a> ·
  <a href="mailto:marco@criptografia.app">marco@criptografia.app</a> ·
  <a href="https://github.com/criptografia-app">github.com/criptografia-app</a>
</p>

---

## Why this exists

|  |  |
|---|---|
| **CBOM table** | system · owner · algorithm · exposure · retention |
| **HNDL triage** | harvest-now-decrypt-later risks surfaced first |
| **Phased plan** | exit criteria per phase, P0/P1 first actions |
| **Honest scope** | planning aid — not a compliance certificate |

```mermaid
flowchart LR
    A["Inventory JSON"] --> B["pqc-roadmap"] --> C["CBOM + priorities"] --> D["Phased roadmap"] --> E["Migration"]
    style A fill:#04060a,stroke:#F7C948,color:#f5efe0
    style C fill:#0e0c07,stroke:#c8a448,color:#f5efe0
    style E fill:#04060a,stroke:#19f59a,color:#f5efe0
```


**Beta — pre-revenue.** A dependency-free toolkit that turns a
cryptographic inventory (JSON) into a CBOM-style table plus a phased
post-quantum migration roadmap (Markdown or JSON). By
[CRIPTOGRAFIA](https://criptografia.app).

> Planning aid only: it classifies the algorithms *you declare*. It does
> not scan your systems, certify compliance, or replace a professional
> cryptographic review. Never put keys, seeds, or secrets in an
> inventory.

## The problem

Quantum-vulnerable public-key cryptography (RSA, ECDSA, ECDH, X25519…)
protects most of today's TLS, signatures, and key wrapping. NIST's
transition guidance (draft IR 8547) plans to **deprecate** those
algorithms by **2030** and **disallow** them by **2035** — and data that
must stay secret for years is already exposed to
harvest-now-decrypt-later collection. Migration starts with knowing
where your cryptography is. This toolkit makes that first diagnosis
structured and repeatable.

## Quickstart

Requires Python 3.10+. No dependencies (standard library only).

```bash
# 1. Start from the template, list your systems and algorithms
cp templates/inventory-template.json my-inventory.json

# 2. Generate the roadmap
python -m pqc_roadmap my-inventory.json -o roadmap.md

# …or try the fictional sample
python -m pqc_roadmap examples/sample-inventory.json
python -m pqc_roadmap examples/sample-inventory.json --format json
```

The generated report (see
[`examples/sample-roadmap.md`](examples/sample-roadmap.md)) contains:

- a summary (systems, quantum-vulnerable and broken usages,
  harvest-now-decrypt-later risks);
- a **CBOM-style table** — priority, system, owner, algorithm, purpose,
  key size, sensitivity, exposure, retention, status, and the
  recommended NIST-standardised replacement (ML-KEM/FIPS 203,
  ML-DSA/FIPS 204, SLH-DSA/FIPS 205);
- a **phased roadmap**: Discover → Assess → Pilot → Migrate (→ 2030) →
  Complete (by 2035), with exit criteria per phase;
- concrete first actions for every P0/P1 finding.

Priorities are a transparent triage heuristic: algorithm status
(broken > quantum-vulnerable > upgrade > acceptable/PQC-ready) + data
sensitivity + exposure, with a bonus for harvest-now-decrypt-later
(exposed, quantum-vulnerable, retention ≥ 5 years). Unknown algorithms
are flagged for manual assessment — never assumed safe.

## Inventory format

See [`templates/inventory-template.json`](templates/inventory-template.json)
and the human-readable
[`templates/cbom-template.md`](templates/cbom-template.md). Per system:
`name`, `owner`, `data_sensitivity` (low/medium/high/critical),
`exposure` (isolated/internal/partner/internet),
`data_retention_years`, and `algorithms` (each with `name`, `purpose`,
`key_size`). Malformed inventories fail loudly with a specific error —
a diagnosis built on a silently misread inventory is worse than none.

## Tests

```bash
python -m unittest discover -s tests -v
```

## Get the diagnosis done for you — US$400

This beta toolkit is the self-serve version. CRIPTOGRAFIA offers a
fixed-scope **PQC / AI-agent-security diagnosis for US$400**: inventory
review, prioritised migration roadmap, and a working session with a
cryptographer. Honest status: we are pre-revenue and building in the
open; no client logos, no inflated claims — the work speaks. Contact
**marco@criptografia.app** or see
[criptografia.app](https://criptografia.app).

---

## Work with CRIPTOGRAFIA

> **Done-for-you PQC diagnosis — inventory, CBOM, roadmap — from **US$400**.**

**CRIPTOGRAFIA is a Sec/AI-first company** — security for AI agents and
post-quantum migration. Cryptography is our wedge, inside the security budget.

|  |  |
|---|---|
| 🌐 Site | [criptografia.app](https://criptografia.app) |
| ✉️ Email | [marco@criptografia.app](mailto:marco@criptografia.app) |
| 🔎 Diagnosis | PQC / agent-security diagnosis from **US$400** |

## The Sec/AI-first family

| Repo | What it does |
|---|---|
| [pqc-scan](https://github.com/criptografia-app/pqc-scan) | PQC inventory Action |
| [agent-guardrails](https://github.com/criptografia-app/agent-guardrails) | agent/MCP config scan |
| [mcp-audit](https://github.com/criptografia-app/mcp-audit) | MCP blast-radius audit |
| [agent-pentest](https://github.com/criptografia-app/agent-pentest) | authorized agent pentest |
| [token-usage](https://github.com/criptografia-app/token-usage) | LLM cost + budget gate |
| [prompt-injection-suite](https://github.com/criptografia-app/prompt-injection-suite) | injection test suite |
| [private-desk-lite](https://github.com/criptografia-app/private-desk-lite) | fail-closed policy engine |
| [pqc-roadmap](https://github.com/criptografia-app/pqc-roadmap) | PQC migration roadmap | ← **you are here**
| [secops-panel](https://github.com/criptografia-app/secops-panel) | SecOps dashboard demo |
| [genesis-card-kit](https://github.com/criptografia-app/genesis-card-kit) | cold-storage onboarding |

## Honest status

Beta, pre-revenue, building in public. No clients or traction claimed, no
certifications claimed. Findings are leads for human review — not a guarantee
of safety and not a compliance certificate.

## License

MIT — see [LICENSE](LICENSE).

<p align="center">
  <a href="https://criptografia.app"><img src="https://raw.githubusercontent.com/criptografia-app/www.criptografia.app/main/assets/img/logo-turing.png" alt="CRIPTOGRAFIA" width="44"></a><br>
  <sub><strong>CRIPTOGRAFIA</strong> · Sec/AI-first · security that can't lose your sats</sub>
</p>
