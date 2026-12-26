<p align="center"><img src="assets/banner.svg" alt="pqc-roadmap — CRIPTOGRAFIA, a Sec/AI-first company" width="100%"></p>

<p align="center">
  <a href="https://criptografia.app"><img src="https://raw.githubusercontent.com/criptografia-app/www.criptografia.app/main/assets/img/logo-turing.png" alt="CRIPTOGRAFIA logo" width="84"></a>
</p>

<h1 align="center">pqc-roadmap</h1>

<p align="center"><strong>From crypto inventory to a phased post-quantum migration plan — before the deadlines choose for you.</strong><br>
Turn a declared inventory (JSON) into a CBOM-style table with P0–P3 priorities and a Discover → Assess → Pilot → Migrate → Complete roadmap against <strong>2030 / 2035</strong>.</p>

<p align="center"><a href="https://github.com/criptografia-app/pqc-roadmap/actions/workflows/ci.yml"><img alt="CI" src="https://github.com/criptografia-app/pqc-roadmap/actions/workflows/ci.yml/badge.svg"></a> <img alt="status: beta, pre-revenue" src="https://img.shields.io/badge/status-beta%20%C2%B7%20pre--revenue-e09040?style=flat-square&labelColor=04060a"> <img alt="output: CBOM table plus phased roadmap" src="https://img.shields.io/badge/output-CBOM%20%2B%20roadmap-F7C948?style=flat-square&labelColor=04060a"> <img alt="milestones: deprecate 2030, disallow 2035" src="https://img.shields.io/badge/milestones-2030%20deprecate%20%C2%B7%202035%20disallow-c8a448?style=flat-square&labelColor=04060a"> <img alt="standards: ML-KEM, ML-DSA, SLH-DSA" src="https://img.shields.io/badge/standards-ML--KEM%20%C2%B7%20ML--DSA%20%C2%B7%20SLH--DSA-19f59a?style=flat-square&labelColor=04060a"> <img alt="python 3.10+, standard library only, zero dependencies" src="https://img.shields.io/badge/python-3.10%2B%20%C2%B7%20stdlib%20only-3776AB?style=flat-square&labelColor=04060a"> <img alt="tests: 12 passing" src="https://img.shields.io/badge/tests-12%20passing-19f59a?style=flat-square&labelColor=04060a"> <img alt="license: MIT" src="https://img.shields.io/badge/license-MIT-c8a448?style=flat-square&labelColor=04060a"></p>

<p align="center">
  <a href="https://criptografia.app"><strong>criptografia.app</strong></a> ·
  <a href="mailto:marco@criptografia.app">marco@criptografia.app</a> ·
  <a href="https://github.com/criptografia-app">github.com/criptografia-app</a> ·
  <a href="#quickstart-30-seconds">Quickstart</a> ·
  <a href="#inventory-format">Inventory format</a> ·
  <a href="#faq">FAQ</a>
</p>

---

> ## ⏳ The deadline is not 2035. For long-lived data, it already started.
>
> NIST's post-quantum transition guidance (draft IR 8547) plans to
> **deprecate** quantum-vulnerable public-key algorithms (RSA, ECDSA, ECDH,
> X25519…) by **2030** and **disallow** them by **2035**. But data that must
> stay secret for 10–25 years is exposed *today* to
> **harvest-now-decrypt-later** collection: adversaries record encrypted
> traffic now and decrypt it when a cryptographically relevant quantum
> computer exists. Migration therefore starts with knowing where your
> cryptography is — a **CBOM** (Cryptography Bill of Materials) — not with
> swapping algorithms blind.

## Why this exists — the stakes

Most teams cannot answer “where do we use RSA/ECDH, owned by whom, protecting
data that must stay secret how long?” — yet that answer decides migration
order, budget, and whether harvest-now exposure is already a problem.
Certificates, TLS stacks, VPNs, key wrapping, document archives, vendor
products: the cryptography is spread wider than any one team's memory.
Starting in 2029 means discovering all of it under deadline pressure, with
hybrid key exchange, bigger keys/signatures, and interoperability still to
prove.

`pqc-roadmap` makes the first diagnosis structured and repeatable: declare
your systems and algorithms once, get back a prioritised CBOM-style table
and a phased plan with exit criteria — in Markdown for humans, JSON for
tooling. It is a **planning aid**: it classifies the algorithms *you
declare*. It does not scan your systems, certify compliance, or replace a
professional cryptographic review. Never put keys, seeds, or secrets in an
inventory.

## Features

| Feature | What it means in practice |
|---|---|
| **CBOM-style table** | One row per algorithm usage: priority, system, owner, algorithm, purpose, key size, sensitivity, exposure, retention, status, recommended replacement |
| **Transparent triage** | Priority P0–P3 from a published heuristic: algorithm status + data sensitivity + exposure (+ harvest-now bonus). No black box |
| **Harvest-now flag** | Quantum-vulnerable + partner/internet-exposed + retention ≥ 5 years is flagged `⚠ harvest-now` and boosted |
| **NIST-standard replacements** | ML-KEM (FIPS 203), ML-DSA (FIPS 204), SLH-DSA (FIPS 205), hybrid key exchange during transition; AES-128 → AES-256, broken classics (SHA-1, MD5, DES, 3DES, RC4) called out as broken *today* |
| **Phased roadmap** | Discover (0–3 mo) → Assess (3–6) → Pilot (6–12) → Migrate (→ 2030) → Complete (by 2035), each with goal + exit criteria |
| **First actions** | Concrete P0/P1 list generated from your inventory, harvest-now items first |
| **Unknown ≠ safe** | Unrecognised algorithms are flagged `unknown` for manual assessment — never assumed safe. `RSA-4096`-style names normalise to their family |
| **Loud validation** | Malformed inventories fail with a specific error and exit code 1 — a diagnosis built on a silently misread inventory is worse than none |
| **Markdown or JSON** | `--format json` emits findings (status, priority, score, harvest flag, recommendation) for dashboards/tickets |
| **Zero dependencies** | Python 3.10+ standard library only; templates included |

```mermaid
flowchart LR
    A["📋 Inventory JSON<br/>systems · owners · algorithms"] --> B{"pqc-roadmap<br/>classify + triage"}
    B --> C["🧾 CBOM-style table<br/>P0–P3 · harvest-now flags"]
    C --> D["🗺️ Phased roadmap<br/>Discover → Complete"]
    D --> E["🔐 Migration<br/>ML-KEM / ML-DSA, hybrid first"]
    style A fill:#04060a,stroke:#F7C948,color:#f5efe0
    style B fill:#0e0c07,stroke:#F7C948,color:#f5efe0
    style C fill:#0e0c07,stroke:#c8a448,color:#f5efe0
    style D fill:#04060a,stroke:#F7C948,color:#f5efe0
    style E fill:#04060a,stroke:#19f59a,color:#f5efe0
```

## Quickstart (< 30 seconds)

Requires Python 3.10+. No dependencies, nothing to install to try it:

```bash
git clone https://github.com/criptografia-app/pqc-roadmap
cd pqc-roadmap
python3 -m pqc_roadmap examples/sample-inventory.json
```

Real output on the bundled fictional sample (4 systems, 8 algorithm usages) —
summary and CBOM excerpt:

```text
# PQC Migration Roadmap — Acme Example (fictional)

## Summary

- Systems inventoried: **4**; algorithm usages: **8**
- Quantum-vulnerable usages: **4**; classically broken: **1**
- Harvest-now-decrypt-later risks (exposed + long-lived data): **2**
- Planning milestones (NIST transition guidance, draft IR 8547): **deprecate**
  quantum-vulnerable public-key algorithms by **2030**, **disallow** by **2035**.
  Long-lived data needs action well before either date.

## CBOM-style inventory

| Priority | System | Owner | Algorithm | Purpose | Key size | Sensitivity | Exposure | Retention (yrs) | Status | Recommended replacement |
|---|---|---|---|---|---|---|---|---|---|---|
| P0 | customer-api | platform-team | ECDHE | TLS key exchange | P-256 | critical | internet | 15 | quantum-vulnerable ⚠ harvest-now | ML-KEM (FIPS 203), hybrid during transition |
| P0 | customer-api | platform-team | RSA | TLS certificates / signatures | 2048 | critical | internet | 15 | quantum-vulnerable ⚠ harvest-now | ML-KEM (key establishment) / ML-DSA (signatures) |
| P1 | customer-api | platform-team | AES-128 | session data at rest | 128 | critical | internet | 15 | upgrade | AES-256 (Grover halves effective strength) |
| P1 | document-archive | compliance | SHA-1 | legacy document fingerprints | 160 | high | internal | 25 | broken | SHA-256 or stronger (already broken classically) |
| P2 | document-archive | compliance | RSA | key wrapping for archived documents | 3072 | high | internal | 25 | quantum-vulnerable | ML-KEM (key establishment) / ML-DSA (signatures) |
| P2 | internal-vpn | infra | X25519 | WireGuard-style key exchange | 256 | medium | partner | 2 | quantum-vulnerable | ML-KEM hybrid key exchange |
| P3 | new-signing-service | security | AES-256 | data at rest | 256 | high | internal | 10 | acceptable | — (keep; ensure key management is sound) |
| P3 | new-signing-service | security | ML-DSA | artifact signatures (pilot) | ML-DSA-65 | high | internal | 10 | pqc-ready | — (already post-quantum) |
```

The full report (see [`examples/sample-roadmap.md`](examples/sample-roadmap.md),
byte-identical to the generator's output) adds the phased roadmap table,
P0/P1 first actions, and assumptions/limits. Then run it on *your* estate:

```bash
cp templates/inventory-template.json my-inventory.json   # edit: your systems
python3 -m pqc_roadmap my-inventory.json -o roadmap.md   # Markdown report
python3 -m pqc_roadmap my-inventory.json --format json   # findings for tooling
```

Malformed input fails loudly instead of producing a confident-looking lie:

```text
$ python3 -m pqc_roadmap bad-inventory.json
error: svc: data_sensitivity must be one of ['critical', 'high', 'low', 'medium']
# exit code 1
```

Or embed it: `from pqc_roadmap import analyse, render_markdown`.

## Inventory format

From [`templates/inventory-template.json`](templates/inventory-template.json)
(human-readable twin: [`templates/cbom-template.md`](templates/cbom-template.md)):

```json
{
  "organization": "Example Organisation",
  "systems": [
    {
      "name": "example-system",
      "owner": "team-or-person",
      "data_sensitivity": "high",
      "exposure": "internet",
      "data_retention_years": 10,
      "algorithms": [
        {"name": "ECDHE", "purpose": "TLS key exchange", "key_size": "P-256"},
        {"name": "AES-256", "purpose": "data at rest", "key_size": 256}
      ]
    }
  ]
}
```

| Field | Values | Notes |
|---|---|---|
| `organization` | string | Report title; defaults to “Your organisation” |
| `systems[].name` | string, required | One entry per system/service |
| `systems[].owner` | string | Who migrates it; defaults to `—` (assign one — ownerless crypto doesn't migrate) |
| `systems[].data_sensitivity` | `low` \| `medium` \| `high` \| `critical` | Required; anything else is a hard error |
| `systems[].exposure` | `isolated` \| `internal` \| `partner` \| `internet` | Required; drives harvest-now triage |
| `systems[].data_retention_years` | number ≥ 0 | How long the protected data must stay secret — the harvest-now driver |
| `systems[].algorithms[]` | `{name, purpose, key_size}` or a bare name string | Non-empty list required; `purpose`/`key_size` optional but recommended for a useful CBOM |

**How priority is scored** (transparent on purpose):
`score = status + sensitivity + exposure + harvest-now bonus`, where status
is broken 4 · quantum-vulnerable 3 · unknown 2 · upgrade 1 · acceptable /
pqc-ready 0; sensitivity and exposure each run 0–3; harvest-now adds 2.
P0 ≥ 9, P1 ≥ 7, P2 ≥ 4, else P3. It's a triage heuristic, not a risk
quantification — the report says so in its own assumptions section.

Algorithm coverage today: RSA, ECDSA, ECDH/ECDHE, X25519, Ed25519/Ed448, DH,
DSA (quantum-vulnerable); ML-KEM/Kyber, ML-DSA/Dilithium, SLH-DSA/SPHINCS+
(pqc-ready, with “confirm standardised form” notes); AES-128/192/256,
SHA-2/SHA-3 family (acceptable/upgrade); SHA-1, MD5, DES, 3DES, RC4 (broken
classically, quantum or not). Anything else → `unknown`, assess manually.

## Tests

```bash
python3 -m unittest discover -s tests -v   # 12 tests, stdlib only
```

The suite covers sample counts/sorting, harvest-now flagging (and *not*
flagging internal-only long-retention data), status classification, unknown
algorithms, suffix normalisation, invalid-inventory rejection, template
validity, Markdown sections, and CLI modes.

## Roadmap

- [x] Inventory JSON → CBOM-style table + phased roadmap (Markdown/JSON)
- [x] Harvest-now triage, P0–P3 priorities, NIST-standard replacement mapping
- [x] Inventory + CBOM templates, loud validation, zero dependencies
- [ ] Importers: seed an inventory from [pqc-scan](https://github.com/criptografia-app/pqc-scan) output and certificate inventories
- [ ] CycloneDX CBOM export for interoperability with SBOM tooling
- [ ] Per-system migration checklists (hybrid rollout, key/signature size budgets, rollback)
- [ ] Deadline profiles beyond NIST draft IR 8547 (e.g. CNSA 2.0, sector regulators) as selectable milestone sets

Roadmap items are intentions, not commitments or ship dates.

## Research alignment — Anthropic `crypto-notes`

In December 2026 Anthropic published
[`crypto-notes`](https://github.com/anthropics/crypto-notes), a public set of
cryptography research notes (rough, unpolished, CC0/MIT). We track it because
it works on exactly the problems CRIPTOGRAFIA builds for: post-quantum
signatures, threshold signing, and what happens to custody when the
cryptography changes underneath it.

**Honest framing:** the constructions below are *research we align our
roadmap with* — they are **not implemented in this tool today**, and nothing
here is an endorsement by Anthropic. Where a note maps to something this
tool already does, we say so; where it is future work, we say that too.

pqc-roadmap turns a declared crypto inventory into a CBOM-style table and
a phased Discover → Assess → Pilot → Migrate → Complete plan against
2030/2035. The `crypto-notes` set is useful planning input because it
shows which migration targets are mature, which are research, and what
they cost:

- [000003 — Fast ML-KEM / ML-DSA](https://github.com/anthropics/crypto-notes/blob/main/notes/000003-fast-mlkem-mldsa/README.md) and
  [000004 — Fast FrodoKEM](https://github.com/anthropics/crypto-notes/blob/main/notes/000004-fast-frodokem/README.md) — benchmark-grade
  evidence for sizing the Pilot phase: key/signature sizes and speeds of
  the FIPS 203/204 replacements and a conservative KEM alternative.
- [000001 — Threshold ML-DSA](https://github.com/anthropics/crypto-notes/blob/main/notes/000001-threshold-ml-dsa/README.md) — signing
  infrastructure (multisig, HSM-backed approval, code signing) cannot
  migrate by swapping one key; threshold ML-DSA is the research track for
  group signing that still verifies as ordinary ML-DSA. Any roadmap with
  shared signing keys should name this explicitly instead of assuming a
  drop-in replacement. **Research, not a product claim.**
- [000011 — Bitcoin cryptography upgrade](https://github.com/anthropics/crypto-notes/blob/main/notes/000011-bitcoin-upgrade/README.md) — a
  worked example of migration design under adversarial constraints (ECC
  leaf for everyday use, post-quantum backup leaf, a tripwire to disable
  the classical path). A good template for how seriously a migration plan
  must treat the disable-the-old-path step.
- [000014 — Standards](https://github.com/anthropics/crypto-notes/blob/main/notes/000014-standards/README.md) — the FIPS 203/204/205
  reference our replacement mapping follows.

What is true today: pqc-roadmap classifies the algorithms *you declare*
and plans the migration. It does not scan systems, implement
post-quantum algorithms, or certify compliance.

## FAQ

**Does it scan my code or network?**
No. It classifies the inventory you declare. For discovery, pair it with
[pqc-scan](https://github.com/criptografia-app/pqc-scan) and your own
certificate/vendor inventories — undeclared cryptography is invisible to
any planner, and the report states that limit.

**Are 2030/2035 legal deadlines for my organisation?**
They are NIST transition-guidance planning milestones (draft IR 8547):
deprecate by 2030, disallow by 2035. Your regulator, customers, or CNSA 2.0
may impose earlier dates. Treat 2030/2035 as the outer envelope, and
harvest-now exposure as the reason to start now.

**Why is internal RSA-3072 with 25-year retention only P2, while internet
ECDHE is P0?**
Exposure. Harvest-now collection needs a vantage point; internet-facing,
critical, 15-year data is collectable today. The archive still needs
re-wrapping before 2035 — it's sequenced, not ignored.

**What do I migrate *to*?**
ML-KEM (FIPS 203) for key establishment — hybrid with classical exchange
during transition — ML-DSA (FIPS 204) for signatures, SLH-DSA (FIPS 205)
where hash-based signatures fit, AES-256 for symmetric. Parameter sets and
hybrid designs need per-system engineering review; the tool names families,
not final configurations.

**Is the output a compliance certificate?**
No. It's a planning aid and triage heuristic from a beta, pre-revenue
toolkit. No certifications are claimed — for either the tool or its output.

**What should never go in the inventory?**
Keys, seeds, passwords, secrets of any kind. A CBOM records *which*
algorithms protect *what*, owned by *whom* — never key material.

## Pricing / work with CRIPTOGRAFIA

This toolkit is free and MIT-licensed — the self-serve version of the
diagnosis. The paid work is doing it properly, with you:

> **Done-for-you PQC / AI-agent-security diagnosis — inventory review,
> CBOM, prioritised migration roadmap, and a working session — from
> US$400.** Honest status: pre-revenue, building in the open; no client
> logos, no inflated claims — the work speaks.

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
| [pqc-scan](https://github.com/criptografia-app/pqc-scan) | PQC inventory GitHub Action |
| [agent-guardrails](https://github.com/criptografia-app/agent-guardrails) | agent / MCP config scan |
| [mcp-audit](https://github.com/criptografia-app/mcp-audit) | MCP blast-radius audit |
| [agent-pentest](https://github.com/criptografia-app/agent-pentest) | authorized agent pentest |
| [token-usage](https://github.com/criptografia-app/token-usage) | LLM cost + budget gate |
| [prompt-injection-suite](https://github.com/criptografia-app/prompt-injection-suite) | prompt-injection test suite |
| [private-desk-lite](https://github.com/criptografia-app/private-desk-lite) | fail-closed agent-treasury policy engine |
| [pqc-roadmap](https://github.com/criptografia-app/pqc-roadmap) | PQC migration roadmap from a crypto inventory / CBOM | ← **you are here** |
| [secops-panel](https://github.com/criptografia-app/secops-panel) | SecOps dashboard demo |
| [genesis-card-kit](https://github.com/criptografia-app/genesis-card-kit) | cold-storage onboarding kit |

## Honest status

Beta, pre-revenue, building in public. No clients or traction claimed, no
certifications claimed. Findings are leads for human review — not a
guarantee of safety and not a compliance certificate. The sample inventory
is fictional; your roadmap is only as complete as the inventory you declare.

## License

MIT — see [LICENSE](LICENSE).

<p align="center">
  <a href="https://criptografia.app"><img src="https://raw.githubusercontent.com/criptografia-app/www.criptografia.app/main/assets/img/logo-turing.png" alt="CRIPTOGRAFIA" width="44"></a><br>
  <sub><strong>CRIPTOGRAFIA</strong> · Sec/AI-first · security that can't lose your sats</sub>
</p>
