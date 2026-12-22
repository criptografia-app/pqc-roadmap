"""PQC migration diagnosis: inventory JSON -> CBOM-style table + roadmap.

Beta toolkit by CRIPTOGRAFIA. Planning aid only: it classifies the
algorithms you declare, it does not scan systems, certify compliance, or
replace a professional cryptographic review.

Milestones referenced (2030 deprecate / 2035 disallow quantum-vulnerable
public-key algorithms) follow NIST's post-quantum transition guidance
(draft IR 8547); treat them as planning targets, not legal deadlines for
every organisation.
"""

from __future__ import annotations

import re
from dataclasses import dataclass
from typing import Any

# Normalised algorithm name -> (status, recommended replacement).
# status: quantum-vulnerable | upgrade | broken | pqc-ready | acceptable
_ALGORITHMS: dict[str, tuple[str, str]] = {
    "RSA": ("quantum-vulnerable", "ML-KEM (key establishment) / ML-DSA (signatures)"),
    "ECDSA": ("quantum-vulnerable", "ML-DSA (FIPS 204)"),
    "ECDH": ("quantum-vulnerable", "ML-KEM (FIPS 203), hybrid during transition"),
    "ECDHE": ("quantum-vulnerable", "ML-KEM hybrid key exchange"),
    "X25519": ("quantum-vulnerable", "ML-KEM hybrid key exchange"),
    "ED25519": ("quantum-vulnerable", "ML-DSA (FIPS 204)"),
    "ED448": ("quantum-vulnerable", "ML-DSA (FIPS 204)"),
    "DH": ("quantum-vulnerable", "ML-KEM (FIPS 203), hybrid during transition"),
    "DSA": ("quantum-vulnerable", "ML-DSA (FIPS 204)"),
    "ML-KEM": ("pqc-ready", "— (already post-quantum)"),
    "KYBER": ("pqc-ready", "Confirm migration to standardised ML-KEM (FIPS 203)"),
    "ML-DSA": ("pqc-ready", "— (already post-quantum)"),
    "DILITHIUM": ("pqc-ready", "Confirm migration to standardised ML-DSA (FIPS 204)"),
    "SLH-DSA": ("pqc-ready", "— (already post-quantum)"),
    "SPHINCS+": ("pqc-ready", "Confirm migration to standardised SLH-DSA (FIPS 205)"),
    "AES-256": ("acceptable", "— (keep; ensure key management is sound)"),
    "AES-192": ("acceptable", "Consider AES-256 for long-lived data"),
    "AES-128": ("upgrade", "AES-256 (Grover halves effective strength)"),
    "AES": ("upgrade", "Specify key size; prefer AES-256"),
    "SHA-256": ("acceptable", "— (SHA-384/512 for long-lived signatures)"),
    "SHA-384": ("acceptable", "—"),
    "SHA-512": ("acceptable", "—"),
    "SHA3-256": ("acceptable", "—"),
    "SHA3-384": ("acceptable", "—"),
    "SHA3-512": ("acceptable", "—"),
    "HMAC": ("acceptable", "— (keep; prefer SHA-256 or stronger)"),
    "CHACHA20-POLY1305": ("acceptable", "— (keep; 256-bit key)"),
    "EDDSA": ("quantum-vulnerable", "ML-DSA (FIPS 204)"),
    "ECC": ("quantum-vulnerable", "ML-KEM (key establishment) / ML-DSA (signatures)"),
    "ML-KEM-HYBRID": ("pqc-ready", "— (hybrid PQC key exchange; keep, plan pure ML-KEM where policy requires)"),
    "SHA-1": ("broken", "SHA-256 or stronger (already broken classically)"),
    "MD5": ("broken", "SHA-256 or stronger (already broken classically)"),
    "3DES": ("broken", "AES-256-GCM (deprecated classically)"),
    "DES": ("broken", "AES-256-GCM (broken classically)"),
    "RC4": ("broken", "AES-256-GCM / ChaCha20-Poly1305 (broken classically)"),
}

_SENSITIVITY = {"low": 0, "medium": 1, "high": 2, "critical": 3}
_EXPOSURE = {"isolated": 0, "internal": 1, "partner": 2, "internet": 3}
_STATUS_SCORE = {
    "broken": 4,
    "quantum-vulnerable": 3,
    "upgrade": 1,
    "acceptable": 0,
    "pqc-ready": 0,
    "unknown": 2,
}


# Ordered (pattern, canonical name) rules, applied to the cleaned name
# (upper case, "_" -> "-", no spaces). First match wins.
_ALIASES: tuple[tuple[re.Pattern[str], str], ...] = tuple(
    (re.compile(pattern), canonical)
    for pattern, canonical in (
        (r"^(X25519|X448|SECP256R1|SECP384R1|P-?256|P-?384)-?ML-?KEM", "ML-KEM-HYBRID"),
        (r"^ML-?KEM(-?\d+)?$", "ML-KEM"),
        (r"^ML-?DSA(-?\d+)?$", "ML-DSA"),
        (r"^SLH-?DSA", "SLH-DSA"),
        (r"^KYBER", "KYBER"),
        (r"^DILITHIUM", "DILITHIUM"),
        (r"^SPHINCS", "SPHINCS+"),
        (r"^AES-?(128|192|256)\b", r"AES-\1"),
        (r"^AES(-(GCM|CBC|CTR|CCM|SIV|XTS))?$", "AES"),
        (r"^HMAC", "HMAC"),
        (r"^SHA-?1$", "SHA-1"),
        (r"^SHA-?(256|384|512)$", r"SHA-\1"),
        (r"^SHA3-?(256|384|512)$", r"SHA3-\1"),
        (r"^(X?CHACHA20)(-?POLY1305)?$", "CHACHA20-POLY1305"),
        (r"^(3DES|TRIPLE-?DES|DESEDE|TDEA)", "3DES"),
        (r"^EDDSA$", "EDDSA"),
        (r"^(SECP\d+[KR]1|P-?(256|384|521)|PRIME256V1|BRAINPOOL)", "ECC"),
        (r"^ECDHE", "ECDHE"),
        (r"^ECDH", "ECDH"),
        (r"^ECDSA", "ECDSA"),
        (r"^ED25519", "ED25519"),
        (r"^ED448", "ED448"),
        (r"^X25519$", "X25519"),
        (r"^RSA", "RSA"),
        (r"^(FF)?DHE?(-?\d+)?$", "DH"),
        (r"^DSA(-?\d+)?$", "DSA"),
    )
)

# Signature-only algorithms: forging a signature needs a quantum computer at
# verification time, so recorded traffic is not a harvest-now risk for them.
_SIGNATURE_ONLY = {"ECDSA", "ED25519", "ED448", "EDDSA", "DSA"}
_SIGNING_PURPOSE = re.compile(r"sign|certificate|\bcerts?\b|authenticat", re.I)
_SECRECY_PURPOSE = re.compile(
    r"encrypt|key[ -]?(exchange|establishment|transport|wrap|agreement)|\bkem\b|wrapping", re.I)


def _normalise_algorithm(name: str) -> str:
    cleaned = name.strip().upper().replace("_", "-").replace(" ", "")
    for pattern, canonical in _ALIASES:
        match = pattern.search(cleaned)
        if match:
            return match.expand(canonical)
    return cleaned


def _protects_secrecy(algorithm: str, purpose: str) -> bool:
    """False when the use is signing only (no harvest-now-decrypt-later risk)."""
    if algorithm in _SIGNATURE_ONLY:
        return False
    if _SIGNING_PURPOSE.search(purpose) and not _SECRECY_PURPOSE.search(purpose):
        return False
    return True


@dataclass(frozen=True)
class Finding:
    system: str
    owner: str
    algorithm: str
    purpose: str
    key_size: str
    sensitivity: str
    exposure: str
    retention_years: float | None
    status: str
    priority: str  # P0 (act first) .. P3
    score: int
    recommendation: str
    harvest_now_risk: bool


def _priority(score: int) -> str:
    if score >= 9:
        return "P0"
    if score >= 7:
        return "P1"
    if score >= 4:
        return "P2"
    return "P3"


def analyse(inventory: Any) -> list[Finding]:
    """Validate an inventory dict and return findings, highest risk first.

    Raises ValueError with a human-readable message on malformed input —
    a diagnosis built on a silently-misread inventory is worse than none.
    """
    if not isinstance(inventory, dict):
        raise ValueError("inventory must be a JSON object")
    systems = inventory.get("systems")
    if not isinstance(systems, list) or not systems:
        raise ValueError("inventory.systems must be a non-empty list")

    findings: list[Finding] = []
    for index, system in enumerate(systems):
        if not isinstance(system, dict):
            raise ValueError(f"systems[{index}] must be an object")
        name = system.get("name")
        if not isinstance(name, str) or not name.strip():
            raise ValueError(f"systems[{index}].name is required")
        sensitivity = str(system.get("data_sensitivity", "")).lower()
        if sensitivity not in _SENSITIVITY:
            raise ValueError(
                f"{name}: data_sensitivity must be one of "
                f"{sorted(_SENSITIVITY)}"
            )
        exposure = str(system.get("exposure", "")).lower()
        if exposure not in _EXPOSURE:
            raise ValueError(
                f"{name}: exposure must be one of {sorted(_EXPOSURE)}"
            )
        retention = system.get("data_retention_years")
        if retention is not None and (
            isinstance(retention, bool)
            or not isinstance(retention, (int, float))
            or retention < 0
        ):
            raise ValueError(
                f"{name}: data_retention_years must be a non-negative number"
            )
        algorithms = system.get("algorithms")
        if not isinstance(algorithms, list) or not algorithms:
            raise ValueError(f"{name}: algorithms must be a non-empty list")

        for entry in algorithms:
            if isinstance(entry, str):
                entry = {"name": entry}
            if not isinstance(entry, dict) or not str(
                entry.get("name", "")
            ).strip():
                raise ValueError(
                    f"{name}: each algorithm needs a name"
                )
            raw_name = str(entry["name"]).strip()
            canonical = _normalise_algorithm(raw_name)
            status, recommendation = _ALGORITHMS.get(
                canonical,
                ("unknown", "Identify algorithm; assess manually"),
            )
            purpose = str(entry.get("purpose", ""))
            # Harvest-now-decrypt-later: exposed, quantum-vulnerable, the
            # data must stay secret for years, and the algorithm protects
            # secrecy (key exchange / encryption), not just signatures.
            harvest = (
                status == "quantum-vulnerable"
                and _protects_secrecy(canonical, purpose)
                and _EXPOSURE[exposure] >= 2
                and (retention or 0) >= 5
            )
            score = (
                _STATUS_SCORE[status]
                + _SENSITIVITY[sensitivity]
                + _EXPOSURE[exposure]
                + (2 if harvest else 0)
            )
            findings.append(
                Finding(
                    system=name.strip(),
                    owner=str(system.get("owner", "—")).strip() or "—",
                    algorithm=raw_name,
                    purpose=str(entry.get("purpose", "—")).strip() or "—",
                    key_size=str(entry.get("key_size", "—")),
                    sensitivity=sensitivity,
                    exposure=exposure,
                    retention_years=retention,
                    status=status,
                    priority=_priority(score),
                    score=score,
                    recommendation=recommendation,
                    harvest_now_risk=harvest,
                )
            )
    return sorted(findings, key=lambda f: (-f.score, f.system, f.algorithm))


def _cell(text: Any) -> str:
    return str(text).replace("|", "\\|").replace("\n", " ")


def render_markdown(inventory: dict, findings: list[Finding]) -> str:
    org = str(inventory.get("organization", "Your organisation")).strip()
    vulnerable = [f for f in findings if f.status == "quantum-vulnerable"]
    broken = [f for f in findings if f.status == "broken"]
    harvest = [f for f in findings if f.harvest_now_risk]
    systems = {f.system for f in findings}

    lines: list[str] = [
        f"# PQC Migration Roadmap — {_cell(org)}",
        "",
        "> Generated by CRIPTOGRAFIA's PQC Roadmap toolkit (beta). "
        "Planning aid based solely on the inventory you supplied; not a "
        "scan, audit, or compliance certification.",
        "",
        "## Summary",
        "",
        f"- Systems inventoried: **{len(systems)}**; "
        f"algorithm usages: **{len(findings)}**",
        f"- Quantum-vulnerable usages: **{len(vulnerable)}**; "
        f"classically broken: **{len(broken)}**",
        f"- Harvest-now-decrypt-later risks (exposed + long-lived data): "
        f"**{len(harvest)}**",
        "- Planning milestones (NIST transition guidance, draft IR 8547): "
        "**deprecate** quantum-vulnerable public-key algorithms by "
        "**2030**, **disallow** by **2035**. Long-lived data needs action "
        "well before either date.",
        "",
        "## CBOM-style inventory",
        "",
        "| Priority | System | Owner | Algorithm | Purpose | Key size | "
        "Sensitivity | Exposure | Retention (yrs) | Status | "
        "Recommended replacement |",
        "|---|---|---|---|---|---|---|---|---|---|---|",
    ]
    for f in findings:
        retention = "—" if f.retention_years is None else f"{f.retention_years:g}"
        flag = " ⚠ harvest-now" if f.harvest_now_risk else ""
        lines.append(
            f"| {f.priority} | {_cell(f.system)} | {_cell(f.owner)} | "
            f"{_cell(f.algorithm)} | {_cell(f.purpose)} | "
            f"{_cell(f.key_size)} | {f.sensitivity} | {f.exposure} | "
            f"{retention} | {f.status}{flag} | {_cell(f.recommendation)} |"
        )

    lines += [
        "",
        "## Phased roadmap",
        "",
        "| Phase | Window | Goal | Exit criteria |",
        "|---|---|---|---|",
        "| 1. Discover | Months 0–3 | Complete cryptographic inventory "
        "(CBOM) across code, certificates, protocols, vendors | Every "
        "system lists algorithms, key sizes, owners, data sensitivity |",
        "| 2. Assess | Months 3–6 | Rank by sensitivity × exposure × "
        "retention; flag harvest-now-decrypt-later data | P0/P1 list "
        "agreed with owners; crypto-agility gaps known |",
        "| 3. Pilot | Months 6–12 | Hybrid ML-KEM key exchange and "
        "ML-DSA signatures on one low-risk service; measure size/perf "
        "impact | Interop + rollback proven; runbooks updated |",
        "| 4. Migrate | Months 12+ → 2030 | Roll out P0 first, then "
        "P1/P2; re-encrypt or re-wrap long-lived data; rotate "
        "certificates | No new quantum-vulnerable deployments; "
        "deprecated algorithms only by exception |",
        "| 5. Complete | By 2035 | Remove quantum-vulnerable public-key "
        "algorithms everywhere, including archives and vendors | CBOM "
        "shows zero quantum-vulnerable usages |",
        "",
        "## First actions (P0/P1)",
        "",
    ]
    urgent = [f for f in findings if f.priority in ("P0", "P1")]
    if urgent:
        for f in urgent:
            lines.append(
                f"- **{f.priority} — {_cell(f.system)}** "
                f"({_cell(f.algorithm)}, {_cell(f.purpose)}): "
                f"{_cell(f.recommendation)}."
                + (
                    " Treat as harvest-now-decrypt-later: prioritise hybrid "
                    "key exchange and re-protection of stored data."
                    if f.harvest_now_risk
                    else ""
                )
            )
    else:
        lines.append(
            "- No P0/P1 findings in this inventory. Keep the CBOM current "
            "and re-run after major changes."
        )

    lines += [
        "",
        "## Assumptions and limits",
        "",
        "- Classification uses the algorithms exactly as declared; "
        "undeclared cryptography (libraries, vendors, certificates) is "
        "invisible to this tool.",
        "- Priority = algorithm status + data sensitivity + exposure "
        "(+ harvest-now bonus). It is a triage heuristic, not a risk "
        "quantification.",
        "- Replacement suggestions name NIST-standardised families "
        "(ML-KEM/FIPS 203, ML-DSA/FIPS 204, SLH-DSA/FIPS 205); parameter "
        "sets and hybrid designs need per-system engineering review.",
        "",
        "---",
        "",
        "**Want this done properly for your stack?** CRIPTOGRAFIA offers "
        "a fixed-scope PQC / AI-agent-security diagnosis for **US$400**: "
        "inventory review, prioritised roadmap, and a working session. "
        "Contact marco@criptografia.app or see https://criptografia.app",
        "",
    ]
    return "\n".join(lines)


def finding_to_dict(f: Finding) -> dict[str, Any]:
    return {
        "system": f.system,
        "owner": f.owner,
        "algorithm": f.algorithm,
        "purpose": f.purpose,
        "key_size": f.key_size,
        "data_sensitivity": f.sensitivity,
        "exposure": f.exposure,
        "data_retention_years": f.retention_years,
        "status": f.status,
        "priority": f.priority,
        "score": f.score,
        "harvest_now_risk": f.harvest_now_risk,
        "recommendation": f.recommendation,
    }
