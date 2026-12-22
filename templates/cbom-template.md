# CBOM template (Cryptography Bill of Materials)

One row per algorithm usage. Keep it next to the code/infrastructure it
describes and update it whenever cryptography changes. This is the
human-readable twin of `inventory-template.json`; the generator emits
this table for you from the JSON.

| System | Owner | Algorithm | Purpose | Key size | Data sensitivity | Exposure | Retention (years) | Status | Replacement |
|---|---|---|---|---|---|---|---|---|---|
| example-system | team | ECDHE | TLS key exchange | P-256 | high | internet | 10 | quantum-vulnerable | ML-KEM hybrid |
| example-system | team | AES-256 | data at rest | 256 | high | internet | 10 | acceptable | — |

Field notes:

- **Purpose**: key exchange, signatures, data at rest, hashing, etc.
- **Data sensitivity**: low / medium / high / critical.
- **Exposure**: isolated / internal / partner / internet.
- **Retention**: how long the protected data must remain secret — the
  harvest-now-decrypt-later driver.
- Never record keys, seeds, passwords, or other secrets in a CBOM.
