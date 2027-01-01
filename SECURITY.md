# Security Policy — <PRODUCT_NAME>

- **Product:** `<PRODUCT_NAME>`
- **Manufacturer:** `<COMPANY_NAME>`, `<STREET_ADDRESS>`, `<POSTAL_CODE> <CITY>`, `<COUNTRY>`
- **CRA Risk Classification:** Default Category (Regulation (EU) 2024/2847 — Conformity Assessment Module A)
- **RFC 9116 `security.txt`:** `https://<DOMAIN>/.well-known/security.txt`
- **OASIS CSAF 2.0 Metadata:** `https://<DOMAIN>/.well-known/csaf/provider-metadata.json`

## Supported Versions & Support Period (CRA Art. 13(8))

`<COMPANY_NAME>` guarantees a minimum **5-year security support period** for supported major releases:

| Version | Status | Supported Until |
| :--- | :--- | :--- |
| `v<MAJOR>.x` | Supported | `<YYYY-MM-DD>` (min. 5 years from release) |
| `< v<MAJOR>.0` | End of Life | — |

## Reporting a Vulnerability (BSI TR-03183-3 / CVD)

Please do **not** open public issues for security vulnerabilities. Report privately to:
- **Email:** `<PSIRT_EMAIL>` (Subject: `[SECURITY][<PRODUCT_NAME>]`)
- **OpenPGP:** `https://<DOMAIN>/.well-known/pgp-key.asc`

## Target SLAs

| Milestone | SLA |
| :--- | :--- |
| Acknowledgement | ≤ 48 hours |
| Initial Triage (CVSS) | ≤ 5 business days |
| CRA Art. 14 Check (Actively Exploited / Severe Incident) | **≤ 24 hours** (ENISA SRP Early Warning) |
| Patch Target (Critical / High) | 7–14 days |
| Coordinated Public Disclosure | 90 days |
