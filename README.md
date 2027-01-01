# EU CRA & BSI TR-03183 Starter Template (by D-Tech Solutions)

A production-ready, zero-bloat GitHub template repository for commercial software teams implementing **Regulation (EU) 2024/2847 (Cyber Resilience Act — CRA)** and **BSI TR-03183-1 / -2 (v2.1.0) / -3**.

> **Live Commercial Reference Showcase:** See this exact pipeline running in production on our own commercial macOS app at **[focusnotch.dev/security](https://focusnotch.dev/security)** (`10.0 / 10.0` BSI TR-03183-2 v2.1.0 score via `sbomqs`).

---

## Why This Template Exists

- **11 September 2026 (Already Active):** CRA **Article 14** 24-hour reporting obligations (ENISA Single Reporting Platform / national CSIRT) apply to commercial software products on the EU market — including existing products.
- **11 December 2027 (Full Enforcement):** CRA Annex I (Parts I & II), SBOMs, Coordinated Vulnerability Disclosure (CVD), 5-year support period declaration, Annex VII Technical Documentation, and CE marking (Module A self-assessment for ~90% of commercial software).

---

## What Is Included

| Pillar | Standard / CRA Clause | Files in This Template |
| :--- | :--- | :--- |
| **1. Automated SBOM & CVE Gate** | BSI TR-03183-2 v2.1.0 · CRA Annex I Pt. II(1) | [`.github/workflows/cra-sbom-gate.yml`](./.github/workflows/cra-sbom-gate.yml), [`scripts/enrich_bsi_tr03183_2.py`](./scripts/enrich_bsi_tr03183_2.py) — CycloneDX 1.6 JSON, **SHA-512**, `bsi:component:*`, `sbomqs --bsi-v21` gate, **Grype + Trivy** CVE scans, optional **OWASP Dependency-Track** upload |
| **2. Continuous CVE & `security.txt` Monitor** | CRA Annex I Pt. II(2) · BSI TR-03183-3 | [`.github/workflows/cra-weekly-monitor.yml`](./.github/workflows/cra-weekly-monitor.yml) — weekly scan + quarterly `security.txt` expiry monitor + auto-issue |
| **3. Vulnerability Handling & CSAF/VEX** | BSI TR-03183-3 · RFC 9116 · OASIS CSAF 2.0 | [`SECURITY.md`](./SECURITY.md), [`well-known/security.txt`](./well-known/security.txt), [`scripts/setup_and_sign_security_txt.sh`](./scripts/setup_and_sign_security_txt.sh), [`well-known/csaf/provider-metadata.json`](./well-known/csaf/provider-metadata.json), [`well-known/csaf/v2/white/vex-template.json`](./well-known/csaf/v2/white/vex-template.json) |
| **4. 24h ENISA SRP Playbook** | CRA Art. 14 (Active since Sep 2026) | [`docs/cra/ENISA-SRP-24H-PLAYBOOK-TEMPLATE.md`](./docs/cra/ENISA-SRP-24H-PLAYBOOK-TEMPLATE.md) |
| **5. Threat Model & Annex VII Technical File** | BSI TR-03183-1 · CRA Art. 13, Annex VII & V | [`docs/cra/THREAT-MODEL-TEMPLATE.md`](./docs/cra/THREAT-MODEL-TEMPLATE.md), [`docs/cra/TECHNICAL-FILE-ANNEX-VII-TEMPLATE.md`](./docs/cra/TECHNICAL-FILE-ANNEX-VII-TEMPLATE.md) |
| **6. Optional OWASP Dependency-Track** | Continuous SBOM/VEX Management | [`dependency-track/docker-compose.yml`](./dependency-track/docker-compose.yml), [`dependency-track/README.md`](./dependency-track/README.md) |

---

## Quickstart (15 Minutes)

1. Click **"Use this template"** on GitHub (works for both **private closed-source** and public repositories).
2. Replace placeholders (`<PRODUCT_NAME>`, `<COMPANY_NAME>`, `<PSIRT_EMAIL>`, `<DOMAIN>`, `<SUPPORT_END_DATE>`) in:
   - `SECURITY.md`
   - `well-known/security.txt` & `well-known/csaf/provider-metadata.json`
   - `docs/cra/*.md`
3. Deploy `well-known/` to `https://<DOMAIN>/.well-known/` and run `./scripts/setup_and_sign_security_txt.sh` to OpenPGP-clearsign `security.txt`.
4. Configure `.github/workflows/cra-sbom-gate.yml` inputs (`ecosystem`: `auto`, `js`, `python`, `go`, `java`, `swift`, `rust`) and optionally set `DTRACK_ENABLED=true` + secrets `DTRACK_URL` & `DTRACK_API_KEY`.
5. Push to `main` — your CI now generates, enriches, and verifies a **BSI TR-03183-2 v2.1.0 CycloneDX 1.6 SBOM** and scans for CVEs automatically.

---

## Supported Stacks

- **JavaScript / TypeScript (`package-lock.json`, `pnpm-lock.yaml`, `yarn.lock`)** via OWASP `cdxgen` + BSI Enricher
- **Python (`requirements.txt`, `pyproject.toml`, `uv.lock`, `poetry.lock`)** via `cdxgen` + BSI Enricher
- **Go (`go.mod`) / Java (`pom.xml`, `build.gradle`) / Rust (`Cargo.lock`)** via `cdxgen` + BSI Enricher
- **Swift / macOS (SwiftPM + bundled Mach-O dylibs):** See live macOS reference implementation in [focusnotch.dev/security](https://focusnotch.dev/security) (remember: always inspect bundled `.dylib`s via `otool -L`, never trust `Package.resolved` alone!).

---

## Need Help Implementing CRA Compliance?

Maintained by **D-Tech Solutions** (Frankfurt am Main, Germany).  
Web: [dtechsolutions.eu](https://www.dtechsolutions.eu) · Live Showcase: [focusnotch.dev/security](https://focusnotch.dev/security) · Contact: `dominiksi@dtechsolutions.eu`
