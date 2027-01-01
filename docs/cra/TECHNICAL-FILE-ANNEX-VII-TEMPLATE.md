# CRA Technical Documentation (Annex VII Blueprint) — <PRODUCT_NAME>

**Regulation:** EU Cyber Resilience Act (Regulation (EU) 2024/2847)  
**Supporting Guidelines:** BSI TR-03183-1, BSI TR-03183-2 (v2.1.0), BSI TR-03183-3  
**Manufacturer:** `<COMPANY_NAME>`, `<ADDRESS>` · **Retention:** Minimum **10 years** (Art. 13(13))

## 1. General Product Description (Annex VII, Sec. 1)
- **Product:** `<PRODUCT_NAME>` (`v<X.Y.Z>`)
- **Intended Purpose:** `<Brief description>`
- **CRA Risk Class:** Default Category (not listed in Annex III or Annex IV) → **Module A (Internal Control)**

## 2. Design, Architecture & Secure Development Lifecycle (Annex VII, Sec. 2)
- Link architecture diagram, CI/CD build workflows, code signing, and release integrity controls.

## 3. Cybersecurity Risk Assessment & Annex I Mapping (Annex VII, Sec. 3)
- Reference `THREAT-MODEL.md` and map each Annex I Part I & Part II clause to verifiable controls.

## 4. Support Period Determination (Art. 13(8) & Annex VII, Sec. 4)
- **Guaranteed Support Period:** Minimum **5 years** (until `<YYYY-MM-DD>`), communicated prior to purchase.
- **Rationale:** Matches typical customer product lifecycle and satisfies the 5-year statutory baseline.

## 5. Standards & Technical Specifications Applied (Annex VII, Sec. 5)
- BSI TR-03183-1 / -2 (v2.1.0) / -3, ECMA-424 CycloneDX 1.6, OASIS CSAF 2.0, IETF RFC 9116.

## 6. Verification & Test Reports (Annex VII, Sec. 6)
- Automated test runs, `sbomqs compliance --bsi-v21`, `grype`/`trivy` CVE reports, code-signing verification.

## 7. Software Bill of Materials (Annex VII, Sec. 7)
- Reference release CycloneDX 1.6 JSON SBOM (with SHA-512 digests) and OWASP Dependency-Track project.

## 8. Draft EU Declaration of Conformity (CRA Annex V)
> Finalize and sign prior to **11 December 2027** (referencing OJEU-cited harmonised CRA standards).
