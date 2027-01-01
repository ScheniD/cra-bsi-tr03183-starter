# Cybersecurity Threat Model (STRIDE) — <PRODUCT_NAME>

**Normative Reference:** EU CRA (Regulation (EU) 2024/2847 — Art. 13(2), Annex I) & **BSI TR-03183-1**  
**Manufacturer:** `<COMPANY_NAME>` · **Version Covered:** `v<X.Y.Z>` · **Last Reviewed:** `<YYYY-MM-DD>`

## 1. Data Flow Diagram & Trust Boundaries

```mermaid
flowchart LR
    User(("End User")) --> App["<PRODUCT_NAME>\n(Client / Service)"]
    App <--> DB[("Local / Remote Data Store")]
    App <--> API["External APIs / Update Server"]
```

## 2. Critical Assets

| ID | Asset | Security Goals (C/I/A) | Storage / Transit |
| :--- | :--- | :--- | :--- |
| A1 | Credentials / License / Tokens | C, I | Keychain / Secrets Manager / TLS 1.3 |
| A2 | Customer / Application Data | C, I, A | Encrypted at rest / TLS |
| A3 | Build & Release Pipeline Integrity | I | Signed artifacts, CycloneDX 1.6 SBOM, SHA-512 |

## 3. STRIDE Threat & Mitigation Matrix (Threat → Control Traceability)

| ID | STRIDE | Threat Scenario | Asset | Technical Mitigation (Code / Infra Evidence) | Residual Risk | Status |
| :--- | :---: | :--- | :---: | :--- | :---: | :--- |
| T1 | **S** | Spoofing / unauthorized access | A1 | `<Describe auth / signature verification>` | Low | Mitigated |
| T2 | **T** | Tampering with release binaries or dependencies | A3 | Signed releases + CycloneDX 1.6 SBOM (SHA-512) + Grype/Trivy CI gate | Low | Mitigated |
| T3 | **R** | Missing audit trail / missed 24h CRA reporting | A3 | `SECURITY.md`, `security.txt`, CSAF 2.0, 24h ENISA SRP Playbook | Low | Mitigated |
| T4 | **I** | Data leakage / SSRF / injection | A2 | `<Input validation, parameterized queries, TLS>` | Low | Mitigated |
| T5 | **D** | Resource exhaustion / DoS | A2 | `<Rate limiting, payload size caps, timeouts>` | Low | Mitigated |
| T6 | **E** | Privilege escalation / unsafe runtime entitlements | A1, A3 | `<Least privilege, sandboxing / hardened runtime>` | Low | Mitigated |
