# 24h ENISA CRA Single Reporting Platform (SRP) Playbook — <PRODUCT_NAME>

**Legal Basis:** Article 14, Regulation (EU) 2024/2847 (Cyber Resilience Act — **Mandatory since 11 September 2026**)  
**Manufacturer:** `<COMPANY_NAME>` · **PSIRT:** `<PSIRT_EMAIL>` · **Coordinator CSIRT:** `<e.g. BSI / CERT-Bund (DE)>`

## 1. Trigger Criteria (When Must You Report?)
Report via the **ENISA Single Reporting Platform (SRP)** if and only if you become aware of:
1. An **actively exploited vulnerability** in `<PRODUCT_NAME>`, **OR**
2. A **severe incident** impacting the security of `<PRODUCT_NAME>` (e.g., compromised build pipeline, stolen signing key, tampered release artifact).

## 2. Statutory Deadlines (Clock Starts at Awareness `T+0`)
- **≤ 24 hours:** Submit **Early Warning** via ENISA SRP (affected product/version, event type, affected EU member states).
- **≤ 72 hours:** Submit **Vulnerability / Incident Notification** (nature of exploit/incident, severity, initial mitigations & user guidance).
- **Without undue delay (Art. 14(8)):** Notify affected users with clear remediation steps + publish OASIS CSAF 2.0 advisory.
- **≤ 14 days** *(after corrective measure available for vulnerability)* or **≤ 1 month** *(after 72h notification for severe incident)*: Submit **Final Report** via ENISA SRP.
- **Retention:** Archive incident ticket, decision log, SBOM diff, and CSAF advisory for **10 years**.

## 3. Ready-to-Use 24h Early Warning Template
```text
[CRA Art. 14 — Early Warning (24h)]
Manufacturer:        <COMPANY_NAME>, <ADDRESS>
PSIRT Contact:       <PSIRT_EMAIL> | <PHONE>
Coordinator CSIRT:   BSI / CERT-Bund (Germany)
Product & Version:   <PRODUCT_NAME> v<X.Y.Z>
Event Type:          [Actively Exploited Vulnerability | Severe Incident]
Awareness Timestamp: <YYYY-MM-DDTHH:MM:SSZ>
CVE / Advisory ID:   <CVE-YYYY-NNNNN / Pending>
Summary:             <2-4 concise sentences>
Immediate Measures:  <Containment & patch ETA>
```
