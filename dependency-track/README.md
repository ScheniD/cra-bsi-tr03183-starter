# Optional OWASP Dependency-Track Setup (Continuous SBOM & VEX Management)

Use this Docker Compose stack to self-host **OWASP Dependency-Track** for continuous CRA vulnerability monitoring across multiple releases and products.

## Quick Start
```bash
cd dependency-track
echo "DTRACK_DB_PASSWORD=$(openssl rand -hex 24)" > .env
docker compose up -d
```
- UI: `http://127.0.0.1:8080` (default login `admin` / `admin` — change immediately on first login!)
- API: `http://127.0.0.1:8081`

## Connect to GitHub Actions
1. Create an Automation Team & API key in Dependency-Track (`BOM_UPLOAD`, `PROJECT_CREATION_UPLOAD`).
2. Add GitHub Repository Variables & Secrets:
   - Variable: `DTRACK_ENABLED=true`
   - Secret: `DTRACK_URL=https://dtrack.your-company.example`
   - Secret: `DTRACK_API_KEY=<your-api-key>`
3. Every run of `.github/workflows/cra-sbom-gate.yml` now uploads your BSI TR-03183-2 CycloneDX 1.6 SBOM automatically.
