#!/usr/bin/env bash
set -euo pipefail

# RFC 9116 & BSI TR-03183-3 OpenPGP Setup & Clearsign Helper
# Customize DOMAIN, PSIRT_NAME, and PSIRT_EMAIL via environment variables before running.

ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
SEC_TXT="$ROOT_DIR/well-known/security.txt"
PGP_ASC="$ROOT_DIR/well-known/pgp-key.asc"
CSAF_META="$ROOT_DIR/well-known/csaf/provider-metadata.json"

DOMAIN="${DOMAIN:-example.com}"
PSIRT_NAME="${PSIRT_NAME:-Your Company PSIRT}"
PSIRT_EMAIL="${PSIRT_EMAIL:-security@${DOMAIN}}"
EXPIRES_ISO="${SECURITY_TXT_EXPIRES:-$(python3 -c 'import datetime; print((datetime.datetime.now(datetime.timezone.utc)+datetime.timedelta(days=360)).strftime("%Y-%m-%dT23:59:59Z"))')}"

if ! command -v gpg >/dev/null 2>&1; then
    echo "Error: gpg (GnuPG) not found. Install gnupg first."
    exit 1
fi

KEY_FPR="${GPG_KEY_ID:-$(gpg --list-secret-keys --with-colons "$PSIRT_EMAIL" 2>/dev/null | awk -F: '$1 == "fpr" {print $10; exit}')}"
if [[ -z "$KEY_FPR" ]]; then
    gpg --quick-generate-key "$PSIRT_NAME <$PSIRT_EMAIL>" ed25519 cert 2y
    KEY_FPR="$(gpg --list-secret-keys --with-colons "$PSIRT_EMAIL" | awk -F: '$1 == "fpr" {print $10; exit}')"
    gpg --quick-add-key "$KEY_FPR" ed25519 sign 2y
    gpg --quick-add-key "$KEY_FPR" cv25519 encr 2y
fi

gpg --armor --export "$KEY_FPR" > "$PGP_ASC"

TMP="$(mktemp)"
cat > "$TMP" << EOF
Contact: mailto:${PSIRT_EMAIL}
Expires: ${EXPIRES_ISO}
Encryption: https://${DOMAIN}/.well-known/pgp-key.asc
Preferred-Languages: de, en
Canonical: https://${DOMAIN}/.well-known/security.txt
Policy: https://${DOMAIN}/security
CSAF: https://${DOMAIN}/.well-known/csaf/provider-metadata.json
EOF

gpg --clearsign --digest-algo SHA512 --local-user "$KEY_FPR" --output "$SEC_TXT" "$TMP"
rm -f "$TMP"
gpg --verify "$SEC_TXT"

python3 - "$CSAF_META" "$KEY_FPR" "$DOMAIN" << 'PY'
import datetime, json, sys
path, fpr, domain = sys.argv[1], sys.argv[2], sys.argv[3]
data = json.load(open(path, "r", encoding="utf-8"))
data["public_openpgp_keys"] = [{"fingerprint": fpr, "url": f"https://{domain}/.well-known/pgp-key.asc"}]
data["last_updated"] = datetime.datetime.now(datetime.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
with open(path, "w", encoding="utf-8") as f:
    json.dump(data, f, indent=2)
    f.write("\n")
PY

echo "Signed $SEC_TXT and exported public key $PGP_ASC (FPR: $KEY_FPR)."
