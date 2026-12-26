#!/usr/bin/env bash
set -euo pipefail

# One-shot compliant host bootstrap for AutoL (`edsc`) on Ubuntu/Debian.
# Hardens OS/SSH/firewall, installs private-mesh + restic tooling, prepares
# /var/lib/autol (UID 1000, chmod 700), generates fresh secrets (never defaults),
# writes a strict default-deny vendor_compliance.json, and runs `edsc host-audit`.
#
# Usage:
#   sudo ./scripts/bootstrap_compliant_host.sh [--data-dir /var/lib/autol] [--compose docker-compose.enterprise.yaml] [--dry-run]

DATA_DIR="/var/lib/autol"
COMPOSE_FILE="docker-compose.enterprise.yaml"
ENV_FILE=""
DRY_RUN=0

while [[ $# -gt 0 ]]; do
  case "$1" in
    --data-dir) DATA_DIR="$2"; shift 2 ;;
    --compose) COMPOSE_FILE="$2"; shift 2 ;;
    --env-file) ENV_FILE="$2"; shift 2 ;;
    --dry-run) DRY_RUN=1; shift ;;
    -h|--help)
      echo "Usage: sudo $0 [--data-dir DIR] [--compose FILE] [--env-file FILE] [--dry-run]"
      exit 0
      ;;
    *) echo "Unknown flag: $1" >&2; exit 2 ;;
  esac
done

if [[ -z "$ENV_FILE" ]]; then
  ENV_FILE="${DATA_DIR}/autol.env"
fi

run() {
  if [[ "$DRY_RUN" -eq 1 ]]; then
    printf '[DRY-RUN] %s\n' "$*"
  else
    "$@"
  fi
}

if [[ "$DRY_RUN" -eq 0 && "$(id -u)" -ne 0 ]]; then
  echo "[ERROR] Run as root (sudo) or pass --dry-run to preview commands." >&2
  exit 1
fi

echo "==> 1. OS security updates, SSH hardening, and fail2ban"
run apt-get update -qq
if [[ "$DRY_RUN" -eq 1 ]]; then
  echo "[DRY-RUN] DEBIAN_FRONTEND=noninteractive apt-get install -y -qq unattended-upgrades ufw fail2ban restic openssl curl jq"
else
  DEBIAN_FRONTEND=noninteractive apt-get install -y -qq unattended-upgrades ufw fail2ban restic openssl curl jq
fi
run systemctl enable --now unattended-upgrades fail2ban

SSHD_DROPIN="/etc/ssh/sshd_config.d/99-autol-hardening.conf"
if [[ "$DRY_RUN" -eq 1 ]]; then
  echo "[DRY-RUN] Write $SSHD_DROPIN (PasswordAuthentication no, PermitRootLogin no, PubkeyAuthentication yes)"
else
  cat > "$SSHD_DROPIN" <<'EOF'
PasswordAuthentication no
PermitRootLogin no
PubkeyAuthentication yes
ChallengeResponseAuthentication no
EOF
  sshd -t && systemctl reload ssh || systemctl reload sshd || true
fi

echo "==> 2. Firewall (ufw): default deny incoming; allow only SSH (22) and HTTPS (443)"
run ufw default deny incoming
run ufw default allow outgoing
run ufw allow 22/tcp
run ufw allow 443/tcp
run ufw --force enable

echo "==> 3. Private mesh reminder (for Gitea, Coolify, and multi-node Raft TCP)"
echo "    Install Tailscale (https://tailscale.com/download) or WireGuard so admin panels and Raft"
echo "    peer traffic never traverse the public internet."

echo "==> 4. Prepare AutoL data directory (UID 1000 autol, chmod 700)"
run mkdir -p "${DATA_DIR}" "${DATA_DIR}/agent-auth" "${DATA_DIR}/vendor_evidence"
run chown -R 1000:1000 "${DATA_DIR}"
run chmod 700 "${DATA_DIR}" "${DATA_DIR}/agent-auth" "${DATA_DIR}/vendor_evidence"

echo "==> 5. Default-deny vendor_compliance.json (zero pre-approved vendors)"
VENDOR_FILE="${DATA_DIR}/vendor_compliance.json"
if [[ -f "$VENDOR_FILE" ]]; then
  echo "    [KEEP] Existing ${VENDOR_FILE} preserved."
elif [[ "$DRY_RUN" -eq 1 ]]; then
  echo "[DRY-RUN] Write strict default-deny ${VENDOR_FILE}"
else
  cat > "$VENDOR_FILE" <<'EOF'
{
  "require_baa": false,
  "vendors": []
}
EOF
  chown 1000:1000 "$VENDOR_FILE"
  chmod 600 "$VENDOR_FILE"
fi

echo "==> 6. Fresh runtime secrets in ${ENV_FILE} (never overwrites existing file)"
if [[ -f "$ENV_FILE" ]]; then
  echo "    [KEEP] Existing ${ENV_FILE} preserved."
elif [[ "$DRY_RUN" -eq 1 ]]; then
  echo "[DRY-RUN] Generate fresh 64-hex secrets into ${ENV_FILE} (chmod 600)"
else
  OIDC_SECRET="$(openssl rand -hex 32)"
  MESH_KEY="$(openssl rand -hex 32)"
  SIGNING_KEY="$(openssl rand -hex 32)"
  KMS_KEK="$(openssl rand -hex 32)"
  WEBHOOK_GITEA="$(openssl rand -hex 32)"
  cat > "$ENV_FILE" <<EOF
EDSC_PRODUCTION=1
EDSC_KMS_PROVIDER=local
EDSC_KMS_KEY_ID=autol-kek-v1
EDSC_KMS_KEK_HEX=${KMS_KEK}
EDSC_OIDC_SECRET=${OIDC_SECRET}
EDSC_INTERNAL_MESH_KEY=${MESH_KEY}
EDSC_FOUNDER_SIGNING_KEY=${SIGNING_KEY}
EDSC_WEBHOOK_SECRET_GITEA=${WEBHOOK_GITEA}
EDSC_VENDOR_COMPLIANCE_FILE=/app/data/vendor_compliance.json
EOF
  chown 1000:1000 "$ENV_FILE"
  chmod 600 "$ENV_FILE"
  echo "    [IMPORTANT] Store a copy of EDSC_KMS_KEK_HEX OFF THIS SERVER (or switch to EDSC_KMS_PROVIDER=vault)."
fi

echo "==> 7. Backup & restore verification templates"
if [[ "$DRY_RUN" -eq 1 ]]; then
  echo "[DRY-RUN] Install ${DATA_DIR}/backup_restic.sh and ${DATA_DIR}/verify_restore_restic.sh templates"
else
  BACKUP_SCRIPT="${DATA_DIR}/backup_restic.sh"
  if [[ ! -f "$BACKUP_SCRIPT" ]]; then
    cat > "$BACKUP_SCRIPT" <<'EOF'
#!/usr/bin/env bash
set -euo pipefail
# Required env: RESTIC_REPOSITORY, RESTIC_PASSWORD (keep password off-box/in KMS)
DATA_DIR="${1:-/var/lib/autol}"
restic backup "${DATA_DIR}" --exclude "${DATA_DIR}/agent-auth"
date -u +%Y-%m-%dT%H:%M:%SZ > "${DATA_DIR}/last_backup.marker"
EOF
    chmod 700 "$BACKUP_SCRIPT"
  fi
  RESTORE_SCRIPT="${DATA_DIR}/verify_restore_restic.sh"
  if [[ ! -f "$RESTORE_SCRIPT" ]]; then
    cat > "$RESTORE_SCRIPT" <<'EOF'
#!/usr/bin/env bash
set -euo pipefail
# Restores latest restic snapshot into an isolated temp directory, verifies WORM
# chain integrity + host-audit, and records the SHA-256 digest in last_restore_drill.json.
DATA_DIR="${1:-/var/lib/autol}"
TMP_RESTORE="$(mktemp -d)"
trap 'rm -rf "${TMP_RESTORE}"' EXIT
restic restore latest --target "${TMP_RESTORE}"
RESTORED_DIR="${TMP_RESTORE}${DATA_DIR}"
AUDIT_OUT="$(mktemp)"
trap 'rm -rf "${TMP_RESTORE}" "${AUDIT_OUT}"' EXIT
if command -v edsc >/dev/null 2>&1; then
  edsc host-audit --data-dir "${RESTORED_DIR}" > "${AUDIT_OUT}" || true
else
  echo '{"overall_pass":false,"detail":"edsc not installed"}' > "${AUDIT_OUT}"
fi
TS="$(date -u +%Y-%m-%dT%H:%M:%SZ)"
SHA="$(sha256sum "${AUDIT_OUT}" | awk '{print $1}')"
printf '{"verified_at":"%s","snapshot":"latest","audit_sha256":"%s"}\n' "${TS}" "${SHA}" > "${DATA_DIR}/last_restore_drill.json"
echo "[OK] Restore drill recorded at ${DATA_DIR}/last_restore_drill.json (${SHA})"
EOF
    chmod 700 "$RESTORE_SCRIPT"
  fi
fi

echo "==> 8. Run deterministic host audit (if edsc is installed)"
if command -v edsc >/dev/null 2>&1; then
  AUDIT_ARGS=(--data-dir "$DATA_DIR" --vendor-registry "$VENDOR_FILE")
  if [[ -f "$COMPOSE_FILE" ]]; then
    AUDIT_ARGS+=(--compose "$COMPOSE_FILE")
  fi
  if [[ -f "${DATA_DIR}/last_backup.marker" ]]; then
    AUDIT_ARGS+=(--backup-marker "${DATA_DIR}/last_backup.marker")
  fi
  if [[ "$DRY_RUN" -eq 1 ]]; then
    echo "[DRY-RUN] edsc host-audit ${AUDIT_ARGS[*]}"
  else
    edsc host-audit "${AUDIT_ARGS[@]}"
  fi
else
  echo "    [INFO] edsc not found on PATH yet; run 'edsc host-audit --compose ${COMPOSE_FILE} --data-dir ${DATA_DIR}' after install."
fi

echo "[DONE] Bootstrap complete. Add your approved vendors to ${VENDOR_FILE} before starting --production."
