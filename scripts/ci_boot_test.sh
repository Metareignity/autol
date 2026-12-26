#!/usr/bin/env bash
# CI boot test: run the container's real entrypoint (extracted from Dockerfile.enterprise) against a
# freshly built edsc and require /health to answer. A container that cannot boot must never replace a
# working one (a CRLF in the entrypoint once crash-looped production).
#
# Usage: scripts/ci_boot_test.sh <path-to-edsc-binary> [port]
set -euo pipefail
EDSC_BIN=$(realpath "${1:?path to edsc binary}")
PORT=${2:-18099}
ROOT=$(cd "$(dirname "$0")/.." && pwd)
WORK=$(mktemp -d)
PID=""
trap '[ -n "$PID" ] && kill "$PID" 2>/dev/null; rm -rf "$WORK"' EXIT

# 1. Extract the entrypoint exactly as the image writes it.
awk '/cat <<'"'"'EOF'"'"' > \/usr\/local\/bin\/autol-entrypoint.sh/{f=1; next} f && /^EOF$/{exit} f' \
  "$ROOT/Dockerfile.enterprise" > "$WORK/entrypoint.sh"
[ -s "$WORK/entrypoint.sh" ] || { echo "::error::could not extract entrypoint from Dockerfile.enterprise"; exit 1; }
if grep -q $'\r' "$WORK/entrypoint.sh"; then echo "::error::entrypoint has CRLF line endings"; exit 1; fi
bash -n "$WORK/entrypoint.sh"

# 2. Run it with production settings, redirecting container paths into the work dir.
mkdir -p "$WORK/bin" "$WORK/data" "$WORK/home"
cat > "$WORK/data/vendor_compliance.json" <<'VJSON'
{
  "require_baa": false,
  "vendors": [
    { "tool": "coolify", "tier": "self_hosted" },
    { "tool": "stripe", "tier": "self_hosted" },
    { "tool": "treasury", "tier": "self_hosted" },
    { "tool": "mcp", "tier": "self_hosted" },
    { "tool": "email", "tier": "self_hosted" }
  ]
}
VJSON
ln -s "$EDSC_BIN" "$WORK/bin/edsc"
sed -e "s#/app/data#$WORK/data#g" -e "s#/root/#$WORK/home/#g" "$WORK/entrypoint.sh" > "$WORK/entrypoint.local.sh"
OIDC_TEST_SECRET="$(od -An -tx1 -N32 /dev/urandom | tr -d ' \n')"
KMS_TEST_KEK="$(od -An -tx1 -N32 /dev/urandom | tr -d ' \n')"
env -i PATH="$WORK/bin:/usr/bin:/bin" HOME="$WORK/home" \
  EDSC_PRODUCTION=1 EDSC_OIDC_SECRET="$OIDC_TEST_SECRET" EDSC_PORT="$PORT" EDSC_HOST=127.0.0.1 \
  EDSC_KMS_PROVIDER=local \
  EDSC_KMS_KEK_HEX="$KMS_TEST_KEK" \
  EDSC_VENDOR_COMPLIANCE_FILE="$WORK/data/vendor_compliance.json" \
  EDSC_EDL_FILE="$ROOT/examples/autosaas_micro_1k.edl" EDSC_DATA_DIR="$WORK/data" \
  CODEX_HOME="$WORK/data/agent-auth/codex" CLAUDE_CONFIG_DIR="$WORK/data/agent-auth/claude" \
  EDSC_ENABLE_CLI_AGENTS=0 EDSC_AUTONOMOUS_COMPANY=0 \
  bash "$WORK/entrypoint.local.sh" > "$WORK/boot.log" 2>&1 &
PID=$!

# 3. Require /health within 60 s, and the process must still be alive.
for _ in $(seq 1 60); do
  if ! kill -0 "$PID" 2>/dev/null; then
    echo "::error::daemon exited during boot"; tail -30 "$WORK/boot.log"; exit 1
  fi
  if curl -fsS --max-time 2 "http://127.0.0.1:$PORT/health" >/dev/null 2>&1; then
    echo "boot test passed: entrypoint started edsc and /health answered on :$PORT"
    exit 0
  fi
  sleep 1
done
echo "::error::/health did not answer within 60 s"; tail -30 "$WORK/boot.log"; exit 1
