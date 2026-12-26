#!/usr/bin/env bash
# CI Dockerfile check: every local COPY source in Dockerfile.enterprise must exist in the repo.
# A missing source fails the production image build only at deploy time (it once would have:
# skills/ was deleted while the Dockerfile still copied it). This catches it in seconds.
#
# Usage: scripts/ci_dockerfile_check.sh [Dockerfile]
set -euo pipefail
DOCKERFILE=${1:-Dockerfile.enterprise}
ROOT=$(cd "$(dirname "$0")/.." && pwd)
cd "$ROOT"
missing=0
# COPY lines without --from (multi-stage copies read from another image, not the repo).
while read -r line; do
  read -ra parts <<<"$line"
  # parts[0]=COPY, last element is the destination; everything between are sources.
  for ((i = 1; i < ${#parts[@]} - 1; i++)); do
    src=${parts[i]}
    [[ $src == --* ]] && continue
    if ! compgen -G "$src" >/dev/null; then
      echo "::error::$DOCKERFILE copies '$src', which does not exist in the repository"
      missing=1
    fi
  done
done < <(grep -E '^COPY ' "$DOCKERFILE" | grep -v -- '--from=')
[ "$missing" -eq 0 ] && echo "Dockerfile check passed: every COPY source in $DOCKERFILE exists"
exit "$missing"
