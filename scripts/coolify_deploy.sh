#!/usr/bin/env bash
# Health-gated Coolify deploy with automatic rollback.
#
# 1. Remember the commit currently running.  2. Pin the app to DEPLOY_SHA and deploy it.
# 3. Wait for the deployment to finish and the app to report running:healthy.
# 4. Otherwise pin back to the previous commit and redeploy it (Coolify reuses that commit's image),
#    then exit non-zero so CI shows the failure.
#
# Env: COOLIFY_DEPLOY_URL (…/api/v1/deploy), COOLIFY_APP_UUID, COOLIFY_API_TOKEN, DEPLOY_SHA.
# Optional: DEPLOY_TIMEOUT_SEC (default 2400), HEALTH_TIMEOUT_SEC (default 300), POLL_SEC (default 10).
set -euo pipefail
: "${COOLIFY_DEPLOY_URL:?}" "${COOLIFY_APP_UUID:?}" "${COOLIFY_API_TOKEN:?}" "${DEPLOY_SHA:?}"
API=${COOLIFY_DEPLOY_URL%/deploy}
UUID=$COOLIFY_APP_UUID
DEPLOY_TIMEOUT=${DEPLOY_TIMEOUT_SEC:-2400}
HEALTH_TIMEOUT=${HEALTH_TIMEOUT_SEC:-300}
POLL=${POLL_SEC:-10}

api() { # method path [json-body]
  if [ $# -ge 3 ]; then
    curl -fsS -X "$1" -H "Authorization: Bearer $COOLIFY_API_TOKEN" -H 'Content-Type: application/json' \
      --data-binary "$3" "$API$2"
  else
    curl -fsS -X "$1" -H "Authorization: Bearer $COOLIFY_API_TOKEN" "$API$2"
  fi
}
json() { python3 -c "import json,sys; d=json.load(sys.stdin); print($1)"; }

current_commit() {
  local sha
  sha=$(api GET "/applications/$UUID" | json 'd.get("git_commit_sha") or ""')
  if [ -z "$sha" ] || [ "$sha" = HEAD ]; then
    sha=$(api GET "/deployments/applications/$UUID?skip=0&take=20" | json '
next((x.get("commit") for x in (d if isinstance(d, list) else d.get("deployments", []))
      if x.get("status") == "finished" and x.get("commit")), "")')
  fi
  echo "$sha"
}

deploy_and_wait() { # sha -> 0 when finished, 1 when failed or timed out
  api PATCH "/applications/$UUID" "{\"git_commit_sha\": \"$1\"}" >/dev/null
  local dep status waited=0
  # Coolify 4.7 made /deploy POST-only (GET answers 405).
  dep=$(api POST "/deploy?uuid=$UUID&force=false" | json '(d.get("deployments") or [{}])[0].get("deployment_uuid", "")')
  [ -n "$dep" ] || { echo "Coolify returned no deployment id"; return 1; }
  echo "deployment $dep started for ${1:0:7}"
  while [ "$waited" -lt "$DEPLOY_TIMEOUT" ]; do
    status=$(api GET "/deployments/$dep" | json 'd.get("status", "")')
    case "$status" in
      finished) return 0 ;;
      failed|cancelled|cancelled-by-user) echo "deployment $dep $status"; return 1 ;;
    esac
    sleep "$POLL"; waited=$((waited + POLL))
  done
  echo "deployment $dep timed out after ${DEPLOY_TIMEOUT}s"; return 1
}

wait_healthy() { # 0 when running:healthy within HEALTH_TIMEOUT
  local status waited=0
  while [ "$waited" -lt "$HEALTH_TIMEOUT" ]; do
    status=$(api GET "/applications/$UUID" | json 'd.get("status", "")')
    [ "$status" = "running:healthy" ] && return 0
    sleep "$POLL"; waited=$((waited + POLL))
  done
  echo "app status '$status' after ${HEALTH_TIMEOUT}s"; return 1
}

PREV=$(current_commit)
echo "running commit: ${PREV:-unknown}; deploying ${DEPLOY_SHA}"

if deploy_and_wait "$DEPLOY_SHA" && wait_healthy; then
  echo "deploy of ${DEPLOY_SHA:0:7} is live and healthy"
  exit 0
fi

echo "::error::deploy of ${DEPLOY_SHA:0:7} failed or is unhealthy"
if [ -z "$PREV" ] || [ "$PREV" = "$DEPLOY_SHA" ]; then
  echo "::error::no previous commit to roll back to"; exit 1
fi
echo "rolling back to ${PREV:0:7}"
if deploy_and_wait "$PREV" && wait_healthy; then
  echo "::error::rolled back to ${PREV:0:7}; ${DEPLOY_SHA:0:7} needs a fix"
else
  echo "::error::rollback to ${PREV:0:7} did not become healthy either; manual action required"
fi
exit 1
