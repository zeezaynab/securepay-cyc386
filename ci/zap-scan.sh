#!/usr/bin/env bash
# OWASP ZAP in CI (P3): passive baseline, then an active API scan, both logged in as a test user.
# Needs the compose stack running. Reports go to reports/p3/zap/.
# P2's manual script (docs/pentest/run-zap.sh) passes "Bearer <token>" unquoted. ZAP splits its
# options on spaces, so it stops with its help text. The inner quotes below prevent that.
set -euo pipefail
cd "$(dirname "$0")/.."
OUT="$PWD/reports/p3/zap"
ZAP="${ZAP_IMAGE:-ghcr.io/zaproxy/zaproxy:stable}"
NET="${NET:-securepay_backend}"
TARGET="${TARGET:-http://transfer-service:8000}"
mkdir -p "$OUT"; chmod 777 "$OUT"   # the ZAP container runs as another user

# Leave /auth/logout out: ZAP would call it and cancel its own login
python3 - "$OUT/openapi.json" <<'PY'
import json, sys
d = json.load(open("docs/openapi.json"))
d["paths"] = {p: v for p, v in d["paths"].items() if not p.endswith("/auth/logout")}
json.dump(d, open(sys.argv[1], "w"))
PY

login_opts() {   # fresh token for each scan, they live 5 minutes
  local pw token
  pw=$(python3 -c 'import json;print(next(u["credentials"][0]["value"] for u in json.load(open("docker/keycloak/securepay-realm.json"))["users"] if u["username"]=="alice"))')
  token=$(curl -fsS -X POST http://localhost:8080/realms/securepay/protocol/openid-connect/token \
    --data-urlencode grant_type=password --data-urlencode client_id=securepay-web --data-urlencode username=alice \
    --data-urlencode "password=$pw" --data-urlencode scope=openid | python3 -c 'import sys,json;print(json.load(sys.stdin)["access_token"])')
  [ -z "${GITHUB_ACTIONS:-}" ] || echo "::add-mask::$token" >&2
  local r="-config replacer.full_list(0)"
  echo "$r.description=auth $r.enabled=true $r.matchtype=REQ_HEADER $r.matchstr=Authorization $r.regex=false -config 'replacer.full_list(0).replacement=Bearer $token'"
}
zap() { docker run --rm --network "$NET" -v "$OUT:/zap/wrk:rw" "$ZAP" "$@"; }

echo "== 1/2 baseline (passive) =="
opts=$(login_opts)
zap zap-baseline.py -t "$TARGET" -m 2 -I -r baseline.html -J baseline.json -w baseline.md -z "$opts"
echo "== 2/2 API scan (active, logged in) =="
opts=$(login_opts)
zap zap-api-scan.py -t /zap/wrk/openapi.json -f openapi -O "$TARGET" -I -r api-scan.html -J api-scan.json -w api-scan.md -z "$opts"
