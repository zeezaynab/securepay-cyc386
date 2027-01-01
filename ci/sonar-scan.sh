#!/usr/bin/env bash
# Starts a throw-away SonarQube server, scans the repo, waits for the quality gate.
# Needs only Docker: no account and no stored token. Used by CI and by "p3.sh sonar".
# KEEP=1 leaves the server running so you can open http://localhost:9000
set -euo pipefail
cd "$(dirname "$0")/.."
NET=securepay-sonar; SRV=securepay-sonarqube; URL=http://localhost:9000
mkdir -p .p3 reports/p3; chmod 700 .p3
PW_FILE=.p3/sonar-password

docker network inspect $NET >/dev/null 2>&1 || docker network create $NET >/dev/null
if ! docker ps --format '{{.Names}}' | grep -qx $SRV; then
  docker rm -f $SRV >/dev/null 2>&1 || true; rm -f $PW_FILE
  docker run -d --name $SRV --network $NET -p 127.0.0.1:9000:9000 \
    -e SONAR_ES_BOOTSTRAP_CHECKS_DISABLE=true sonarqube:community >/dev/null
fi
echo "waiting for SonarQube (2-3 minutes the first time)"
for i in $(seq 90); do
  curl -fs $URL/api/system/status 2>/dev/null | grep -q '"UP"' && break
  [ "$i" -lt 90 ] || { docker logs --tail 30 $SRV; echo "SonarQube did not start"; exit 1; }
  sleep 4
done
if [ ! -s $PW_FILE ]; then   # replace the default admin password
  (umask 077; python3 -c 'import secrets;print("Aa1!"+secrets.token_urlsafe(18))' > $PW_FILE)
  curl -fsS -u admin:admin -X POST $URL/api/users/change_password \
    --data-urlencode login=admin --data-urlencode previousPassword=admin --data-urlencode "password=$(cat $PW_FILE)"
fi
PW=$(cat $PW_FILE)
TOKEN=$(curl -fsS -u "admin:$PW" -X POST $URL/api/user_tokens/generate -d type=GLOBAL_ANALYSIS_TOKEN -d "name=scan-$(date +%s)" \
  | python3 -c 'import sys,json;print(json.load(sys.stdin)["token"])')

rc=0
docker run --rm --network $NET -u "$(id -u):$(id -g)" -v "$PWD:/usr/src" -e SONAR_USER_HOME=/tmp/.sonar -e SCANNER_WORKDIR_PATH=/tmp/sonar-work \
  -e SONAR_HOST_URL=http://$SRV:9000 -e SONAR_TOKEN="$TOKEN" sonarsource/sonar-scanner-cli:11 || rc=$?

if ! curl -fs -u "admin:$PW" "$URL/api/components/show?component=securepay" >/dev/null; then
  echo "The scan itself failed, see the scanner log above."; exit 1
fi
curl -fsS -u "admin:$PW" "$URL/api/measures/component?component=securepay&metricKeys=bugs,vulnerabilities,security_hotspots,code_smells,ncloc,duplicated_lines_density" \
  -o reports/p3/sonarqube-measures.json
curl -fsS -u "admin:$PW" "$URL/api/issues/search?components=securepay&ps=500" -o reports/p3/sonarqube-issues.json
python3 - <<'PY'
import json
m = {x["metric"]: x.get("value", "0") for x in json.load(open("reports/p3/sonarqube-measures.json"))["component"]["measures"]}
print("\nSonarQube result"); [print(f"  {k:26} {m[k]}") for k in sorted(m)]
PY
[ $rc -eq 0 ] && echo "Quality gate: PASSED" || echo "Quality gate: FAILED (or the scan failed)"
if [ "${KEEP:-0}" = 1 ]; then
  echo "Open $URL/dashboard?id=securepay   user: admin   password: $PW"
else
  docker rm -f $SRV >/dev/null; docker network rm $NET >/dev/null
fi
exit $rc
