#!/usr/bin/env bash
# SecurePay - Person 3 (DevSecOps). One command per stage, in this order:
#
#   ./scripts/p3.sh tools      install kubectl, kind, helm, terraform
#   ./scripts/p3.sh cluster    create the cluster, build and load the app images
#   ./scripts/p3.sh iac        Vault + Terraform (namespaces, secrets, TLS certificates)
#   ./scripts/p3.sh policy     Kyverno + the SecurePay policies
#   ./scripts/p3.sh deploy     Helm deployment of the app
#   ./scripts/p3.sh test-app | test-policy | test-network | test-rbac | test-tls | test-vault
#   ./scripts/p3.sh monitor    Prometheus + Grafana + Loki + Alloy
#   ./scripts/p3.sh attack     sends attack traffic so the dashboard has data
#   ./scripts/p3.sh ui         opens Grafana, Prometheus, Vault on localhost (Ctrl+C stops)
#   ./scripts/p3.sh sonar      SonarQube scan on this machine (http://localhost:9000)
#   ./scripts/p3.sh status     all pods        ./scripts/p3.sh down    delete everything
#
# The output of every stage is also saved in reports/p3/.
set -euo pipefail
cd "$(dirname "$0")/.."

CLUSTER=securepay
export KUBE_CONTEXT="${KUBE_CONTEXT:-kind-$CLUSTER}"
NS=securepay
STATE=.p3                     # local only, gitignored
OUT=reports/p3
VAULT_CHART="${VAULT_CHART:-hashicorp/vault}"
KYVERNO_CHART="${KYVERNO_CHART:-kyverno/kyverno}"
mkdir -p "$STATE" "$OUT"; chmod 700 "$STATE"

k()     { kubectl --context "$KUBE_CONTEXT" "$@"; }
h()     { helm --kube-context "$KUBE_CONTEXT" "$@"; }
title() { printf '\n\033[1;36m=== %s ===\033[0m\n' "$*"; }
cmdline() { local c="$*"; case "$1" in k) c="kubectl ${*:2}";; h) c="helm ${*:2}";; esac; printf '\033[1;33m$ %s\033[0m\n' "$c"; }
show()  { cmdline "$@"; "$@"; }
pass()  { printf '\033[1;32mPASS\033[0m  %s\n' "$*"; }
fail()  { printf '\033[1;31mFAIL\033[0m  %s\n' "$*"; FAILED=1; }
die()   { printf '\033[1;31mERROR:\033[0m %s\n' "$*" >&2; exit 1; }
need()  { command -v "$1" >/dev/null || die "$1 is not installed. Run: ./scripts/p3.sh tools"; }
FAILED=0

PF_PIDS=()
stop_forwards() { for p in "${PF_PIDS[@]:-}"; do [ -n "$p" ] && kill "$p" 2>/dev/null || true; done; PF_PIDS=(); }
trap stop_forwards EXIT
port_busy() { python3 -c "import socket,sys; s=socket.socket(); s.settimeout(1); sys.exit(0 if s.connect_ex(('127.0.0.1',$1))==0 else 1)"; }
forward() {   # namespace target local remote
  if port_busy "$3"; then
    die "Port $3 is already in use. Stop docker compose (docker compose down) or the other './scripts/p3.sh ui' window first."
  fi
  # kubectl drops a port-forward after one broken connection, so restart it when that happens
  ( trap 'kill $pf 2>/dev/null; exit 0' TERM
    while :; do kubectl --context "$KUBE_CONTEXT" -n "$1" port-forward "$2" "$3:$4" >/dev/null 2>&1 & pf=$!; wait $pf || true; sleep 1; done ) &
  PF_PIDS+=($!)
  for _ in $(seq 1 30); do port_busy "$3" && return 0; sleep 1; done
  die "port-forward to $2 did not start"
}

# ---------------------------------------------------------------- tools
cmd_tools() {
  title "Installing kubectl, kind, helm, terraform"
  local arch tmp; case "$(uname -m)" in x86_64) arch=amd64;; aarch64|arm64) arch=arm64;; *) die "unsupported CPU";; esac
  [ "$(uname -s)" = Linux ] || die "Run this inside WSL or Linux."
  for t in curl unzip python3; do command -v $t >/dev/null || { sudo apt-get update -qq; sudo apt-get install -y -qq curl unzip python3; break; }; done
  tmp=$(mktemp -d)
  get() {  # name url sha256
    curl -fsSL --retry 3 -o "$tmp/$1" "$2"
    echo "$3  $tmp/$1" | sha256sum -c --quiet || die "checksum mismatch for $1"
  }
  local K=v1.33.4 KI=v0.30.0 H=v3.19.0 T=1.13.4
  command -v kubectl >/dev/null || { get kubectl "https://dl.k8s.io/release/$K/bin/linux/$arch/kubectl" "$(curl -fsSL https://dl.k8s.io/release/$K/bin/linux/$arch/kubectl.sha256)"
    sudo install -m 0755 "$tmp/kubectl" /usr/local/bin/kubectl; }
  command -v kind >/dev/null || { get kind "https://github.com/kubernetes-sigs/kind/releases/download/$KI/kind-linux-$arch" "$(curl -fsSL https://github.com/kubernetes-sigs/kind/releases/download/$KI/kind-linux-$arch.sha256sum | cut -d' ' -f1)"
    sudo install -m 0755 "$tmp/kind" /usr/local/bin/kind; }
  command -v helm >/dev/null || { get helm.tgz "https://get.helm.sh/helm-$H-linux-$arch.tar.gz" "$(curl -fsSL https://get.helm.sh/helm-$H-linux-$arch.tar.gz.sha256sum | cut -d' ' -f1)"
    tar xzf "$tmp/helm.tgz" -C "$tmp"; sudo install -m 0755 "$tmp/linux-$arch/helm" /usr/local/bin/helm; }
  command -v terraform >/dev/null || { get tf.zip "https://releases.hashicorp.com/terraform/$T/terraform_${T}_linux_$arch.zip" "$(curl -fsSL https://releases.hashicorp.com/terraform/$T/terraform_${T}_SHA256SUMS | grep "linux_$arch.zip" | cut -d' ' -f1)"
    unzip -oq "$tmp/tf.zip" -d "$tmp"; sudo install -m 0755 "$tmp/terraform" /usr/local/bin/terraform; }
  rm -rf "$tmp"
  show docker --version; show kubectl version --client; show kind version; show helm version --short; show terraform version
}

# ---------------------------------------------------------------- cluster
cmd_cluster() {
  need kind; need kubectl
  docker info >/dev/null 2>&1 || die "Docker is not running. Start Docker Desktop (with WSL integration on)."
  title "Kubernetes cluster (kind)"
  kind get clusters 2>/dev/null | grep -qx $CLUSTER || show kind create cluster --config k8s/kind-config.yaml --wait 180s
  title "Hardened images"
  local arch; arch=$(docker version -f '{{.Server.Arch}}')
  for s in transfer-service audit-consumer; do
    show docker build -q --platform "linux/$arch" --provenance=false -t "securepay/$s:1.0.0" -f "docker/$s.Dockerfile" .
    show kind load docker-image "securepay/$s:1.0.0" --name $CLUSTER
  done
  title "Cluster is up"
  show k get nodes -o wide
}

# ---------------------------------------------------------------- iac
cmd_iac() {
  need helm; need terraform
  title "HashiCorp Vault"
  if [ ! -s $STATE/vault-token ]; then
    (umask 077; python3 -c 'import secrets;print(secrets.token_hex(16))' > $STATE/vault-token
     printf 'server:\n  dev:\n    devRootToken: "%s"\n' "$(cat $STATE/vault-token)" > $STATE/vault-token.yaml)
  fi
  [ "$VAULT_CHART" != hashicorp/vault ] || helm repo add hashicorp https://helm.releases.hashicorp.com --force-update >/dev/null
  h upgrade --install vault "$VAULT_CHART" --version 0.31.0 -n vault --create-namespace \
    -f iac/vault-values.yaml -f $STATE/vault-token.yaml --wait --timeout 5m >/dev/null
  k -n vault wait pod/vault-0 --for=condition=Ready --timeout=180s
  forward vault svc/vault 8200 8200

  title "Terraform"
  export TF_VAR_vault_token TF_VAR_kube_context="$KUBE_CONTEXT" TF_IN_AUTOMATION=1
  TF_VAR_vault_token="$(cat $STATE/vault-token)"
  [ -z "${KUBECONFIG:-}" ] || export TF_VAR_kubeconfig="$KUBECONFIG"
  show terraform -chdir=iac init -input=false
  show terraform -chdir=iac validate
  show terraform -chdir=iac plan -input=false -out=tfplan
  show terraform -chdir=iac apply -input=false tfplan
  rm -f iac/tfplan
  title "What Terraform created"
  show k get namespace securepay monitoring --show-labels
  show k -n $NS get secrets,configmaps
}

# ---------------------------------------------------------------- policy
cmd_policy() {
  need helm
  title "Kyverno (Policy-as-Code)"
  [ "$KYVERNO_CHART" != kyverno/kyverno ] || helm repo add kyverno https://kyverno.github.io/kyverno/ --force-update >/dev/null
  h upgrade --install kyverno "$KYVERNO_CHART" --version 3.5.2 -n kyverno --create-namespace --wait --timeout 8m >/dev/null
  show k -n kyverno get pods
  show k apply -f k8s/policies/
  k wait clusterpolicy --all --for=condition=Ready --timeout=120s >/dev/null
  show k get clusterpolicy
}

# ---------------------------------------------------------------- deploy
cmd_deploy() {
  need helm
  k get ns $NS >/dev/null 2>&1 || die "Run './scripts/p3.sh iac' first."
  title "Helm deployment (first time takes a few minutes: images are downloaded)"
  show helm lint k8s/charts/securepay
  show h upgrade --install securepay k8s/charts/securepay -n $NS \
    --set-file keycloak.realm=docker/keycloak/securepay-realm.json --wait --timeout ${HELM_TIMEOUT:-15m} ${HELM_EXTRA:-} \
    || { k -n $NS get pods; k -n $NS get events --sort-by=.lastTimestamp | tail -15; die "Deployment did not become ready. See the events above."; }
  title "Running workloads"
  show h list -n $NS
  show k -n $NS get pods,svc
  show k -n $NS get networkpolicy
}

# ---------------------------------------------------------------- tests
cmd_test_policy() {
  title "1. Pod Security Standard 'restricted' must reject a privileged pod"
  reject "privileged pod" "PodSecurity" k apply -f k8s/tests/bad-privileged.yaml
  title "2. Kyverno must reject ':latest', missing limits and unknown images"
  reject "nginx:latest without limits" "disallow-latest-tag" k apply -f k8s/tests/bad-latest.yaml
  title "3. Kyverno must reject the vulnerable receipt-renderer"
  reject "RENDERER_MODE=vuln" "block-vulnerable-renderer" k -n $NS set env deployment/transfer-service RENDERER_MODE=vuln
  title "4. A compliant pod is accepted"
  if k apply --dry-run=server -f k8s/tests/netpol-probe.yaml; then pass "compliant pod accepted"; else fail "compliant pod was rejected"; fi
}
reject() {  # label expected-text command...
  local label=$1 want=$2 out rc=0; shift 2
  cmdline "$@"
  out=$("$@" 2>&1) || rc=$?
  echo "$out"
  if [ $rc -ne 0 ] && grep -q "$want" <<<"$out"; then pass "rejected: $label"; else fail "NOT rejected as expected: $label"; fi
}

cmd_test_network() {
  title "An intruder pod (not part of the app) tries to reach the data stores"
  k delete pod intruder -n $NS --ignore-not-found --wait >/dev/null
  show k apply -f k8s/tests/netpol-probe.yaml
  k -n $NS wait pod/intruder --for=condition=Ready --timeout=120s >/dev/null
  sleep 5
  local t ip port
  ip=$(k -n kube-system get svc kube-dns -o jsonpath='{.spec.clusterIP}')
  if k -n $NS exec intruder -- nc -z -w 3 "$ip" 53 >/dev/null 2>&1; then pass "probe works: intruder -> DNS allowed"; else fail "the probe itself does not work, results below mean nothing"; fi
  for t in postgres:5432 redis:6379 kafka:9092 keycloak:8080 transfer-service:8000; do
    port=${t#*:}; ip=$(k -n $NS get svc "${t%:*}" -o jsonpath='{.spec.clusterIP}')
    if k -n $NS exec intruder -- nc -z -w 3 "$ip" "$port" >/dev/null 2>&1; then fail "intruder REACHED $t"; else pass "intruder -> $t blocked"; fi
  done
  title "Control: the transfer-service, which has a policy, still connects"
  k -n $NS exec -i deploy/transfer-service -c transfer-service -- python - <<'PY' || FAILED=1
import socket, sys
bad = 0
for host, port in (("postgres", 5432), ("redis", 6379), ("kafka", 9092), ("keycloak", 8080)):
    try:
        socket.create_connection((host, port), 3).close(); print(f"PASS  transfer-service -> {host}:{port} allowed")
    except OSError as e:
        bad = 1; print(f"FAIL  transfer-service -> {host}:{port} {e}")
try:
    socket.create_connection(("1.1.1.1", 443), 3).close(); bad = 1; print("FAIL  transfer-service reached the internet")
except OSError:
    print("PASS  transfer-service -> internet blocked (no data exfiltration)")
sys.exit(bad)
PY
  k delete pod intruder -n $NS --wait=false >/dev/null
}

cmd_test_rbac() {
  title "RBAC: the Blue Team account may look, but not touch"
  local who=system:serviceaccount:$NS:blue-team want got line
  for line in "yes get pods" "yes get pods/log" "no get secrets" "no delete pods" "no create deployments.apps" "no create pods/exec"; do
    want=${line%% *}; got=$(k auth can-i ${line#* } -n $NS --as="$who" 2>/dev/null || true)
    if [ "$got" = "$want" ]; then pass "blue-team ${line#* } -> $got"; else fail "blue-team ${line#* } -> $got (expected $want)"; fi
  done
  title "Container hardening as seen from inside the pod"
  show k -n $NS exec deploy/transfer-service -c transfer-service -- id
  if k -n $NS exec deploy/transfer-service -c transfer-service -- python -c "open('/srv/x','w')" >/dev/null 2>&1; then fail "root filesystem is writable"; else pass "root filesystem is read-only"; fi
  if k -n $NS exec deploy/transfer-service -c transfer-service -- ls /var/run/secrets/kubernetes.io >/dev/null 2>&1; then fail "API token is mounted"; else pass "no Kubernetes API token in the pod"; fi
  k -n $NS exec deploy/transfer-service -c transfer-service -- grep -E 'CapEff|NoNewPrivs|Seccomp:' /proc/1/status
}

cmd_test_tls() {
  title "TLS from the transfer-service to every data store, checked against our CA"
  k -n $NS exec -i deploy/transfer-service -c transfer-service -- python - <<'PY' || FAILED=1
import os, socket, ssl, sys
bad = 0
ctx = ssl.create_default_context(cafile="/certs/ca.crt")
for host, port in (("redis", 6379), ("kafka", 9092)):
    try:
        with ctx.wrap_socket(socket.create_connection((host, port), 5), server_hostname=host) as s:
            v = s.version(); ok = v == "TLSv1.3"; bad |= not ok
            print(f"{'PASS' if ok else 'FAIL'}  {host:9} {v}  {s.cipher()[0]}  certificate verified")
    except Exception as e:
        bad = 1; print(f"FAIL  {host:9} {e}")
import psycopg
url = os.environ["DATABASE_URL"].replace("+psycopg", "")
try:
    with psycopg.connect(url, connect_timeout=5) as c:
        v, cipher = c.execute("select version, cipher from pg_stat_ssl where pid = pg_backend_pid()").fetchone()
        ok = v == "TLSv1.3"; bad |= not ok
        print(f"{'PASS' if ok else 'FAIL'}  {'postgres':9} {v}  {cipher}  certificate verified")
except Exception as e:
    bad = 1; print(f"FAIL  postgres  {e}")
import redis
try:
    redis.Redis(host="redis", port=6379, socket_timeout=3).ping(); bad = 1; print("FAIL  redis accepted plaintext")
except Exception as e:
    print(f"PASS  redis     plaintext refused ({type(e).__name__})")
sys.exit(bad)
PY
}

vault_sh() { { cat $STATE/vault-token; cat; } | k -n vault exec -i vault-0 -- sh -c 'read -r VAULT_TOKEN; export VAULT_TOKEN VAULT_ADDR=http://127.0.0.1:8200; sh -s'; }
cmd_test_vault() {
  title "1. Static secrets live in Vault (values hidden)"
  echo 'vault secrets list; vault kv metadata get securepay/app' | vault_sh
  title "2. Dynamic secret: Vault creates a database user that expires in 1 hour"
  local creds user pass
  creds=$(echo 'vault read -format=json database/creds/securepay-readonly' | vault_sh)
  user=$(python3 -c 'import sys,json;d=json.load(sys.stdin);print(d["data"]["username"])' <<<"$creds")
  pass=$(python3 -c 'import sys,json;d=json.load(sys.stdin);print(d["data"]["password"])' <<<"$creds")
  python3 -c 'import sys,json;d=json.load(sys.stdin);print("lease_id      ",d["lease_id"]);print("lease_duration",d["lease_duration"],"seconds");print("username      ",d["data"]["username"]);print("password       ********")' <<<"$creds"
  psql_as() { printf '%s\n' "$pass" | k -n $NS exec -i postgres-0 -- sh -c 'read -r PGPASSWORD; export PGPASSWORD; exec psql "host=localhost dbname=securepay user=$1 sslmode=require" -c "$2"' _ "$user" "$1" 2>&1; }
  if psql_as 'select count(*) as transfers from transfers'; then pass "the temporary user can read"; else fail "the temporary user cannot read"; fi
  local out; if out=$(psql_as 'delete from transfers'); then fail "the temporary user could delete"; else echo "$out"; pass "the temporary user cannot change data"; fi
  title "3. Revoke it: the user is gone"
  echo 'vault lease revoke -sync -prefix database/creds/securepay-readonly' | vault_sh
  if out=$(psql_as 'select 1'); then fail "user still works after revoke"; else pass "login refused after revoke"; fi
  title "4. AES-256-GCM encryption with key rotation (transit engine)"
  vault_sh <<'SH'
C=$(vault write -field=ciphertext transit/encrypt/securepay plaintext=$(echo -n "account 1234" | base64))
echo "before rotation: $C"
vault write -f transit/keys/securepay/rotate >/dev/null
N=$(vault write -field=ciphertext transit/rewrap/securepay ciphertext="$C")
echo "after rotation:  $N"
echo "decrypted:       $(vault write -field=plaintext transit/decrypt/securepay ciphertext="$N" | base64 -d)"
vault read transit/keys/securepay | grep -E "type|latest_version|auto_rotate"
SH
}

password_of() { python3 -c 'import json,sys;print(next(u["credentials"][0]["value"] for u in json.load(open("docker/keycloak/securepay-realm.json"))["users"] if u["username"]==sys.argv[1]))' "$1"; }
token_of() {
  curl -fsS -X POST http://localhost:8080/realms/securepay/protocol/openid-connect/token \
    --data-urlencode grant_type=password --data-urlencode client_id=securepay-web --data-urlencode "username=$1" \
    --data-urlencode "password=$(password_of "$1")" --data-urlencode scope=openid | python3 -c 'import sys,json;print(json.load(sys.stdin)["access_token"])'
}
API=http://localhost:8000
call() { local tok=$1; shift; curl -sS -H "Authorization: Bearer $tok" "$@"; }
code() { curl -sS -o /dev/null -w '%{http_code}' "$@"; }
uuid() { python3 -c 'import uuid;print(uuid.uuid4())'; }
app_forwards() { forward $NS svc/keycloak 8080 8080; forward $NS svc/transfer-service 8000 8000; }
expect() { if [ "$2" = "$3" ]; then pass "$1 -> $2"; else fail "$1 -> $2 (expected $3)"; fi; }

cmd_test_app() {
  title "End-to-end test on Kubernetes"
  app_forwards
  local A B bob body
  A=$(token_of alice); B=$(token_of bob); pass "alice and bob logged in through Keycloak"
  call "$A" $API/api/v1/accounts/me; echo
  bob=$(call "$B" $API/api/v1/accounts/me | python3 -c 'import sys,json;print(json.load(sys.stdin)["id"])')
  body="{\"to_account_id\":\"$bob\",\"amount\":\"25.00\",\"memo\":\"kubernetes test\"}"
  call "$A" -X POST $API/api/v1/transfers -H 'Content-Type: application/json' -H "Idempotency-Key: $(uuid)" -d "$body"; echo
  expect "transfer" "$(code -H "Authorization: Bearer $A" -X POST $API/api/v1/transfers -H 'Content-Type: application/json' -H "Idempotency-Key: $(uuid)" -d "$body")" 201
  expect "alice on admin endpoint" "$(code -H "Authorization: Bearer $A" $API/api/v1/admin/transfers)" 403
  expect "request without a token" "$(code $API/api/v1/accounts/me)" 401
  expect "API docs in the cluster" "$(code $API/docs)" 404
  title "The transfer went through Kafka (TLS) to the audit-consumer"
  sleep 4; local log; log=$(k -n $NS logs deploy/audit-consumer -c audit-consumer --tail 3)
  echo "$log"
  if grep -q audit_transfer <<<"$log"; then pass "audit event received"; else fail "no audit event"; fi
}

cmd_attack() {
  title "Attack traffic (Red Team) against the cluster"
  app_forwards
  local A B X bob tid none i
  A=$(token_of alice); B=$(token_of bob); X=$(token_of auditor)
  bob=$(call "$B" $API/api/v1/accounts/me | python3 -c 'import sys,json;print(json.load(sys.stdin)["id"])')
  none=$(python3 -c 'import base64,json;e=lambda d:base64.urlsafe_b64encode(json.dumps(d).encode()).rstrip(b"=").decode();print(e({"alg":"none","typ":"JWT"})+"."+e({"sub":"x","realm_access":{"roles":["admin"]}})+".")')
  for i in $(seq 15); do code $API/api/v1/accounts/me >/dev/null; done;                                   echo "15x no token           -> auth_failure"
  for i in $(seq 5);  do code -H "Authorization: Bearer $none" $API/api/v1/admin/transfers >/dev/null; done; echo " 5x forged alg=none     -> auth_failure (disallowed_alg)"
  for i in $(seq 5);  do code -H "Authorization: Bearer $A" $API/api/v1/admin/transfers >/dev/null; done;    echo " 5x user on admin API    -> authz_denied"
  tid=$(call "$A" -X POST $API/api/v1/transfers -H 'Content-Type: application/json' -H "Idempotency-Key: $(uuid)" -d "{\"to_account_id\":\"$bob\",\"amount\":\"1.00\",\"memo\":\"x\"}" | python3 -c 'import sys,json;print(json.load(sys.stdin).get("id",""))')
  [ -z "$tid" ] || for i in $(seq 5); do code -H "Authorization: Bearer $X" $API/api/v1/transfers/$tid >/dev/null; done; echo " 5x someone else's data  -> bola_attempt"
  for i in $(seq 8);  do code -H "Authorization: Bearer $A" -X POST $API/api/v1/transfers -H 'Content-Type: application/json' -H "Idempotency-Key: $(uuid)" -d '{"to_account_id":"1 OR 1=1","amount":"-5","admin":true}' >/dev/null; done; echo " 8x SQL injection/fuzz   -> input_validation_failed"
  for i in $(seq 3);  do code -H "Authorization: Bearer $A" -X POST $API/api/v1/receipts -H 'Content-Type: application/json' -d "{\"memo\":\"$(printf 'A%.0s' $(seq 400))\"}" >/dev/null; done; echo " 3x buffer overflow      -> renderer_input_rejected (hardened build)"
  for i in $(seq 14); do code -H "Authorization: Bearer $A" -X POST $API/api/v1/transfers -H 'Content-Type: application/json' -H "Idempotency-Key: $(uuid)" -d "{\"to_account_id\":\"$bob\",\"amount\":\"0.01\",\"memo\":\"flood\"}" >/dev/null; done; echo "14x transfer flood       -> rate_limited"
  title "Security events written by the app"
  k -n $NS logs deploy/transfer-service -c transfer-service --since=3m | python3 -c '
import sys,json,collections
c=collections.Counter()
for l in sys.stdin:
    try: e=json.loads(l)
    except ValueError: continue
    if e.get("level")!="INFO": c[e["event"]]+=1
for k,v in c.most_common(): print(f"{v:5}  {k}")'
  echo "Wait one minute, then open Grafana: ./scripts/p3.sh ui"
}

# ---------------------------------------------------------------- monitoring
cmd_monitor() {
  title "Prometheus, Grafana, Loki, Alloy"
  k get ns monitoring >/dev/null 2>&1 || die "Run './scripts/p3.sh iac' first."
  show k apply -k monitor
  for d in prometheus loki alloy kube-state-metrics grafana; do k -n monitoring rollout status deploy/$d --timeout=8m; done
  show k -n monitoring get pods
}

cmd_ui() {
  title "Dashboards (leave this window open, Ctrl+C to stop)"
  forward monitoring svc/grafana 3000 3000; forward monitoring svc/prometheus 9090 9090; forward vault svc/vault 8200 8200
  echo "Grafana     http://localhost:3000   user: admin   password: $(k -n monitoring get secret grafana-admin -o jsonpath='{.data.GF_SECURITY_ADMIN_PASSWORD}' | base64 -d)"
  echo "Prometheus  http://localhost:9090/alerts   and   http://localhost:9090/targets"
  echo "Vault       http://localhost:8200   token: $(cat $STATE/vault-token)"
  echo; echo "Crop passwords and tokens out of your screenshots."
  wait
}

cmd_sonar()  { title "SonarQube (SAST)"; KEEP=1 bash ci/sonar-scan.sh; }
cmd_status() { show k get pods -A; }
cmd_down()   { title "Deleting the cluster"; kind delete cluster --name $CLUSTER; rm -rf $STATE iac/terraform.tfstate iac/terraform.tfstate.backup; docker rm -f securepay-sonarqube >/dev/null 2>&1 || true; docker network rm securepay-sonar >/dev/null 2>&1 || true; }

# ---------------------------------------------------------------- main
case "${1:-}" in
  tools|cluster|iac|policy|deploy|test-policy|test-network|test-rbac|test-tls|test-vault|test-app|attack|monitor|sonar|status)
    log="$OUT/$1.txt"; fn="cmd_${1//-/_}"
    exec > >(tee >(sed 's/\x1b\[[0-9;]*m//g' > "$log")) 2>&1
    $fn
    stop_forwards
    if [ "$FAILED" -ne 0 ]; then printf '\n\033[1;31mSome checks failed, see above.\033[0m\n'; exit 1; fi
    printf '\n\033[1;32mDone: %s\033[0m  (output saved in %s)\n' "$1" "$log";;
  ui|down) "cmd_$1";;
  *) sed -n '2,21p' "$0" | sed 's/^# \{0,1\}//'; exit 1;;
esac
