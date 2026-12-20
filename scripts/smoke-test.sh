#!/usr/bin/env bash
# End-to-end smoke test against the running compose stack.
# Usage: ALICE=$(./scripts/get-token.sh alice) BOB=$(./scripts/get-token.sh bob) ./scripts/smoke-test.sh
set -euo pipefail
API=http://localhost:8000/api/v1
: "${ALICE:?set ALICE token}" "${BOB:?set BOB token}"

echo "== alice account";  curl -fsS -H "Authorization: Bearer $ALICE" $API/accounts/me; echo
BOB_ID=$(curl -fsS -H "Authorization: Bearer $BOB" $API/accounts/me | python3 -c 'import sys,json;print(json.load(sys.stdin)["id"])')
echo "== transfer 25.00 alice -> bob"
curl -fsS -X POST $API/transfers -H "Authorization: Bearer $ALICE" -H "Content-Type: application/json" \
  -H "Idempotency-Key: $(python3 -c 'import uuid;print(uuid.uuid4())')" \
  -d "{\"to_account_id\":\"$BOB_ID\",\"amount\":\"25.00\",\"memo\":\"smoke test\"}"; echo
echo "== alice tries admin endpoint (expect 403)"
curl -s -o /dev/null -w "%{http_code}\n" -H "Authorization: Bearer $ALICE" $API/admin/transfers
echo "== no token (expect 401)"
curl -s -o /dev/null -w "%{http_code}\n" $API/accounts/me
echo "== audit trail"
docker compose logs --no-log-prefix --tail 5 audit-consumer
