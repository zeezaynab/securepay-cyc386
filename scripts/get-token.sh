#!/usr/bin/env bash
# Get an access token for a test user (dev only - uses the password grant on securepay-web).
# Usage: TOKEN=$(./scripts/get-token.sh alice)   -> then: curl -H "Authorization: Bearer $TOKEN" ...
# The script prompts for the password so it never lands in shell history.
set -euo pipefail
USER_NAME="${1:?usage: get-token.sh <username>}"
read -r -s -p "Password for ${USER_NAME}: " PASS; echo >&2
curl -fsS -X POST "http://localhost:8080/realms/securepay/protocol/openid-connect/token" \
  --data-urlencode "grant_type=password" \
  --data-urlencode "client_id=securepay-web" \
  --data-urlencode "username=${USER_NAME}" \
  --data-urlencode "password=${PASS}" \
  --data-urlencode "scope=openid" | python3 -c 'import sys,json; print(json.load(sys.stdin)["access_token"])'
