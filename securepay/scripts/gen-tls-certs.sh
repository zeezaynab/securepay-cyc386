#!/usr/bin/env bash
# Generate a local CA and server certs/keystores for Redis TLS and Kafka SSL.
# Output goes to ./certs (gitignored). Re-run to regenerate.
#   ./scripts/gen-tls-certs.sh
# Needs: openssl (always), keytool (only for Kafka; ships with any JDK).
set -euo pipefail
cd "$(dirname "$0")/.."
OUT=certs
mkdir -p "$OUT"
PASS="${CERT_PASS:-securepay-tls}"   # keystore password (dev only)

echo "== 1. local CA =="
openssl req -x509 -newkey rsa:4096 -days 825 -nodes \
  -keyout "$OUT/ca.key" -out "$OUT/ca.crt" \
  -subj "/CN=SecurePay-Dev-CA" 2>/dev/null

gen_server() {   # $1 = service name (used as CN + SAN)
  local name="$1"
  echo "== 2. $name server cert =="
  openssl req -newkey rsa:2048 -nodes -keyout "$OUT/$name.key" \
    -out "$OUT/$name.csr" -subj "/CN=$name" 2>/dev/null
  openssl x509 -req -in "$OUT/$name.csr" -CA "$OUT/ca.crt" -CAkey "$OUT/ca.key" \
    -CAcreateserial -days 825 -out "$OUT/$name.crt" \
    -extfile <(printf "subjectAltName=DNS:%s,DNS:localhost" "$name") 2>/dev/null
  rm -f "$OUT/$name.csr"
}

gen_server redis
gen_server kafka

# Kafka (JVM) needs JKS keystore + truststore rather than PEM files.
if command -v keytool >/dev/null 2>&1; then
  echo "== 3. kafka JKS keystore + truststore =="
  rm -f "$OUT/kafka.keystore.jks" "$OUT/kafka.truststore.jks" "$OUT/kafka.p12"
  openssl pkcs12 -export -in "$OUT/kafka.crt" -inkey "$OUT/kafka.key" \
    -name kafka -out "$OUT/kafka.p12" -passout pass:"$PASS" 2>/dev/null
  keytool -importkeystore -deststorepass "$PASS" -destkeystore "$OUT/kafka.keystore.jks" \
    -srckeystore "$OUT/kafka.p12" -srcstoretype PKCS12 -srcstorepass "$PASS" \
    -alias kafka -noprompt 2>/dev/null
  keytool -import -trustcacerts -alias ca -file "$OUT/ca.crt" \
    -keystore "$OUT/kafka.truststore.jks" -storepass "$PASS" -noprompt 2>/dev/null
  echo "$PASS" > "$OUT/kafka_cred"
  # client config for kafka-topics.sh (healthcheck + topic creation over SSL)
  cat > "$OUT/client.properties" <<EOF
security.protocol=SSL
ssl.truststore.location=/certs/kafka.truststore.jks
ssl.truststore.password=$PASS
EOF
  echo "   kafka JKS files + client.properties written."
else
  echo "!! keytool not found -> skipped Kafka JKS (install a JDK, or do Redis TLS only)."
fi

chmod 600 "$OUT"/*.key 2>/dev/null || true
echo
echo "Done. Certs in ./$OUT (gitignored)."
echo "Redis TLS overlay:  docker compose -f docker-compose.yml -f docker-compose.tls.yml up -d"
