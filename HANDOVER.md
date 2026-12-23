# SecurePay — Project Handover

**From:** Zainab Tariq (FA23-BCT-045), Person 1 — Lead Developer
**Repo:** github.com/zeezaynab/securepay-cyc386 · **Demo:** 26 Dec 2026

This is the source of truth. The full narrative handover (with the exact Kafka error and
screenshots) is in `SecurePay-Handover.docx`.

## Status

| Area | Owner | Status |
|---|---|---|
| Transfer API + secure coding, Keycloak OIDC, Kafka, Redis, audit consumer | P1 | ✅ Done, tested |
| 36 automated security tests | P1 | ✅ Done |
| Web-based binary exploit (vuln + hardened + live API demo) | P1 | ✅ Done |
| Hardened Docker images | P1 | ✅ Done |
| Redis TLS overlay + cert script | P1 | ✅ Done |
| **Kafka SSL overlay** | P1+P3 | ⚠️ In progress (see below) |
| SAST/DAST fixes | P1+P3 | ⏳ Pending P3 CI |
| Kubernetes + Helm + policies, Terraform + Vault | P3 | ⏳ Not started |
| API pentest + ML anomaly detection | P2 | ⏳ Not started |
| Falco + IBM QRadar + CIS reports | P4 | ⏳ Not started |

## Kafka SSL — where it is stuck

Everything is configured; the broker fails its own SSL self-check at startup.

**Works already:** CA is valid (`basicConstraints CA:TRUE`); keystore carries the full chain
(length 2); truststore holds the CA; the topic `transfers.events` is created over SSL; Redis TLS is fine.

**Error (broker log):**
```
ERROR [BrokerServer id=1] Fatal error during broker startup. Prepare to shutdown
org.apache.kafka.common.config.ConfigException: Invalid value
  javax.net.ssl.SSLHandshakeException: PKIX path building failed ...
```
The broker uses SSL for inter-broker traffic, so at startup it does a self-handshake (client + server
to itself) that fails PKIX — a known single-node KRaft friction point.

**Two ways to finish:**
- **Option A (recommended):** give Kafka an INTERNAL plaintext listener for inter-broker + controller
  traffic and an SSL listener for app clients only; set `KAFKA_INTER_BROKER_LISTENER_NAME` to the
  internal one. The broker then never self-handshakes, while app↔Kafka stays encrypted.
- **Option B:** keep full inter-broker SSL and debug with P3 on the K8s cluster (likely also set
  `KAFKA_SSL_ENDPOINT_IDENTIFICATION_ALGORITHM`).
- **Fallback:** demo the plain stack (main). Kafka already runs with topic auth + a hardened
  producer/consumer. TLS is an increment.

Files: `docker-compose.tls.yml` (kafka block), `scripts/gen-tls-certs.sh`. App clients already honour
`KAFKA_SECURITY_PROTOCOL=SSL` + `KAFKA_SSL_CA`, so no app code change is needed.

## Run it

```bash
cp .env.example .env            # set every password
docker compose up -d --build
docker compose ps               # wait until transfer-service is healthy

export ALICE=$(./scripts/get-token.sh alice)   # Alice#Demo2026
export BOB=$(./scripts/get-token.sh bob)        # Bob#Demo2026!
./scripts/smoke-test.sh

# tests
cd src/transfer-service && python3 -m venv .venv && source .venv/bin/activate \
  && pip install -r requirements-dev.txt && pytest -q && deactivate && cd ../..

# binary exploit
cd src/receipt-renderer && make && make check && python3 exploit/exploit.py && cd ../..
```

## Final demo (Red/Blue)

```bash
docker compose -f docker-compose.yml -f docker-compose.demo.yml up -d --build transfer-service
export TOKEN=$(./scripts/get-token.sh alice)
python3 src/receipt-renderer/exploit/exploit.py --via-api        # HTTP 500, binary crashes
docker compose logs --tail 8 transfer-service | grep renderer_crash
docker compose up -d --build transfer-service                     # restore hardened default
```

See `README.md` for the full control list and `docs/` for the OpenAPI spec, logging format, and the
secure-coding + binary-exploit write-up.
