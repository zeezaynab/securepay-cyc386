# SecurePay — CYC386 Secure Software Design Lab Final (Fall 2026)

A small, deliberately security-heavy money-transfer platform: OIDC login (Keycloak), a FastAPI
transfer API, Kafka events, Redis for sessions/rate-limits, an audit consumer, and (Tuesday) a
C receipt-renderer used for the web-based binary exploit demo.

## Team & ownership

| Person | Role | Owns |
|---|---|---|
| P1 | Lead Developer | `/src`, `/docker`, binary exploit, secure-coding report |
| P2 | Security Analyst | `/docs` (SRD, threat model, ATT&CK), API pentest, ML model, Red Team |
| P3 | DevSecOps Engineer | `/k8s`, `/iac`, `/ci`, Prometheus/Grafana/Loki |
| P4 | Red/Blue Team | Falco + QRadar in `/monitor`, CIS reports in `/reports`, exec report, demo |

## Architecture (current)

```
            ┌──────────────┐  OIDC / JWT (RS256)
 client ──► │  Keycloak    │◄──────────────┐ JWKS
            └──────────────┘               │
 client ──Bearer JWT──► transfer-service ──┴──► Postgres (accounts, transfers)
                         │      │
                         │      └──► Redis (rl:* rate limits, revoked:* token denylist)
                         └──► Kafka topic transfers.events ──► audit-consumer ──► JSON audit log
                         └──► (Tue) receipt-renderer (C binary)
```

## Run locally

```bash
cp .env.example .env          # then change every password in .env
docker compose up -d --build
docker compose ps             # wait until transfer-service is healthy (~60s for Keycloak)

TOKEN=$(./scripts/get-token.sh alice)
curl -H "Authorization: Bearer $TOKEN" http://localhost:8000/api/v1/accounts/me
```

API docs (dev only, `ENABLE_DOCS=false` in prod): http://localhost:8000/docs  
Test users (dev realm only — see `docker/keycloak/securepay-realm.json`): `alice`, `bob` (role `user`), `auditor` (`user`,`admin`).

Smoke test: `ALICE=$(./scripts/get-token.sh alice) BOB=$(./scripts/get-token.sh bob) ./scripts/smoke-test.sh`

### Unit / security tests

```bash
cd src/transfer-service
pip install -r requirements-dev.txt
pytest -q          # 30 tests: JWT attacks, BOLA, RBAC, validation, double-spend, rate limits
```

## API

| Method | Path | Auth | Notes |
|---|---|---|---|
| GET | `/api/v1/accounts/me` | user | auto-creates account with 1,000.00 demo balance |
| POST | `/api/v1/transfers` | user | body `{to_account_id, amount:"12.50", memo}`, header `Idempotency-Key: <uuid>` |
| GET | `/api/v1/transfers` | user | only transfers you're party to |
| GET | `/api/v1/transfers/{id}` | user | 404 if not yours (BOLA-safe) |
| GET | `/api/v1/admin/transfers` | admin | all transfers |
| POST | `/api/v1/auth/logout` | user | revokes the current access token (jti denylist) |
| GET | `/healthz`, `/readyz` | none | liveness / readiness for Kubernetes |

Full spec: `docs/openapi.json` (for P2's ZAP / API pentest). Log format: `docs/logging-format.md` (for P2 + P4).

## Person 2 — Security Analyst deliverables

| Deliverable | Location | Tool |
|---|---|---|
| Security Requirements Document | `docs/srd.md` | ASVS / API Top 10 / NIST CSF |
| Threat model (STRIDE) | `docs/threat-model.md` + `docs/threat-model/securepay.json` | **OWASP Threat Dragon v2** (schema-validated) |
| MITRE ATT&CK mapping | `docs/attack-mapping.md` | ATT&CK Enterprise |
| API pentest | `docs/pentest/pentest-report.md` + `docs/pentest/zap/` | **OWASP ZAP** (baseline + OpenAPI scan) |
| Red Team attack suite | `src/red-team/` | custom, maps AC→ATT&CK |
| ML anomaly detection | `src/anomaly-detection/` | **scikit-learn IsolationForest** |

**Confirmed findings (P2):** **F-02** concurrent transfers create money (race, CWE-362, High);
**F-01** control-char memo → unhandled 500 (Low). Both documented in the pentest report.

## Security controls implemented (P1)

| Control | Where | Maps to |
|---|---|---|
| OIDC via Keycloak, PKCE S256, brute-force lockout, password policy | `docker/keycloak/securepay-realm.json` | ASVS V6, NIST CSF PR.AA |
| JWT: RS256 pinned (blocks `alg=none` / HS256 confusion), iss/aud/exp/jti required | `app/auth.py` | ASVS V9, API2:2023 |
| Token revocation on logout (Redis denylist, fail-closed) | `app/auth.py` | ASVS V7 |
| RBAC (`user` / `admin`) | `require_role()` | ASVS V8, API5:2023 |
| Object-level authZ (BOLA) with uniform 404 | `get_transfer` | API1:2023 |
| Strict schemas, `extra=forbid` (mass assignment), control-char filter (log injection) | `app/schemas.py` | ASVS V2, API3:2023, CWE-117 |
| Integer cents + BigInteger + DB CHECK constraints | `app/db.py` | CWE-190, CWE-681 |
| Ordered row locks + single transaction (no double spend / race) | `create_transfer` | CWE-362 |
| Idempotency-Key (replay protection) | `create_transfer` | CWE-294 |
| ORM bound parameters only (no string SQL) | everywhere | CWE-89 |
| Rate limits: per-IP (fail-open) + per-user transfers (fail-closed) | `app/ratelimit.py` | API4:2023 |
| Body-size limit, security headers, no server header, no stack traces to clients | `app/main.py` | ASVS V13/V16 |
| Structured security event logs | `app/logging_setup.py` | ASVS V16, NIST CSF DE.CM |
| Redis ACL: default user off, app user restricted to `rl:*`/`revoked:*`, `-@dangerous` | `docker-compose.yml` | CIS Redis, least privilege |
| Containers: multi-stage, non-root UID 10001, read-only FS, `cap_drop: ALL`, `no-new-privileges`, ports bound to 127.0.0.1 | `docker/`, `docker-compose.yml` | CIS Docker 4.1, 5.3, 5.12, 5.25 |
| Kafka: auto-topic-create off, idempotent producer `acks=all`, manual commit after audit write | `docker-compose.yml`, `events.py`, `consumer.py` | integrity |

## Receipt renderer — web-based binary exploit (`src/receipt-renderer/`)

One C source (`receipt.c`) compiles two ways: `receipt-renderer-vuln` (Red Team target)
and `receipt-renderer-safe` (hardened). The memo from `POST /api/v1/receipts` is handed
to the binary with an argument vector and **no shell**, so the only attack surface is the
C memory handling (format string CWE-134 + stack overflow CWE-121).

```bash
cd src/receipt-renderer && make && make check   # build + show mitigations (vuln vs safe)
python3 exploit/exploit.py                       # 3 attacks x 2 builds, side by side
```

`RENDERER_MODE` (env on transfer-service) selects which build the API calls: `safe` (default)
or `vuln` (demo only). A crash of the vuln binary is logged as `renderer_crash` for P4's SIEM.
Full write-up: `docs/secure-coding-and-binary-exploit.md`.

## Roadmap (P1)

- [x] **Sun** repo, compose stack, Keycloak realm, transfer-service, audit-consumer, tests
- [x] API polished; `docs/openapi.json` + `docs/logging-format.md` ready for P2/P4
- [x] `receipt-renderer` (vulnerable + hardened builds), exploit script, API endpoint, tests
- [x] Redis TLS overlay + cert-gen script (`docker-compose.tls.yml`, `scripts/gen-tls-certs.sh`)
- [x] Secure-coding + binary-exploit report section (`docs/secure-coding-and-binary-exploit.md`)
- [~] **Kafka SSL+ACL overlay** — wired in `docker-compose.tls.yml` but UNTESTED; verify on a branch
- [ ] **Wed** pin base images by digest, fix SonarQube/CodeQL/Trivy findings (needs P3's pipeline)
- [ ] **Thu** integration on Kubernetes with P3, demo rehearsal
- [ ] **Fri** code freeze, fold the report section into the team's final report

### Demo (Red/Blue)
```bash
# switch the API to the vulnerable renderer for the live demo, then restore:
docker compose -f docker-compose.yml -f docker-compose.demo.yml up -d --build transfer-service
docker compose up -d --build transfer-service    # back to hardened default
```

## Known dev-only shortcuts (fix or justify before demo)

- `securepay-web` has `directAccessGrantsEnabled` (password grant) so `scripts/get-token.sh` works. OAuth 2.1 drops this grant; disable it for the demo build.
- Kafka and Redis are plaintext inside the Docker network until Tuesday.
- Secrets come from `.env` until P3's Vault integration.
- `create_all()` instead of migrations.
- Keycloak runs `start-dev` (HTTP). Behind the K8s ingress it gets TLS.
