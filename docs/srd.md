# SecurePay — Security Requirements Document (SRD)

**Project:** SecurePay — CYC386 Secure Software Design Lab Final (Fall 2026)
**Author:** Person 2 — Security Analyst
**Scope of this document:** security requirements for the SecurePay transfer platform
(transfer-service API, Keycloak identity, Postgres, Redis, Kafka, audit-consumer, and the
`receipt-renderer` native component).
**Status:** baseline for the threat model (`threat-model.md`), the API pentest
(`pentest/`), and the detection work (ML + logging).

---

## 1. Purpose and scope

This SRD states *what the system must do to be secure* (requirements), independent of *how*
it is built. Each requirement is **verifiable** — it names the control, where it lives, and
how it is tested (automated test, pentest check, or manual review). The requirements are the
acceptance criteria the Red/Blue exercise and the final report are graded against.

In scope: the application and data layers that the team owns — authentication, authorization,
money-movement logic, input handling, the receipt binary, logging, transport, and the
container/runtime posture that the app depends on.

Out of scope (owned by P3/P4, referenced only): the Kubernetes cluster, Terraform/Vault,
the CI pipeline, and the SIEM. Where an app requirement depends on them (e.g. secrets from
Vault, TLS at the ingress), it is marked **[depends: P3]** / **[depends: P4]**.

### 1.1 Frameworks referenced

- **OWASP ASVS 4.0.3** — Application Security Verification Standard (requirement source).
- **OWASP API Security Top 10 (2023)** — the app is an API, so this is the primary risk list.
- **NIST CSF 2.0** — function-level mapping (PR.AA, PR.DS, DE.CM) for the executive report.
- **CWE** — concrete weakness identifiers for the secure-coding and binary-exploit items.

---

## 2. Assets and security objectives

| # | Asset | Confidentiality | Integrity | Availability |
|---|---|---|---|---|
| A1 | Account balances & transfer records (Postgres) | High | **Critical** | High |
| A2 | User identities & credentials (Keycloak) | **Critical** | High | High |
| A3 | Access tokens (JWT) in transit / Redis denylist | **Critical** | High | Medium |
| A4 | Audit trail (Kafka → audit-consumer → logs) | Medium | **Critical** | Medium |
| A5 | Service secrets (`.env` / Vault): DB, Redis, KC admin | **Critical** | High | Medium |
| A6 | The `receipt-renderer` process (memory safety) | Medium | High | Medium |

**Primary objective:** no user can move money that is not theirs, read another user's data,
forge or replay authority, or corrupt the audit trail — and the above cannot be achieved by
abusing the input surface (API or the native renderer).

---

## 3. Trust boundaries (summary — full DFD in `threat-model.md`)

1. **Internet → transfer-service** — untrusted HTTP clients cross into the app. *Primary attack surface.*
2. **transfer-service → Keycloak** — token validation (JWKS) and the issuer/audience trust anchor.
3. **transfer-service → Postgres / Redis / Kafka** — intra-backend, currently plaintext on `main`.
4. **transfer-service → receipt-renderer** — a process boundary: untrusted memo text reaches native C code.
5. **Operator → `.env` / Vault** — secret provisioning boundary.

---

## 4. Security requirements

Legend — **V** (verification): `AUTO` = automated pytest; `DAST` = ZAP/pentest check;
`REVIEW` = code/config review; `RT` = red-team script.

### 4.1 Authentication (SR-AUTH)

| ID | Requirement | Maps to | Where | V |
|---|---|---|---|---|
| SR-AUTH-01 | Every `/api/**` route MUST require a valid OIDC access token; no anonymous access to data or money endpoints. | ASVS V2.1, API2:2023 | `auth.get_principal` | AUTO (`test_no_token_401`), DAST |
| SR-AUTH-02 | Tokens MUST be verified with an asymmetric algorithm pinned to **RS256**; `alg=none` and HMAC (HS256) key-confusion MUST be rejected. | ASVS V3.5, CWE-347 | `auth.ALLOWED_ALGS` | AUTO (`test_alg_none_rejected`, `test_bad_tokens_rejected`), RT |
| SR-AUTH-03 | `iss`, `aud`, `exp`, `iat`, `sub`, `jti` MUST all be present and validated; wrong issuer/audience or expired tokens rejected. | ASVS V3.5, API2:2023 | `auth.verify` (`require`) | AUTO, RT |
| SR-AUTH-04 | Logout MUST revoke the presented token (jti denylist in Redis). If the denylist store is unreachable, verification MUST **fail closed**. | ASVS V3.3 | `auth.revoke`, `verify` | AUTO (`test_logout_revokes_token`) |
| SR-AUTH-05 | The IdP MUST enforce brute-force lockout and a strong password policy (≥12 chars, mixed classes, history). | ASVS V2.1/V2.2 | `securepay-realm.json` | REVIEW |
| SR-AUTH-06 | The direct-access (password) grant MUST be disabled on any non-dev build; it exists only so `get-token.sh` works locally. | API2:2023, OAuth 2.1 | realm `securepay-web` | REVIEW *(open item — see §6)* |

### 4.2 Authorization (SR-AUTHZ)

| ID | Requirement | Maps to | Where | V |
|---|---|---|---|---|
| SR-AUTHZ-01 | Admin-only routes (`/admin/**`) MUST require the `admin` realm role. | ASVS V4.1, API5:2023 | `require_role("admin")` | AUTO (`test_admin_requires_role`), RT |
| SR-AUTHZ-02 | A user MUST only read transfers they are party to; requesting another object MUST return a **uniform 404** (no existence oracle). | API1:2023 (BOLA) | `get_transfer` | AUTO (`test_bola_other_users_transfer_is_404`), RT |
| SR-AUTHZ-03 | A user MUST NOT be able to set server-controlled fields (status, from-account, balances) via the request body. | API3/API6:2023 | `schemas` `extra=forbid` | AUTO (`test_invalid_transfer_rejected`) |

### 4.3 Money-movement integrity (SR-MONEY)

| ID | Requirement | Maps to | Where | V |
|---|---|---|---|---|
| SR-MONEY-01 | Money MUST be stored and computed as integer cents (no float); DB CHECK constraints MUST forbid negative balances and non-positive amounts. | CWE-190, CWE-681 | `db.py` constraints | AUTO, REVIEW |
| SR-MONEY-02 | A transfer MUST be atomic and race-free: both accounts locked in a fixed order within one transaction; concurrent transfers MUST NOT double-spend. | CWE-362 | `create_transfer` (`with_for_update`) | AUTO (`test_idempotency_replay...`) — **FAILS under real concurrency, see F-02** |
| SR-MONEY-03 | Every transfer MUST carry an `Idempotency-Key`; a replayed request MUST move money at most once. | CWE-294 | unique constraint + replay check | AUTO (`test_missing_idempotency_key_rejected`, replay test) |
| SR-MONEY-04 | Insufficient funds, self-transfer, and over-limit amounts MUST be rejected before any debit. | ASVS V11 | `create_transfer` | AUTO (`test_insufficient_funds`, `test_self_transfer_rejected`) |

### 4.4 Input handling & injection (SR-INPUT)

| ID | Requirement | Maps to | Where | V |
|---|---|---|---|---|
| SR-INPUT-01 | All input MUST pass strict allow-list schemas; unknown fields rejected (`extra=forbid`). | ASVS V5.1, API6:2023 | `schemas.py` | AUTO, DAST |
| SR-INPUT-02 | All DB access MUST use parameterized ORM queries; no string-built SQL. | CWE-89 | ORM throughout | AUTO (`test_sql_injection_in_path_is_harmless`), DAST, RT |
| SR-INPUT-03 | Log fields MUST reject control characters to prevent log injection/forging. | CWE-117 | `schemas.no_control_chars` | AUTO, REVIEW |
| SR-INPUT-04 | The receipt endpoint MUST treat the memo as data and MUST NOT allow it to crash or leak the service in the hardened (default) mode. | CWE-134, CWE-121 | `receipts.py` + safe binary | AUTO (safe-build tests), DAST |

### 4.5 Native memory safety (SR-BIN) — the web-reachable binary exploit

| ID | Requirement | Maps to | Where | V |
|---|---|---|---|---|
| SR-BIN-01 | The renderer MUST be invoked with an argument vector and **no shell** (no command injection). | CWE-78 | `subprocess.run([...])` | REVIEW, RT |
| SR-BIN-02 | The default/production renderer MUST be the hardened build: bounded copy, fixed format string, and compiled with stack canary, NX, PIE/ASLR, full RELRO, FORTIFY. | CWE-121, CWE-134 | `Makefile` SAFE_FLAGS | REVIEW (`make check`), AUTO |
| SR-BIN-03 | A renderer crash MUST be contained (child only), return HTTP 5xx, and emit a `renderer_crash` security event. | ASVS V7.4 | `receipts.py` | AUTO (`test_vuln_crashes_on_overflow`), RT (`--via-api`) |

### 4.6 Rate limiting & availability (SR-AVAIL)

| ID | Requirement | Maps to | Where | V |
|---|---|---|---|---|
| SR-AVAIL-01 | Per-IP and per-user rate limits MUST apply; money endpoints MUST **fail closed** when the limiter store is unreachable. | API4:2023 | `ratelimit.py`, `main.py` | AUTO (`test_transfer_rate_limit`), DAST |
| SR-AVAIL-02 | Request body size MUST be capped to bound memory/DoS. | ASVS V13.2 | `max_body_bytes` | AUTO (`test_body_size_limit`) |
| SR-AVAIL-03 | The service MUST expose `/healthz` and `/readyz` and MUST NOT require auth for them. | — | `main.py` | AUTO |

### 4.7 Confidentiality, errors & transport (SR-CONF)

| ID | Requirement | Maps to | Where | V |
|---|---|---|---|---|
| SR-CONF-01 | Errors MUST NOT leak stack traces, internal detail, or a server banner to clients; responses carry a correlation `request_id` only. | ASVS V7.4, CWE-209 | exception handlers, `--no-server-header` | AUTO (`test_security_headers_and_no_leak`), DAST |
| SR-CONF-02 | Security response headers MUST be set (nosniff, frame-deny, CSP, Referrer-Policy, HSTS, no-store). | ASVS V14.4 | `SECURITY_HEADERS` | AUTO, DAST |
| SR-CONF-03 | Secrets (`authorization`, `password`, `token`, …) MUST be redacted before logging. | ASVS V7.1, CWE-532 | `logging_setup._REDACT` | REVIEW |
| SR-CONF-04 | App↔datastore and app↔Kafka traffic MUST be encrypted (TLS) outside the local dev stack. **[depends: P3]** Redis TLS overlay exists; Kafka SSL is the open item. | ASVS V9.1 | `docker-compose.tls.yml` | REVIEW *(open — see §6)* |
| SR-CONF-05 | API documentation (`/docs`, `/openapi.json`) MUST be disabled in production (`ENABLE_DOCS=false`). | ASVS V14.3 | `config.enable_docs` | REVIEW, DAST |

### 4.8 Auditability (SR-AUDIT)

| ID | Requirement | Maps to | Where | V |
|---|---|---|---|---|
| SR-AUDIT-01 | Security-relevant events MUST be logged as one JSON object per line using the agreed field contract. | ASVS V7.1, NIST DE.CM | `logging_setup`, `docs/logging-format.md` | REVIEW |
| SR-AUDIT-02 | Every transfer MUST produce an immutable audit record via Kafka; a tampered/poisoned event MUST be recorded (`audit_invalid_event`) without crashing the consumer. | ASVS V7.2 | `consumer.py` | REVIEW |
| SR-AUDIT-03 | Logs MUST carry a `request_id` correlating the API line, the Kafka event, and the audit line. | ASVS V7.1 | throughout | REVIEW |
| SR-AUDIT-04 | The log stream MUST be sufficient to detect the abuse cases in §5 (fields for ML + SIEM). | NIST DE.AE | `docs/logging-format.md` | REVIEW + ML report |

---

## 5. Abuse / misuse cases (drive the threat model, red team & detection)

| AC | Abuse case | Requirement(s) tested | Detection signal |
|---|---|---|---|
| AC-1 | Forge a token (`alg=none`, HS256 confusion, wrong `aud`/`iss`) to impersonate a user | SR-AUTH-02/03 | `auth_failure reason=disallowed_alg/bad_*` |
| AC-2 | Reuse a token after logout | SR-AUTH-04 | `auth_failure reason=revoked` |
| AC-3 | Read another user's transfer by ID (BOLA) | SR-AUTHZ-02 | `bola_attempt` |
| AC-4 | Call an admin route as a normal user | SR-AUTHZ-01 | `authz_denied` |
| AC-5 | Inject SQL via path/body/query | SR-INPUT-02 | `input_validation_failed`, 404/422 |
| AC-6 | Double-spend via concurrent / replayed transfers | SR-MONEY-02/03 | `transfer_idempotent_replay`, no balance drift |
| AC-7 | Crash/leak the service via the receipt memo (overflow / format string) | SR-BIN-02/03 | `renderer_crash`, `renderer_input_rejected` |
| AC-8 | Flood the API / money endpoint (DoS, automation) | SR-AVAIL-01/02 | `rate_limited scope=ip|user_transfer` |
| AC-9 | Probe balances by repeatedly attempting under-funded transfers | SR-MONEY-04 | `transfer_rejected reason=insufficient_funds` (burst) |

These nine cases are implemented as the Red Team scripts (`src/red-team/`) and are the
labelled anomalies the IsolationForest model (`src/anomaly-detection/`) is evaluated against.

---

## 6. Open requirements / accepted risks (for the demo)

| Item | Requirement | State | Owner |
|---|---|---|---|
| OR-1 | SR-CONF-04 — Kafka SSL | Configured, broker self-handshake fails (PKIX); plaintext on `main`. | P1 + P3 |
| OR-2 | SR-AUTH-06 — disable password grant | Enabled in dev realm for `get-token.sh`. | P1 |
| OR-3 | SR-CONF-04 — Keycloak over HTTP (`start-dev`) | TLS terminates at the K8s ingress. | P3 |
| OR-4 | SR-AUDIT / SR-CONF — secrets from `.env` | Until Vault integration. | P3 |
| OR-5 | Pinned older library versions | Intentional, so Trivy/CodeQL demonstrably flag them. | P1 + P3 |

Finding **F-01** (confirmed by Person 2): a receipt memo containing a NUL/control character
reaches the renderer path and produces an unhandled `ValueError` → HTTP 500 instead of a clean
422. This violates SR-CONF-01 (clean error contract) and is logged in the pentest report.

Finding **F-02 (High, confirmed by Person 2)**: **SR-MONEY-02 does not hold under concurrency.**
Sequential transfers conserve money, but concurrent transfers inflate `sum(balance_cents)`
(measured: +300 cents from 5 parallel 1.00 transfers, reproduced at the database level). Root
cause: `_get_or_create_account` reads the source account **without a lock**, so the later
`SELECT … FOR UPDATE` returns the same SQLAlchemy identity-mapped object **without refreshing**
its balance; concurrent debits compute from a stale value (CWE-362 lost update). The existing
automated test passes because it runs on single-threaded SQLite. See `docs/pentest/`.

---

## 7. Verification matrix (summary)

| Control family | Automated | Pentest (DAST) | Red Team | Review |
|---|---|---|---|---|
| Authentication | ✅ 5 tests | ✅ | ✅ | ✅ |
| Authorization / BOLA | ✅ 2 tests | ✅ | ✅ | ✅ |
| Money integrity | ✅ 5 tests | — | ✅ | ✅ |
| Input / injection | ✅ 3 tests | ✅ | ✅ | ✅ |
| Native memory safety | ✅ 5 tests | ✅ (via API) | ✅ | ✅ (`make check`) |
| Rate limit / availability | ✅ 2 tests | ✅ | ✅ | ✅ |
| Confidentiality / headers / errors | ✅ 2 tests | ✅ | — | ✅ |
| Auditability | — | — | — | ✅ |

Automated baseline: **36/36 pytest security tests passing** (verified on this machine,
29 Dec 2026). Pentest and red-team evidence: see `docs/pentest/` and `src/red-team/`.
