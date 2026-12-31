# SecurePay — MITRE ATT&CK Mapping

**Author:** Person 2 — Security Analyst
**Framework:** MITRE ATT&CK for Enterprise (v15+)
**Purpose:** map each SecurePay threat (from [`threat-model.md`](threat-model.md) / `securepay.json`)
to the ATT&CK technique it represents, the control that mitigates it, and the **log signal**
that detects it — so P4 can build QRadar/Falco rules and the ML model has labelled behaviour.

This is a defensive mapping of an application we own: ATT&CK is used here to describe *how an
attacker would act against SecurePay* and *how we see it*, not to provide offensive tooling.

---

## 1. Coverage by ATT&CK tactic

| Tactic | Techniques exercised against SecurePay |
|---|---|
| Initial Access | T1190 Exploit Public-Facing Application |
| Execution | T1203 Exploitation for Client Execution (the receipt binary) |
| Credential Access | T1110 Brute Force |
| Defense Evasion / Lateral | T1550 Use Alternate Authentication Material (.001 tokens, .004 sessions) |
| Discovery / Collection | T1530 Data from Information Repositories; T1087 Account Discovery |
| Privilege Escalation | T1068 Exploitation for Privilege Escalation; T1078 Valid Accounts |
| Collection (network) | T1040 Network Sniffing |
| Impact | T1499 Endpoint Denial of Service; T1565 Data Manipulation |

---

## 2. Technique → threat → control → detection

| ATT&CK ID | Technique | SecurePay threat / abuse case | Control (mitigation) | Detection signal (log event) |
|---|---|---|---|---|
| **T1190** | Exploit Public-Facing Application (SQLi) | AC-5 SQL injection via path/body/query | ORM bound params; strict schemas | `input_validation_failed`; burst of 404/422 |
| **T1203** | Exploitation for Client Execution | AC-7 overflow/format-string in `receipt-renderer` | Hardened default build (canary/NX/PIE/RELRO/FORTIFY); argv no-shell | `renderer_crash` (signal), `renderer_input_rejected` |
| **T1550.001** | Application Access Token | AC-1 forged JWT (`alg=none`, HS256 confusion, wrong aud/iss) | RS256 pinned; iss/aud/exp/jti required; JWKS verify | `auth_failure reason=disallowed_alg / bad_audience / bad_issuer / invalid_token` |
| **T1550.004** | Web Session / Token reuse | AC-2 replay token after logout | Redis jti denylist, fail-closed | `auth_failure reason=revoked` |
| **T1110** | Brute Force | credential stuffing at Keycloak login | KC brute-force lockout (factor 5), strong password policy | KC login events; `auth_failure` cluster per IP |
| **T1530** | Data from Information Repositories | AC-3 BOLA — read another user's transfer | Ownership check; uniform 404 | `bola_attempt` |
| **T1087** | Account Discovery / enumeration | AC-9 probe via under-funded transfers; ID enumeration | Uniform 404 (no oracle); rate limits | `transfer_rejected reason=insufficient_funds` burst; `bola_attempt` |
| **T1068** | Exploitation for Privilege Escalation | AC-4 RBAC bypass to `/admin` | `require_role('admin')` per route | `authz_denied required_role=admin` |
| **T1078** | Valid Accounts (misuse of granted role) | abuse of a legitimately-held admin/auditor token | least privilege; admin routes audited | `http_request` to `/admin/**` by non-expected sub |
| **T1040** | Network Sniffing | OR-1 plaintext Postgres/Redis/Kafka on `main` | TLS overlay (Redis done, Kafka pending); loopback-only in dev | n/a (network-layer; P4 NSM) |
| **T1499** | Endpoint Denial of Service | AC-8 flooding the API / money endpoint | per-IP + per-user rate limits; body cap | `rate_limited scope=ip / user_transfer` |
| **T1565** | Data Manipulation | poisoned Kafka event; double-spend attempt | consumer shape-validation; row locks + idempotency | `audit_invalid_event`; `transfer_idempotent_replay` |

---

## 3. Detection rules (hand-off to P4 for QRadar / Falco)

Derived from `docs/logging-format.md`. Thresholds are starting points to tune on the demo data.

| Rule | Logic | ATT&CK | Severity |
|---|---|---|---|
| **JWT attack** | any `auth_failure reason=disallowed_alg` | T1550.001 | High (alert on 1) |
| **Token forgery sweep** | ≥10 `auth_failure` from one `src_ip` in 1 min | T1550.001 / T1110 | High |
| **Revoked-token reuse** | any `auth_failure reason=revoked` | T1550.004 | Medium |
| **Privilege escalation** | any `authz_denied required_role=admin` | T1068 | High |
| **BOLA / enumeration** | ≥3 `bola_attempt` per `user_sub` in 5 min | T1530 / T1087 | High |
| **Injection probing** | ≥5 `input_validation_failed` per `src_ip` in 5 min | T1190 | Medium |
| **Binary exploit (the headline)** | any `renderer_crash` | T1203 | Critical |
| **DoS / automation** | sustained `rate_limited` | T1499 | Medium |
| **Balance probing** | burst of `transfer_rejected reason=insufficient_funds` | T1087 | Medium |
| **Audit tampering** | any `audit_invalid_event` | T1565 | High |

---

## 4. How this feeds the rest of the project

- **Red Team ([`src/red-team/`](../src/red-team/)):** each script triggers one or more rows above,
  so the demo can show "attack → ATT&CK technique → detection event" end to end.
- **ML anomaly detection ([`src/anomaly-detection/`](../src/anomaly-detection/)):** the detection
  events are the ground-truth labels used to evaluate the IsolationForest model.
- **Executive report (P4):** tactics in §1 give the framework-coverage slide; §3 gives the SIEM
  content; §2 ties every technique back to a tested control.
