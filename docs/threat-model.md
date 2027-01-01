# SecurePay — Threat Model (STRIDE)

**Author:** Person 2 — Security Analyst
**Tool:** [OWASP Threat Dragon](https://owasp.org/www-project-threat-dragon/) v2 (STRIDE methodology)
**Model file:** [`threat-model/securepay.json`](threat-model/securepay.json) — the live, editable model.
**Diagram:** [`threat-model/dfd.svg`](threat-model/dfd.svg) (rendered below).
**Baseline:** [`srd.md`](srd.md) (requirement IDs `SR-*`, abuse cases `AC-*`).

---

## 1. How this model was produced (genuine tool)

The threat model is an **OWASP Threat Dragon** model, not a hand-written table. The native
Threat Dragon `.json` model is the deliverable; this document is the write-up around it.

**To open / edit / extend the live model:**

- **Desktop app (recommended, offline):** install [OWASP Threat Dragon desktop](https://github.com/OWASP/threat-dragon/releases),
  then *Open Existing Threat Model* → `docs/threat-model/securepay.json`. You get the DFD on the
  canvas and every element's STRIDE threats in the side panel.
- **Web app (Docker, already pulled on this machine):**
  ```bash
  docker run -d --name threatdragon -p 8090:3000 threatdragon/threatdragon:latest
  # open http://localhost:8090, choose "Login to a local session", then open securepay.json
  ```

> **Validated:** `securepay.json` passes the official OWASP Threat Dragon **v2 JSON schema**
> (`threat-dragon-v2.schema.json`) with **0 errors** — it is a genuine, openable Threat Dragon
> model, not a mock-up.

The model encodes the data-flow diagram (actors, processes, stores, flows), the three trust
boundaries, and **27 STRIDE threats** attached to the individual elements — each with a
severity, a status (Mitigated / Open), a description that cites the SRD requirement + abuse
case + MITRE ATT&CK technique, and a mitigation. Section 5 of this document is generated from
that model so the prose and the tool never drift.

---

## 2. System decomposition (DFD)

![SecurePay DFD](threat-model/dfd.svg)

*(If the image does not render in your viewer, open `docs/threat-model/dfd.svg` directly, or
open the model in Threat Dragon for the interactive canvas.)*

**External entities (actors):** Internet Client (user), Admin/Auditor.
**Processes:** transfer-service (FastAPI), receipt-renderer (native C), Keycloak (OIDC), audit-consumer.
**Data stores:** Postgres (accounts, transfers), Redis (`rl:*` rate limits, `revoked:*` denylist),
Kafka (`transfers.events`), Audit log (JSON).

### Trust boundaries

| Boundary | Separates | Why it matters |
|---|---|---|
| **Internet boundary** | untrusted clients ↔ the app & IdP | Every request crossing it is hostile until proven otherwise — primary attack surface. |
| **Backend trust boundary** | app ↔ Postgres/Redis/Kafka/Keycloak | Datastores assume a trusted caller; traffic is plaintext on `main` (see OR-1). |
| **Renderer process boundary** | transfer-service ↔ receipt-renderer | Untrusted memo text crosses into native C memory handling — the binary-exploit surface. |

### Flows and encryption

| Flow | Protocol | Encrypted? |
|---|---|---|
| Client → transfer-service (Bearer JWT) | HTTPS | ✅ (at ingress) |
| Client → Keycloak (OAuth2 token) | HTTPS | ✅ |
| transfer-service → Keycloak (JWKS) | HTTPS | ✅ |
| transfer-service → Postgres (ORM SQL) | SQL | ❌ plaintext on `main` |
| transfer-service → Redis (rate/revoke) | Redis | ❌ plaintext on `main` (TLS overlay exists) |
| transfer-service → receipt-renderer (memo) | argv, no shell | n/a (local process) |
| transfer-service → Kafka (publish) | Kafka | ❌ plaintext on `main` (SSL pending) |
| Kafka → audit-consumer / → Audit log | Kafka / JSON | ❌ / local |

---

## 3. Methodology

For each element and flow we asked the six STRIDE questions and recorded only the threats that
are **realistic for this system** (no filler). Each threat is rated High / Medium / Low by
likelihood × impact for a money-transfer app, and marked:

- **Mitigated** — a control exists and (where possible) is backed by an automated test, the
  pentest, or a red-team script.
- **Open** — residual risk: either an intentional demo artifact (the `vuln` renderer), a
  handover item (Kafka SSL, password grant), or a real finding (F-01).

STRIDE ↔ property: **S**poofing→authenticity, **T**ampering→integrity, **R**epudiation→non-repudiation,
**I**nformation disclosure→confidentiality, **D**enial of service→availability, **E**levation→authorization.

---

## 4. Threat summary

**28 threats** — by status: **19 Mitigated, 9 Open**. By severity: **9 High, 16 Medium, 3 Low**.
(Threat counts are generated from `securepay.json`; the Open set includes confirmed pentest
findings F-01 and F-02.)

| STRIDE category | # threats | Notable elements |
|---|---|---|
| Spoofing | 5 | JWT forgery, token replay, brute force, command injection, stolen token |
| Tampering | 5 | SQLi, mass assignment, overflow, poisoned events, DB bypass |
| Repudiation | 2 | transfer denial, log forging |
| Information disclosure | 6 | BOLA, format-string leak, verbose errors, plaintext DB/Kafka |
| Denial of service | 6 | flooding, renderer crash, consumer crash, limiter-store down, F-01 |
| Elevation of privilege | 3 | RBAC bypass, control-flow hijack, password-grant abuse |

### Open threats (the residual-risk register the team must speak to)

| # | Element | Threat | Sev | Disposition |
|---|---|---|---|---|
| T-10 | transfer-service | F-01: control-char memo → unhandled 500 | Low | **Real finding** — fix on receipt path (see pentest). |
| T-11 | transfer-service | **F-02: concurrent transfers create money (race, CWE-362)** | **High** | **Real finding** — lock+refresh or atomic UPDATE (see pentest). |
| T-11..13 | receipt-renderer | overflow / format-string / control-hijack (vuln build) | High | **Intentional** demo target; prod ships hardened build only. |
| T-19 | Keycloak | password (direct-access) grant enabled | Med | Handover OR-2 — disable for demo/prod. |
| T-20 | Postgres | data readable in transit (plaintext) | Med | Handover OR-1 — TLS (P3). |
| T-24 | Kafka | events readable in transit (plaintext) | Med | Handover OR-1 — Kafka SSL (P1+P3). |
| T-25 | Kafka | no broker auth on `main` | Med | Add SASL/mTLS + ACLs with SSL overlay. |

*(Threat numbers follow the `number` field inside `securepay.json`; open it in Threat Dragon to
see the full description + mitigation for each.)*

---

## 5. Threats by element (from the model)

> This section mirrors the `threats[]` arrays in `securepay.json`. Severity · Status in brackets.

### 5.1 transfer-service (FastAPI) — the main process
1. **[S]** Forged/tampered JWT (alg=none, HS256 confusion, wrong aud/iss) — *High · Mitigated* — RS256 pinned; iss/aud/exp/jti required; JWKS verify. `AC-1 · T1550.001`
2. **[S]** Token replay after logout — *Med · Mitigated* — Redis jti denylist, fail-closed. `AC-2 · T1550.004`
3. **[E]** RBAC bypass to admin routes — *High · Mitigated* — `require_role('admin')`. `AC-4 · T1068`
4. **[I]** BOLA: read another user's transfer — *High · Mitigated* — ownership check, uniform 404, `bola_attempt`. `AC-3 · T1530`
5. **[T]** SQL injection — *High · Mitigated* — ORM bound params, strict schemas. `AC-5 · T1190`
6. **[T]** Mass assignment — *Med · Mitigated* — Pydantic `extra=forbid`.
7. **[D]** Request flooding — *Med · Mitigated* — per-IP + per-user rate limits, body cap. `AC-8 · T1499`
8. **[I]** Verbose errors / banner leak — *Med · Mitigated* — generic errors, `--no-server-header`.
9. **[R]** User denies a transfer — *Med · Mitigated* — audit trail + `request_id`.
10. **[D]** **F-01** control-char memo → unhandled 500 — *Low · Open* — validate on receipt path.
11. **[T]** **F-02** concurrent transfers create money (race / lost update, CWE-362) — *High · Open* — unlocked read before `FOR UPDATE` returns a stale identity-mapped object; lock+refresh or atomic UPDATE. `AC-6 · T1565`

### 5.2 receipt-renderer (native C) — the binary-exploit surface
11. **[T]** Stack overflow via over-long memo (CWE-121) — *High · Open (vuln build)* — hardened default: snprintf, canary, NX, PIE, RELRO, FORTIFY. `AC-7 · T1203`
12. **[I]** Format-string memory leak (CWE-134) — *High · Open (vuln build)* — memo is a data arg in the safe build.
13. **[E]** Control-flow hijack (return-addr overwrite, offset 88) — *High · Open (vuln build)* — hardened build ships in prod.
14. **[S]** Command injection via memo — *Med · Mitigated* — `subprocess.run([...])`, no shell. `CWE-78`
15. **[D]** Renderer crash takes down API — *Med · Mitigated* — child isolated, timeout, `renderer_crash`.

### 5.3 Keycloak (OIDC)
16. **[S]** Credential stuffing / brute force — *Med · Mitigated* — lockout + strong password policy. `T1110`
17. **[E]** Password (direct-access) grant abused — *Med · Open* — disable `directAccessGrants`. `OR-2`

### 5.4 Postgres
18. **[I]** Data read in transit (plaintext) — *Med · Open* — TLS (P3). `T1040 · OR-1`
19. **[T]** Direct DB write bypassing app constraints — *High · Mitigated* — CHECK constraints, least-privilege user.

### 5.5 Redis
20. **[T]** Revocation denylist bypass — *Med · Mitigated* — fail-closed verify, Redis ACL (`rl:*`/`revoked:*`, `-@dangerous`).
21. **[D]** Limiter store unavailable — *Low · Mitigated* — money endpoints fail closed.

### 5.6 Kafka (`transfers.events`)
22. **[T]** Poisoned/forged event — *Med · Mitigated* — consumer validates shape, `audit_invalid_event`. `T1565`
23. **[I]** Events readable in transit — *Med · Open* — Kafka SSL pending. `OR-1`
24. **[S]** Unauthorized producer/consumer — *Med · Open* — add SASL/mTLS + ACLs.

### 5.7 audit-consumer
25. **[D]** Consumer crash halts auditing — *Low · Mitigated* — per-message try/except, commit-after-write.

### 5.8 Audit log
26. **[R]** Log tampering/forging via control chars — *Med · Mitigated* — control chars rejected, JSON encoding. `CWE-117`

### 5.9 Internet Client (actor)
27. **[S]** Stolen token reused from attacker host — *Med · Mitigated* — short token TTL, logout revocation, TLS.

---

## 6. Outcomes & handoffs

- **For the Red Team / demo (P4, and my own scripts):** the Open High threats (11–13) are the
  live binary-exploit demo; the Mitigated threats 1–5 are the attacks shown being blocked.
  Each maps to a script in [`src/red-team/`](../src/red-team/).
- **For detection (ML + SIEM):** every threat lists the log event it produces; these are the
  features/labels used by [`src/anomaly-detection/`](../src/anomaly-detection/) and the QRadar
  rules P4 builds from `docs/logging-format.md`.
- **For P1 + P3:** Open threats 18, 23, 24 are the transport-encryption handover items (Redis
  TLS done, Kafka SSL pending); threat 17 is the password-grant hardening.
- **ATT&CK coverage:** see [`attack-mapping.md`](attack-mapping.md) for the full
  threat → ATT&CK technique → detection table.
