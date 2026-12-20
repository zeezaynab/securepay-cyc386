# Log format (contract for P2 – ML, and P4 – QRadar / Loki / Falco)

Every service writes **one JSON object per line to stdout**. Do not parse free text; parse these fields.
If you need a new field, ask P1 — don't rename existing ones.

## Common fields (every line)

| Field | Type | Example |
|---|---|---|
| `ts` | ISO-8601 UTC, ms | `2026-12-21T10:15:02.123+00:00` |
| `level` | `INFO` / `WARNING` / `ERROR` | `WARNING` |
| `service` | string | `transfer-service`, `audit-consumer` |
| `event` | string (see below) | `auth_failure` |
| `request_id` | UUID | correlates API line ↔ Kafka event ↔ audit line |
| `src_ip` | string | `172.18.0.1` |
| `user_sub` | Keycloak user id, nullable | `8f0c…` |
| `username` | nullable | `alice` |

Secrets are never logged (`authorization`, `password`, `token`, … are redacted).

## Events

| `event` | Level | Extra fields | Suggested use |
|---|---|---|---|
| `http_request` | INFO | `method, path, status, latency_ms, user_agent, bytes_in` | ML features (rate, error ratio, latency, path entropy) |
| `auth_failure` | WARNING | `reason` (`missing_token, malformed_token, disallowed_alg, unknown_kid, expired, bad_audience, bad_issuer, invalid_token, revoked, revocation_check_unavailable`), `method, path` | QRadar: ≥10 per IP in 1 min → brute force / token forgery offense. `disallowed_alg` = JWT attack, alert on 1 |
| `authz_denied` | WARNING | `required_role, path` | Privilege-escalation attempt (MITRE T1068 / T1078) |
| `bola_attempt` | WARNING | `transfer_id` | User requested another user's object (API1 BOLA). Alert on ≥3 per user per 5 min |
| `input_validation_failed` | WARNING | `path, fields[]` | Fuzzing / injection probing (ZAP shows up here) |
| `rate_limited` | WARNING | `scope` (`ip`, `user_transfer`) | DoS / automation |
| `transfer_created` | INFO | `transfer_id, amount_cents, to_account_id` | ML: amount, frequency, new recipient |
| `transfer_rejected` | WARNING | `reason, amount_cents` | Many `insufficient_funds` = account probing |
| `transfer_idempotent_replay` | INFO | `transfer_id` | Replay attempts |
| `token_revoked` | INFO | – | Logout |
| `account_created` | INFO | `account_id` | – |
| `unhandled_error` | ERROR | `exc_type, stack` | Any spike = possible exploit attempt |
| `audit_transfer` (audit-consumer) | INFO | `transfer_id, amount_cents, from_account_id, to_account_id, risk_flags[]` (`high_value`), `event_ts, partition, offset` | Immutable audit trail; label source for ML |
| `audit_invalid_event` (audit-consumer) | WARNING | `error, partition, offset` | Tampered / poisoned Kafka message |

Coming Tuesday from `receipt-renderer`: `renderer_crash` (signal, exit code) and `renderer_input_rejected` — high-value signals for the binary-exploit demo.
