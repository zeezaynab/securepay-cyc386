# SecurePay — Red Team attack suite (Person 2)

**Authorized testing only.** These scripts attack the team's **own** SecurePay stack on
`localhost`. They are the offensive half of the Red/Blue demo and a security regression gate.

Each attack maps to an abuse case (`docs/srd.md`, `AC-*`), a STRIDE threat
(`docs/threat-model.md`), and a MITRE ATT&CK technique (`docs/attack-mapping.md`), and prints
the **Blue-Team log signal** it produces so you can show detection live.

## Run

```bash
# 1. the SecurePay stack must be up and healthy
docker compose up -d && docker compose ps

# 2. install and run (from the repo root)
cd src/red-team
python -m venv .venv && . .venv/bin/activate      # Windows: .venv\Scripts\activate
pip install -r requirements.txt
python attack.py
```

Options: `--only bola rbac sqli …`, `--api`, `--kc`, `--realm`. Test-user passwords are read
from `docker/keycloak/securepay-realm.json` — nothing is hard-coded.

## What it runs

| Attack | AC | ATT&CK | Expected (secure) | Detects via |
|---|---|---|---|---|
| `alg_none` — unsigned JWT | AC-1 | T1550.001 | 401 | `auth_failure disallowed_alg` |
| `hs256` — key confusion | AC-1 | T1550.001 | 401 | `auth_failure disallowed_alg` |
| `tamper` — edited claim | AC-1 | T1550.001 | 401 | `auth_failure invalid_token` |
| `replay` — token after logout | AC-2 | T1550.004 | 401 | `auth_failure revoked` |
| `bola` — read others' transfer | AC-3 | T1530 | 404 | `bola_attempt` |
| `rbac` — user hits /admin | AC-4 | T1068 | 403 | `authz_denied` |
| `sqli` — path + body | AC-5 | T1190 | 404/422 | `input_validation_failed` |
| `overflow` — 200-byte memo | AC-7 | T1203 | 422 (safe) / 500 (vuln) | `renderer_input_rejected` / `renderer_crash` |
| `fmtstr` — `%p` memo | AC-7 | T1203 | no leak | — |
| `ctrlchar` — NUL in memo | F-01 | CWE-20 | 422 **(currently 500 — finding)** | `unhandled_error` |
| `doublespend` — replay + race | AC-6 | T1565 | money conserved | `transfer_idempotent_replay` |
| `dos` — flood transfers | AC-8 | T1499 | 429 | `rate_limited user_transfer` |

## Exit code

`0` = every control held (and only the known finding **F-01** is flagged, which is excluded
from the gate). Non-zero = a real regression — a control that should have blocked an attack
did not. Suitable for the P3 CI pipeline.

## Live demo (Red → Blue)

```bash
# switch the API to the VULNERABLE renderer, attack it, show detection, restore
docker compose -f docker-compose.yml -f docker-compose.demo.yml up -d --build transfer-service
python attack.py --only overflow fmtstr          # overflow now crashes the child -> HTTP 500
docker compose logs --tail 20 transfer-service | grep renderer_crash
docker compose up -d --build transfer-service     # restore hardened default
```

See `docs/pentest/` for the ZAP DAST results and the full findings report.
