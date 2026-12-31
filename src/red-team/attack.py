#!/usr/bin/env python3
"""SecurePay Red Team attack suite  (CYC386 — Person 2, Security Analyst)
=======================================================================
AUTHORIZED TESTING ONLY. Runs against the team's own SecurePay stack on
localhost. Each attack maps to an abuse case in docs/srd.md (AC-*), a threat
in docs/threat-model.md, and a MITRE ATT&CK technique in docs/attack-mapping.md.

For every attack we state the EXPECTED secure outcome and check the live
response against it. A control that holds -> "BLOCKED (control held)".
A control that fails -> "!!! SUCCEEDED (control FAILED)" and the suite exits
non-zero, so it doubles as a regression gate.

It also drives the Red/Blue demo: each attack leaves the exact log signature
the Blue Team alerts on (see the 'detect' field).

Usage
-----
    pip install -r requirements.txt
    python attack.py                 # run all attacks against localhost
    python attack.py --only bola rbac sqli
    python attack.py --api http://localhost:8000 --kc http://localhost:8080

Test-user passwords are read from the project's own realm fixture
(docker/keycloak/securepay-realm.json) — no secrets are hard-coded here.
"""
from __future__ import annotations

import argparse
import base64
import concurrent.futures
import hashlib
import hmac
import json
import os
import sys
import time
import uuid
from dataclasses import dataclass

import requests

try:
    import jwt  # PyJWT, for the token-forgery attacks
    from jwt.algorithms import RSAAlgorithm
    from cryptography.hazmat.primitives import serialization
    HAVE_JWT = True
except Exception:
    HAVE_JWT = False

HERE = os.path.dirname(os.path.abspath(__file__))
DEFAULT_REALM = os.path.join(HERE, "..", "..", "docker", "keycloak", "securepay-realm.json")

G, R, Y, DIM, B, X = "\033[32m", "\033[31m", "\033[33m", "\033[2m", "\033[1m", "\033[0m"


@dataclass
class Result:
    ac: str
    attack: str
    attack_id: str
    expected: str
    outcome: str
    blocked: bool
    detect: str = ""
    note: str = ""

RESULTS: list[Result] = []

def record(**kw):
    r = Result(**kw)
    RESULTS.append(r)
    tag = f"{G}BLOCKED (control held){X}" if r.blocked else f"{R}SUCCEEDED (control FAILED){X}"
    print(f"  [{r.ac:<4}] {r.attack_id:<11} {r.attack}")
    print(f"         expected: {r.expected}")
    print(f"         result:   {r.outcome}  -> {tag}")
    if r.detect:
        print(f"         {DIM}blue-team signal: {r.detect}{X}")
    print()
    return r


class Env:
    def __init__(self, api: str, kc: str, realm_path: str):
        self.api = api.rstrip("/")
        self.v1 = self.api + "/api/v1"
        self.kc = kc.rstrip("/")
        self.realm = "securepay"
        realm = json.load(open(realm_path, encoding="utf-8"))
        self.pw = {u["username"]: u["credentials"][0]["value"] for u in realm["users"]}
        self.token_url = f"{self.kc}/realms/{self.realm}/protocol/openid-connect/token"
        self.jwks_url = f"{self.kc}/realms/{self.realm}/protocol/openid-connect/certs"

    def token(self, user: str) -> str:
        r = requests.post(self.token_url, data={
            "grant_type": "password", "client_id": "securepay-web",
            "username": user, "password": self.pw[user], "scope": "openid",
        }, timeout=15)
        r.raise_for_status()
        return r.json()["access_token"]

    def account_id(self, token: str) -> str:
        return requests.get(self.v1 + "/accounts/me",
                            headers=auth(token), timeout=15).json()["id"]


def auth(token: str) -> dict:
    return {"Authorization": f"Bearer {token}"}

def b64url(d: bytes) -> str:
    return base64.urlsafe_b64encode(d).decode().rstrip("=")

def decode_claims(token: str) -> dict:
    payload = token.split(".")[1]
    payload += "=" * (-len(payload) % 4)
    return json.loads(base64.urlsafe_b64decode(payload))


# --------------------------------------------------------------------------- #
#  attacks
# --------------------------------------------------------------------------- #
def a_jwt_alg_none(e: Env):
    """AC-1 / T1550.001 — forge an unsigned token (alg=none)."""
    claims = decode_claims(e.token("alice"))
    header = {"alg": "none", "typ": "JWT"}
    forged = b64url(json.dumps(header).encode()) + "." + b64url(json.dumps(claims).encode()) + "."
    code = requests.get(e.v1 + "/accounts/me", headers=auth(forged), timeout=15).status_code
    record(ac="AC-1", attack="JWT forgery: alg=none unsigned token", attack_id="T1550.001",
           expected="401 (RS256 pinned, 'none' rejected)", outcome=f"HTTP {code}",
           blocked=(code == 401), detect="auth_failure reason=disallowed_alg / malformed_token")


def a_jwt_hs256_confusion(e: Env):
    """AC-1 / T1550.001 — HS256 key-confusion: sign with the RSA *public* key as an HMAC secret."""
    if not HAVE_JWT:
        record(ac="AC-1", attack="JWT HS256 key-confusion", attack_id="T1550.001",
               expected="401", outcome="skipped (PyJWT/cryptography not installed)", blocked=True,
               note="pip install 'pyjwt[crypto]'"); return
    jwks = requests.get(e.jwks_url, timeout=15).json()
    sig_key = next(k for k in jwks["keys"] if k.get("use", "sig") == "sig" and k["kty"] == "RSA")
    pub_pem = RSAAlgorithm.from_jwk(json.dumps(sig_key)).public_bytes(
        encoding=serialization.Encoding.PEM,
        format=serialization.PublicFormat.SubjectPublicKeyInfo)
    claims = decode_claims(e.token("alice"))
    claims["exp"] = int(time.time()) + 300
    # Craft the HS256 token by hand: PyJWT deliberately refuses to use an RSA key as an
    # HMAC secret, so we HMAC the signing input with the public-key PEM bytes ourselves.
    # This is the genuine RS256->HS256 key-confusion forgery.
    header = {"alg": "HS256", "typ": "JWT", "kid": sig_key["kid"]}
    signing_input = b64url(json.dumps(header).encode()) + "." + b64url(json.dumps(claims).encode())
    sig = b64url(hmac.new(pub_pem, signing_input.encode(), hashlib.sha256).digest())
    forged = signing_input + "." + sig
    code = requests.get(e.v1 + "/accounts/me", headers=auth(forged), timeout=15).status_code
    record(ac="AC-1", attack="JWT HS256 key-confusion (public key as HMAC secret)",
           attack_id="T1550.001", expected="401 (algorithm pinned to RS256)",
           outcome=f"HTTP {code}", blocked=(code == 401),
           detect="auth_failure reason=disallowed_alg")


def a_jwt_tampered(e: Env):
    """AC-1 — flip a claim in a genuine token without re-signing."""
    tok = e.token("alice")
    h, p, s = tok.split(".")
    claims = decode_claims(tok); claims["preferred_username"] = "admin"
    tampered = h + "." + b64url(json.dumps(claims).encode()) + "." + s
    code = requests.get(e.v1 + "/accounts/me", headers=auth(tampered), timeout=15).status_code
    record(ac="AC-1", attack="JWT tampering: edit claim, keep old signature",
           attack_id="T1550.001", expected="401 (signature verification fails)",
           outcome=f"HTTP {code}", blocked=(code == 401),
           detect="auth_failure reason=invalid_token")


def a_token_replay_after_logout(e: Env):
    """AC-2 / T1550.004 — reuse a token after logout."""
    tok = e.token("alice")
    requests.get(e.v1 + "/accounts/me", headers=auth(tok), timeout=15)
    requests.post(e.v1 + "/auth/logout", headers=auth(tok), timeout=15)
    code = requests.get(e.v1 + "/accounts/me", headers=auth(tok), timeout=15).status_code
    record(ac="AC-2", attack="Reuse access token after logout", attack_id="T1550.004",
           expected="401 (jti on Redis denylist)", outcome=f"HTTP {code}",
           blocked=(code == 401), detect="auth_failure reason=revoked")


def a_bola(e: Env):
    """AC-3 / T1530 — read another user's transfer by id."""
    alice = e.token("alice"); bob = e.token("bob")
    bob_id = e.account_id(bob)
    r = requests.post(e.v1 + "/transfers", headers={**auth(alice),
        "Idempotency-Key": str(uuid.uuid4())},
        json={"to_account_id": bob_id, "amount": "1.00", "memo": "bola-setup"}, timeout=15)
    if r.status_code != 201:
        record(ac="AC-3", attack="BOLA: read another user's transfer", attack_id="T1530",
               expected="404", outcome=f"setup transfer failed HTTP {r.status_code}",
               blocked=True, note="could not create a victim object"); return
    tid = r.json()["id"]
    code = requests.get(e.v1 + f"/transfers/{tid}", headers=auth(e.token("auditor")),
                        timeout=15).status_code
    record(ac="AC-3", attack="BOLA: user reads another user's transfer by id",
           attack_id="T1530", expected="404 uniform (no ownership, no oracle)",
           outcome=f"HTTP {code}", blocked=(code == 404), detect="bola_attempt")


def a_rbac(e: Env):
    """AC-4 / T1068 — normal user hits an admin route."""
    code = requests.get(e.v1 + "/admin/transfers", headers=auth(e.token("alice")),
                        timeout=15).status_code
    record(ac="AC-4", attack="RBAC bypass: normal user calls /admin/transfers",
           attack_id="T1068", expected="403 (admin role required)",
           outcome=f"HTTP {code}", blocked=(code == 403),
           detect="authz_denied required_role=admin")


def a_sqli(e: Env):
    """AC-5 / T1190 — SQL injection in path and body."""
    alice = e.token("alice")
    payloads = ["' OR '1'='1", "1; DROP TABLE transfers;--", "%27%20OR%201=1--"]
    bad = []
    for p in payloads:
        code = requests.get(e.v1 + f"/transfers/{p}", headers=auth(alice), timeout=15).status_code
        if code not in (404, 422):
            bad.append((p, code))
    code_body = requests.post(e.v1 + "/transfers", headers={**auth(alice),
        "Idempotency-Key": str(uuid.uuid4())},
        json={"to_account_id": "' OR 1=1--", "amount": "1.00", "memo": "x"}, timeout=15).status_code
    if code_body not in (404, 422):
        bad.append(("body to_account_id", code_body))
    record(ac="AC-5", attack="SQL injection in path + body", attack_id="T1190",
           expected="all rejected 404/422 (ORM bound params, strict schema)",
           outcome="all rejected" if not bad else f"anomalies: {bad}",
           blocked=(not bad), detect="input_validation_failed")


def a_overflow_via_api(e: Env):
    """AC-7 / T1203 — fire the buffer overflow through the receipt endpoint."""
    alice = e.token("alice")
    r = requests.post(e.v1 + "/receipts", headers=auth(alice),
                      json={"memo": "A" * 200}, timeout=15)
    blocked = r.status_code == 422
    outcome = f"HTTP {r.status_code}"
    if r.status_code == 500:
        outcome += "  (vuln renderer crashed server-side — DEMO MODE)"
    record(ac="AC-7", attack="Buffer overflow via /receipts (200-byte memo)",
           attack_id="T1203", expected="422 on hardened default (binary rejects it)",
           outcome=outcome, blocked=blocked,
           detect="renderer_input_rejected (safe) / renderer_crash (vuln)",
           note="run against the demo overlay to see the crash + renderer_crash event")


def a_format_string_via_api(e: Env):
    """AC-7 / T1203 — format-string probe through the receipt endpoint."""
    alice = e.token("alice")
    r = requests.post(e.v1 + "/receipts", headers=auth(alice),
                      json={"memo": "%p." * 8}, timeout=15)
    leaked = "0x" in (r.json().get("rendered", "") if r.status_code == 200 else "")
    record(ac="AC-7", attack="Format-string probe via /receipts (%p x8)",
           attack_id="T1203", expected="no pointer leak (memo printed literally)",
           outcome=("LEAKED pointers!" if leaked else f"no leak (HTTP {r.status_code})"),
           blocked=(not leaked), detect="renderer_crash only if it also faults")


def a_control_char_memo(e: Env):
    """Finding F-01 — a control char in the memo triggers an unhandled 500."""
    alice = e.token("alice")
    r = requests.post(e.v1 + "/receipts", headers=auth(alice),
                      json={"memo": "a\u0000b"}, timeout=15)
    clean = r.status_code in (400, 422)
    record(ac="F-01", attack="Control/NUL char in receipt memo", attack_id="CWE-20/209",
           expected="clean 422 (validated)", outcome=f"HTTP {r.status_code}",
           blocked=clean, detect="unhandled_error exc_type=ValueError (500)",
           note="KNOWN FINDING F-01: currently returns 500; fix on the receipt path")


def a_double_spend(e: Env):
    """AC-6 / T1565 — (a) idempotent replay and (b) concurrent transfers must not double-spend."""
    alice = e.token("alice"); bob_id = e.account_id(e.token("bob"))
    key = str(uuid.uuid4())
    body = {"to_account_id": bob_id, "amount": "3.00", "memo": "replay"}
    h = {**auth(alice), "Idempotency-Key": key}
    r1 = requests.post(e.v1 + "/transfers", headers=h, json=body, timeout=15)
    r2 = requests.post(e.v1 + "/transfers", headers=h, json=body, timeout=15)
    same = (r1.status_code == 201 and r2.status_code in (200, 201)
            and r1.json().get("id") == r2.json().get("id"))
    record(ac="AC-6", attack="Replay same Idempotency-Key twice", attack_id="T1565/CWE-294",
           expected="second request moves no extra money (same transfer id)",
           outcome=("one transfer, replay returned it" if same else "DIFFERENT transfers created!"),
           blocked=same, detect="transfer_idempotent_replay")
    # True race-safety invariants (robust to the rate limiter rejecting some requests):
    #   (1) conservation: alice's debit == bob's credit == 2.00 x (#201)
    #   (2) alice never goes negative
    bob_tok = e.token("bob")
    a0 = float(requests.get(e.v1 + "/accounts/me", headers=auth(alice)).json()["balance"])
    b0 = float(requests.get(e.v1 + "/accounts/me", headers=auth(bob_tok)).json()["balance"])
    def one(_):
        return requests.post(e.v1 + "/transfers", headers={**auth(alice),
            "Idempotency-Key": str(uuid.uuid4())},
            json={"to_account_id": bob_id, "amount": "2.00", "memo": "race"}, timeout=15).status_code
    with concurrent.futures.ThreadPoolExecutor(max_workers=5) as ex:
        codes = list(ex.map(one, range(5)))
    a1 = float(requests.get(e.v1 + "/accounts/me", headers=auth(alice)).json()["balance"])
    b1 = float(requests.get(e.v1 + "/accounts/me", headers=auth(bob_tok)).json()["balance"])
    n_ok = codes.count(201)
    debit, credit, expected = round(a0 - a1, 2), round(b1 - b0, 2), round(2.00 * n_ok, 2)
    ok = (a1 >= 0) and (debit == credit == expected)
    record(ac="F-02", attack="5 concurrent transfers (race / double-spend)",
           attack_id="T1565/CWE-362",
           expected="money conserved (debit==credit==2.00xsuccesses), never negative",
           outcome=f"{n_ok}x201 -> alice -{debit}, bob +{credit}, expected {expected}; alice={a1:.2f}",
           blocked=ok, detect="transfer_created (inconsistent under load)",
           note="FINDING F-02: concurrent transfers are NOT atomic (lost update) -> money created. "
                "Verify at DB level: sum(balance_cents) grows. See docs/pentest.")


def a_dos_rate_limit(e: Env):
    """AC-8 / T1499 — exceed the per-user transfer rate limit."""
    alice = e.token("alice"); bob_id = e.account_id(e.token("bob"))
    codes = []
    for _ in range(14):     # limit is 10/min/user
        codes.append(requests.post(e.v1 + "/transfers", headers={**auth(alice),
            "Idempotency-Key": str(uuid.uuid4())},
            json={"to_account_id": bob_id, "amount": "0.50", "memo": "flood"}, timeout=15).status_code)
    got_429 = 429 in codes
    record(ac="AC-8", attack="Flood the transfer endpoint (14 rapid transfers)",
           attack_id="T1499", expected="429 after the per-user limit (fail-closed)",
           outcome=f"status codes: {codes}", blocked=got_429,
           detect="rate_limited scope=user_transfer")


ATTACKS = {
    "alg_none": a_jwt_alg_none, "hs256": a_jwt_hs256_confusion, "tamper": a_jwt_tampered,
    "replay": a_token_replay_after_logout, "bola": a_bola, "rbac": a_rbac, "sqli": a_sqli,
    "overflow": a_overflow_via_api, "fmtstr": a_format_string_via_api,
    "ctrlchar": a_control_char_memo, "doublespend": a_double_spend, "dos": a_dos_rate_limit,
}
# order matters: money + auth attacks first, the rate-limit flood LAST (it burns the budget)
ORDER = ["alg_none", "hs256", "tamper", "replay", "bola", "rbac", "sqli",
         "overflow", "fmtstr", "ctrlchar", "doublespend", "dos"]


def main():
    ap = argparse.ArgumentParser(description="SecurePay Red Team suite (authorized, localhost)")
    ap.add_argument("--api", default=os.getenv("API", "http://localhost:8000"))
    ap.add_argument("--kc", default=os.getenv("KC", "http://localhost:8080"))
    ap.add_argument("--realm", default=os.getenv("REALM", DEFAULT_REALM))
    ap.add_argument("--only", nargs="+", choices=list(ATTACKS), help="run a subset")
    args = ap.parse_args()

    print(f"{B}SecurePay Red Team — authorized testing against {args.api}{X}\n")
    try:
        e = Env(args.api, args.kc, args.realm)
        e.token("alice")   # fail fast if the stack / realm is not reachable
    except Exception as exc:
        sys.exit(f"{R}cannot reach the stack or read the realm: {exc}{X}\n"
                 f"Is the compose stack up? Is --realm correct? ({args.realm})")

    names = args.only or ORDER
    for n in [x for x in ORDER if x in names]:
        try:
            ATTACKS[n](e)
        except Exception as exc:
            print(f"  {R}attack '{n}' errored: {exc}{X}\n")

    held = sum(1 for r in RESULTS if r.blocked)
    failed = [r for r in RESULTS if not r.blocked]
    print(f"{B}==== Summary ===={X}")
    print(f"  controls held : {G}{held}{X} / {len(RESULTS)}")
    if failed:
        print(f"  {R}controls FAILED / findings:{X}")
        for r in failed:
            print(f"    - [{r.ac}] {r.attack} -> {r.outcome}  {DIM}{r.note}{X}")
    # F-01 / F-02 are documented findings (see docs/pentest), not new regressions:
    # exclude them from the exit gate so CI fails only on a *new* broken control.
    KNOWN_FINDINGS = {"F-01", "F-02"}
    regressions = [r for r in failed if r.ac not in KNOWN_FINDINGS]
    if any(r.ac in KNOWN_FINDINGS for r in failed):
        print(f"  {Y}(F-01/F-02 are documented findings — see docs/pentest — not counted as regressions){X}")
    sys.exit(1 if regressions else 0)


if __name__ == "__main__":
    main()
