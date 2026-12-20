"""Security-focused API tests. Run: cd src/transfer-service && pytest -q
Uses SQLite + fakeredis + a locally generated RSA key standing in for Keycloak."""
import time
import uuid

import fakeredis
import jwt
import pytest
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import rsa
from fastapi.testclient import TestClient

from app.auth import TokenVerifier
from app.config import Settings
from app.main import create_app

ISS = "http://localhost:8080/realms/securepay"
AUD = "securepay-api"
KEY = rsa.generate_private_key(public_exponent=65537, key_size=2048)
PUB = KEY.public_key()
OTHER_KEY = rsa.generate_private_key(public_exponent=65537, key_size=2048)


class LocalVerifier(TokenVerifier):
    def __init__(self, s, r):
        self.s, self.redis = s, r

    def _signing_key(self, token):
        return PUB


class StubPublisher:
    def __init__(self):
        self.events = []

    def publish(self, key, event):
        self.events.append(event)

    def close(self):
        pass


def token(sub="u-alice", user="alice", roles=("user",), key=KEY, alg="RS256", **over):
    now = int(time.time())
    claims = {"iss": ISS, "aud": AUD, "sub": sub, "preferred_username": user, "iat": now,
              "exp": now + 300, "jti": str(uuid.uuid4()), "realm_access": {"roles": list(roles)}}
    claims.update(over)
    pem = key.private_bytes(serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8,
                            serialization.NoEncryption())
    return jwt.encode(claims, pem, algorithm=alg, headers={"kid": "test"})


def H(tok, idem=None):
    h = {"Authorization": f"Bearer {tok}"}
    if idem:
        h["Idempotency-Key"] = idem
    return h


@pytest.fixture
def ctx(tmp_path):
    s = Settings(database_url=f"sqlite:///{tmp_path}/t.db", kafka_enabled=False,
                 transfer_rate_limit_per_min=5, global_rate_limit_per_min=1000)
    r = fakeredis.FakeRedis(decode_responses=True)
    pub = StubPublisher()
    app = create_app(settings=s, redis_client=r, verifier=LocalVerifier(s, r), publisher=pub)
    with TestClient(app) as c:
        yield c, pub


def accounts(c):
    a, b = token(), token(sub="u-bob", user="bob")
    aid = c.get("/api/v1/accounts/me", headers=H(a)).json()["id"]
    bid = c.get("/api/v1/accounts/me", headers=H(b)).json()["id"]
    return a, b, aid, bid


# ---------- authentication ----------
def test_no_token_401(ctx):
    c, _ = ctx
    assert c.get("/api/v1/accounts/me").status_code == 401


@pytest.mark.parametrize("bad", [
    lambda: token(key=OTHER_KEY),                       # forged signature
    lambda: token(exp=int(time.time()) - 600),          # expired
    lambda: token(aud="someone-else"),                  # wrong audience
    lambda: token(iss="http://evil/realms/securepay"),  # wrong issuer
    lambda: jwt.encode({"sub": "x", "iss": ISS, "aud": AUD, "exp": 9999999999, "iat": 1, "jti": "j"},
                       "secret", algorithm="HS256"),    # alg confusion
    lambda: "not.a.jwt",
])
def test_bad_tokens_rejected(ctx, bad):
    c, _ = ctx
    assert c.get("/api/v1/accounts/me", headers=H(bad())).status_code == 401


def test_alg_none_rejected(ctx):
    c, _ = ctx
    t = jwt.encode({"sub": "x", "iss": ISS, "aud": AUD, "exp": 9999999999}, None, algorithm="none")
    assert c.get("/api/v1/accounts/me", headers=H(t)).status_code == 401


def test_logout_revokes_token(ctx):
    c, _ = ctx
    t = token()
    assert c.get("/api/v1/accounts/me", headers=H(t)).status_code == 200
    assert c.post("/api/v1/auth/logout", headers=H(t)).status_code == 204
    assert c.get("/api/v1/accounts/me", headers=H(t)).status_code == 401


# ---------- authorization ----------
def test_admin_requires_role(ctx):
    c, _ = ctx
    assert c.get("/api/v1/admin/transfers", headers=H(token())).status_code == 403
    adm = token(sub="u-aud", user="auditor", roles=("user", "admin"))
    assert c.get("/api/v1/admin/transfers", headers=H(adm)).status_code == 200


def test_bola_other_users_transfer_is_404(ctx):
    c, _ = ctx
    a, b, aid, bid = accounts(c)
    tid = c.post("/api/v1/transfers", headers=H(a, str(uuid.uuid4())),
                 json={"to_account_id": bid, "amount": "1.00"}).json()["id"]
    mallory = token(sub="u-mallory", user="mallory")
    assert c.get(f"/api/v1/transfers/{tid}", headers=H(mallory)).status_code == 404
    assert c.get(f"/api/v1/transfers/{tid}", headers=H(b)).status_code == 200


# ---------- business logic / input validation ----------
def test_transfer_moves_money_and_emits_event(ctx):
    c, pub = ctx
    a, b, aid, bid = accounts(c)
    r = c.post("/api/v1/transfers", headers=H(a, str(uuid.uuid4())),
               json={"to_account_id": bid, "amount": "12.50", "memo": "lunch 50% off"})
    assert r.status_code == 201, r.text
    assert c.get("/api/v1/accounts/me", headers=H(a)).json()["balance"] == "987.50"
    assert c.get("/api/v1/accounts/me", headers=H(b)).json()["balance"] == "1012.50"
    assert pub.events[-1]["amount_cents"] == 1250


@pytest.mark.parametrize("payload", [
    {"amount": "-5.00"},                     # negative
    {"amount": "0"},                         # zero
    {"amount": "1.005"},                     # sub-cent
    {"amount": "1e9"},                       # huge
    {"amount": "NaN"},
    {"memo": "x" * 141},                     # too long
    {"memo": "line1\nFAKE LOG LINE"},        # log injection
    {"memo": "nul\x00byte"},
    {"status": "approved"},                  # mass assignment
    {"from_account_id": str(uuid.uuid4())},  # mass assignment
])
def test_invalid_transfer_rejected(ctx, payload):
    c, _ = ctx
    a, b, aid, bid = accounts(c)
    body = {"to_account_id": bid, "amount": "1.00", **payload}
    r = c.post("/api/v1/transfers", headers=H(a, str(uuid.uuid4())), json=body)
    assert r.status_code == 422, (payload, r.status_code, r.text)
    assert c.get("/api/v1/accounts/me", headers=H(a)).json()["balance"] == "1000.00"


def test_sql_injection_in_path_is_harmless(ctx):
    c, _ = ctx
    a, *_ = accounts(c)
    r = c.get("/api/v1/transfers/1' OR '1'='1", headers=H(a))
    assert r.status_code == 422


def test_insufficient_funds(ctx):
    c, _ = ctx
    a, b, aid, bid = accounts(c)
    r = c.post("/api/v1/transfers", headers=H(a, str(uuid.uuid4())),
               json={"to_account_id": bid, "amount": "1000.01"})
    assert r.status_code == 409


def test_self_transfer_rejected(ctx):
    c, _ = ctx
    a, b, aid, bid = accounts(c)
    r = c.post("/api/v1/transfers", headers=H(a, str(uuid.uuid4())),
               json={"to_account_id": aid, "amount": "1.00"})
    assert r.status_code == 422


def test_idempotency_replay_does_not_double_spend(ctx):
    c, _ = ctx
    a, b, aid, bid = accounts(c)
    k = str(uuid.uuid4())
    r1 = c.post("/api/v1/transfers", headers=H(a, k), json={"to_account_id": bid, "amount": "10.00"})
    r2 = c.post("/api/v1/transfers", headers=H(a, k), json={"to_account_id": bid, "amount": "10.00"})
    assert r1.json()["id"] == r2.json()["id"]
    assert c.get("/api/v1/accounts/me", headers=H(a)).json()["balance"] == "990.00"


def test_missing_idempotency_key_rejected(ctx):
    c, _ = ctx
    a, b, aid, bid = accounts(c)
    r = c.post("/api/v1/transfers", headers=H(a), json={"to_account_id": bid, "amount": "1.00"})
    assert r.status_code == 422


def test_transfer_rate_limit(ctx):
    c, _ = ctx
    a, b, aid, bid = accounts(c)
    codes = [c.post("/api/v1/transfers", headers=H(a, str(uuid.uuid4())),
                    json={"to_account_id": bid, "amount": "0.01"}).status_code for _ in range(7)]
    assert codes[:5] == [201] * 5 and 429 in codes[5:]


# ---------- hardening ----------
def test_security_headers_and_no_leak(ctx):
    c, _ = ctx
    r = c.get("/healthz")
    assert r.headers["X-Content-Type-Options"] == "nosniff"
    assert r.headers["X-Frame-Options"] == "DENY"
    assert "X-Request-ID" in r.headers


def test_body_size_limit(ctx):
    c, _ = ctx
    a, *_ = accounts(c)
    r = c.post("/api/v1/transfers", headers=H(a, str(uuid.uuid4())),
               content=b"{" + b" " * 20000 + b"}")
    assert r.status_code == 413
