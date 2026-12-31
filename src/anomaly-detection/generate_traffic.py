#!/usr/bin/env python3
"""Generate a realistic NORMAL workload against SecurePay, so the anomaly detector
has a legitimate baseline to learn (otherwise every request looks like an attack).

Normal behaviour = authenticated reads (accounts/me, list transfers), a handful of
valid transfers under the rate limit, and a few valid receipt renders. Run this,
then run the Red Team suite, then collect the logs and train.

    python generate_traffic.py --n 120            # ~120 benign requests

Passwords come from docker/keycloak/securepay-realm.json (dev fixture).
"""
from __future__ import annotations

import argparse
import os
import random
import time
import uuid

import requests

HERE = os.path.dirname(os.path.abspath(__file__))
REALM = os.path.join(HERE, "..", "..", "docker", "keycloak", "securepay-realm.json")


def token(kc, user, pw):
    r = requests.post(f"{kc}/realms/securepay/protocol/openid-connect/token", data={
        "grant_type": "password", "client_id": "securepay-web",
        "username": user, "password": pw, "scope": "openid"}, timeout=15)
    r.raise_for_status()
    return r.json()["access_token"]


def main():
    import json
    ap = argparse.ArgumentParser()
    ap.add_argument("--api", default=os.getenv("API", "http://localhost:8000"))
    ap.add_argument("--kc", default=os.getenv("KC", "http://localhost:8080"))
    ap.add_argument("--realm", default=REALM)
    ap.add_argument("--n", type=int, default=120)
    ap.add_argument("--delay", type=float, default=0.6,
                    help="seconds between requests (keep under the 120/min global IP limit)")
    args = ap.parse_args()

    pw = {u["username"]: u["credentials"][0]["value"]
          for u in json.load(open(args.realm, encoding="utf-8"))["users"]}
    v1 = args.api.rstrip("/") + "/api/v1"
    alice = token(args.kc, "alice", pw["alice"])
    bob = token(args.kc, "bob", pw["bob"])
    h_a = {"Authorization": f"Bearer {alice}"}
    h_b = {"Authorization": f"Bearer {bob}"}
    bob_id = requests.get(v1 + "/accounts/me", headers=h_b, timeout=15).json()["id"]
    alice_id = requests.get(v1 + "/accounts/me", headers=h_a, timeout=15).json()["id"]

    actions, transfers = 0, 0
    print(f"generating ~{args.n} benign requests against {args.api} ...")
    while actions < args.n:
        roll = random.random()
        if roll < 0.45:                      # read own account
            who = random.choice([h_a, h_b])
            requests.get(v1 + "/accounts/me", headers=who, timeout=15)
        elif roll < 0.75:                    # list own transfers
            who = random.choice([h_a, h_b])
            requests.get(v1 + "/transfers", headers=who,
                         params={"limit": random.choice([10, 20, 50])}, timeout=15)
        elif roll < 0.9 and transfers < 8:   # a valid transfer (kept under the limit)
            frm, to = random.choice([(h_a, bob_id), (h_b, alice_id)])
            requests.post(v1 + "/transfers", headers={**frm, "Idempotency-Key": str(uuid.uuid4())},
                          json={"to_account_id": to, "amount": f"{random.randint(1,20)}.00",
                                "memo": "monthly"}, timeout=15)
            transfers += 1
        else:                                # a normal receipt render
            who = random.choice([h_a, h_b])
            requests.post(v1 + "/receipts", headers=who,
                          json={"memo": random.choice(["invoice 42", "rent", "thanks"])}, timeout=15)
        actions += 1
        time.sleep(args.delay)
    print(f"done: {actions} benign requests ({transfers} transfers)")


if __name__ == "__main__":
    main()
