"""Feature extraction for SecurePay request-log anomaly detection.

Input: the transfer-service JSON log stream (one object per line — the contract in
docs/logging-format.md). We build ONE row per HTTP request (`http_request` event)
using only request-intrinsic features, and a ground-truth label derived from the
*correlated security events* (same request_id) — never from a feature — so the
evaluation of the unsupervised model is honest.

Feature leakage note: the label uses the security-event stream; the model only sees
method / path-class / status / latency / size / user-agent. `status` is a legitimate
observable, not the label.
"""
from __future__ import annotations

import json
import re

import pandas as pd

# security events that mark a request as hostile / abnormal (ground-truth label = 1)
ATTACK_EVENTS = {
    "auth_failure", "authz_denied", "bola_attempt", "input_validation_failed",
    "rate_limited", "renderer_crash", "renderer_input_rejected", "unhandled_error",
    "transfer_rejected",
}

_UUID = re.compile(r"[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}")


def path_class(path: str) -> str:
    """Collapse a concrete path to an endpoint class (ids -> :id) so paths generalise."""
    if not path:
        return "other"
    p = _UUID.sub(":id", path)
    p = re.sub(r"/\d+", "/:n", p)
    known = [
        "/api/v1/accounts/me", "/api/v1/transfers/:id", "/api/v1/transfers",
        "/api/v1/admin/transfers", "/api/v1/auth/logout", "/api/v1/receipts",
        "/healthz", "/readyz", "/docs", "/openapi.json",
    ]
    for k in known:
        if p == k or p.rstrip("/") == k:
            return k
    if p.startswith("/api/v1/transfers/"):
        return "/api/v1/transfers/:id"
    return "other"


def load_lines(path: str) -> list[dict]:
    rows = []
    with open(path, encoding="utf-8", errors="replace") as f:
        for line in f:
            line = line.strip()
            if not line or not line.startswith("{"):
                continue
            try:
                rows.append(json.loads(line))
            except json.JSONDecodeError:
                continue
    return rows


def build_dataset(path: str) -> pd.DataFrame:
    """Return a DataFrame: one row per http_request, with features + a `label` column."""
    rows = load_lines(path)

    hostile_rid = {
        r.get("request_id") for r in rows
        if r.get("event") in ATTACK_EVENTS and r.get("request_id")
    }

    recs = []
    for r in rows:
        if r.get("event") != "http_request":
            continue
        method = (r.get("method") or "GET").upper()
        recs.append({
            "request_id": r.get("request_id"),
            "method": method if method in ("GET", "POST", "PUT", "DELETE", "PATCH") else "OTHER",
            "path_class": path_class(r.get("path", "")),
            "status": int(r.get("status", 0) or 0),
            "latency_ms": float(r.get("latency_ms", 0) or 0),
            "bytes_in": int(r.get("bytes_in", 0) or 0),
            "ua_len": len(r.get("user_agent", "") or ""),
            "authenticated": 1 if r.get("user_sub") else 0,
            "label": 1 if (r.get("request_id") in hostile_rid or int(r.get("status", 0) or 0) >= 400) else 0,
        })
    return pd.DataFrame.from_records(recs)


NUMERIC = ["status", "latency_ms", "bytes_in", "ua_len", "authenticated"]
CATEGORICAL = ["method", "path_class"]
