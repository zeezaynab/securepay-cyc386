"""Tests for the /receipts endpoint and the binary-exploit mitigation.

These build the real C binaries into a temp dir (needs gcc + make) and drive them
through the API. If gcc/make are missing, the module is skipped.
"""
import os
import shutil
import subprocess
import uuid
from pathlib import Path

import pytest
from fastapi.testclient import TestClient

from app.config import Settings
from app.main import create_app
from test_api import LocalVerifier, token, H  # reuse the auth test harness

import fakeredis

RENDERER_SRC = Path(__file__).resolve().parents[2] / "receipt-renderer"
_toolchain = shutil.which("gcc") and shutil.which("make")


@pytest.fixture(scope="module")
def binaries(tmp_path_factory):
    if not _toolchain:
        pytest.skip("gcc/make not available")
    out = tmp_path_factory.mktemp("renderer")
    subprocess.run(["make", "-C", str(RENDERER_SRC)], check=True, capture_output=True)
    for name in ("receipt-renderer-vuln", "receipt-renderer-safe"):
        shutil.copy(RENDERER_SRC / name, out / name)
        os.chmod(out / name, 0o555)
    return str(out)


@pytest.fixture
def client(tmp_path, binaries, monkeypatch):
    monkeypatch.setenv("RENDERER_BIN_DIR", binaries)
    s = Settings(database_url=f"sqlite:///{tmp_path}/t.db", kafka_enabled=False)
    r = fakeredis.FakeRedis(decode_responses=True)
    app = create_app(settings=s, redis_client=r, verifier=LocalVerifier(s, r),
                     publisher=type("P", (), {"publish": lambda *a, **k: None, "close": lambda s: None})())
    with TestClient(app) as c:
        yield c


def _post(c, memo):
    return c.post("/api/v1/receipts", headers=H(token()), json={"memo": memo})


def test_receipt_requires_auth(client):
    assert client.post("/api/v1/receipts", json={"memo": "hi"}).status_code == 401


def test_safe_renders_normal(client, monkeypatch):
    monkeypatch.setenv("RENDERER_MODE", "safe")
    r = _post(client, "lunch payment")
    assert r.status_code == 200
    assert "Memo: lunch payment" in r.json()["rendered"]
    assert r.json()["renderer_mode"] == "safe"


def test_safe_blocks_format_string(client, monkeypatch):
    monkeypatch.setenv("RENDERER_MODE", "safe")
    r = _post(client, "%p.%p.%p.%p")
    # printed literally, no leak (no hex pointer in output)
    assert r.status_code == 200
    assert "0x" not in r.json()["rendered"]
    assert "%p.%p.%p.%p" in r.json()["rendered"]


def test_safe_rejects_overflow(client, monkeypatch):
    monkeypatch.setenv("RENDERER_MODE", "safe")
    r = _post(client, "A" * 200)
    assert r.status_code == 422  # rejected, not crashed


def test_vuln_crashes_on_overflow(client, monkeypatch):
    """The whole point of the demo: the vulnerable binary crashes server-side."""
    monkeypatch.setenv("RENDERER_MODE", "vuln")
    r = _post(client, "A" * 200)
    assert r.status_code == 500  # child killed by SIGSEGV -> logged as renderer_crash


def test_vuln_leaks_via_format_string(client, monkeypatch):
    monkeypatch.setenv("RENDERER_MODE", "vuln")
    r = _post(client, "%p." * 8)
    assert r.status_code == 200
    assert "0x" in r.json()["rendered"]  # leaked pointers
