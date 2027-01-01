"""Receipt rendering endpoint -> calls the C receipt-renderer binary.

This is the WEB ENTRY POINT for the binary-exploit demo: a memo submitted over
HTTP is handed to a native binary. The binary is invoked with an argument vector
and NO shell (shell=False), so there is no command injection -- the only attack
surface is the C program's own memory handling.

RENDERER_MODE selects which build runs:
  safe  (default) -> receipt-renderer-safe  (hardened; input validated, bounded)
  vuln            -> receipt-renderer-vuln  (Red Team target; DEMO ONLY)

A crash of the child process (SIGSEGV from the overflow) is caught here and
logged as `renderer_crash` -- the high-value signal P4 alerts on in QRadar/Falco.
"""
import logging
import os
import shutil
import signal
import subprocess
import unicodedata

from fastapi import APIRouter, Depends, HTTPException, Request
from pydantic import BaseModel, ConfigDict, Field, field_validator

from .auth import Principal, get_principal
from .logging_setup import log_event

router = APIRouter(prefix="/api/v1", tags=["receipts"])


def _resolve_renderer() -> tuple[str, str]:
    """Return (mode, binary_path), read from the environment at call time."""
    mode = os.getenv("RENDERER_MODE", "safe").lower()
    mode = "vuln" if mode == "vuln" else "safe"
    bin_dir = os.getenv("RENDERER_BIN_DIR", "/usr/local/bin")
    return mode, os.path.join(bin_dir, f"receipt-renderer-{mode}")


class ReceiptRequest(BaseModel):
    model_config = ConfigDict(extra="forbid", str_strip_whitespace=False)
    memo: str = Field(..., max_length=4096)  # intentionally loose: let the binary meet the attack

    @field_validator("memo")
    @classmethod
    def no_control_chars(cls, v: str) -> str:
        if any(unicodedata.category(ch).startswith("C") for ch in v):
            raise ValueError("memo contains control characters")
        return v


class ReceiptResponse(BaseModel):
    rendered: str
    renderer_mode: str


@router.post("/receipts", response_model=ReceiptResponse)
def render_receipt(body: ReceiptRequest, request: Request,
                   p: Principal = Depends(get_principal)):
    rid = getattr(request.state, "request_id", None)
    mode, binary = _resolve_renderer()
    if not os.path.exists(binary):
        log_event("renderer_missing", logging.ERROR, binary=binary, request_id=rid)
        raise HTTPException(503, "receipt renderer unavailable")

    try:
        proc = subprocess.run(
            [binary, body.memo],        # argv form, shell=False -> no command injection
            capture_output=True, timeout=5, check=False,
        )
    except subprocess.TimeoutExpired:
        log_event("renderer_timeout", logging.ERROR, user_sub=p.sub, request_id=rid)
        raise HTTPException(504, "receipt rendering timed out")

    if proc.returncode < 0:
        # child killed by a signal -> the binary crashed (overflow in the vuln build)
        sig = -proc.returncode
        try:
            signame = signal.Signals(sig).name
        except ValueError:
            signame = f"signal {sig}"
        log_event("renderer_crash", logging.ERROR, user_sub=p.sub, username=p.username,
                  signal=signame, renderer_mode=mode, memo_len=len(body.memo),
                  src_ip=request.client.host if request.client else None, request_id=rid)
        raise HTTPException(500, "receipt rendering failed")

    if proc.returncode != 0:
        # safe build rejects over-long / bad input with a non-zero code
        log_event("renderer_input_rejected", logging.WARNING, user_sub=p.sub,
                  exit_code=proc.returncode, renderer_mode=mode,
                  memo_len=len(body.memo), request_id=rid)
        raise HTTPException(422, "receipt could not be rendered")

    return ReceiptResponse(rendered=proc.stdout.decode(errors="replace"),
                           renderer_mode=mode)


def renderer_status() -> dict:
    mode, binary = _resolve_renderer()
    return {"mode": mode, "binary": binary, "present": os.path.exists(binary),
            "gcc_available": shutil.which("gcc") is not None}
