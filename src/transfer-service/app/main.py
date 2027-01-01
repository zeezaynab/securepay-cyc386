"""SecurePay transfer-service.

Security controls in this file (map these in the SRD / ASVS checklist):
  - JWT (RS256, iss/aud/exp/jti) on every /api route, RBAC for /admin      ASVS V6/V8
  - Object-level authorization: users only see transfers they're party to   API1:2023 BOLA
  - Strict schemas (extra=forbid), integer cents, positive/max amount        ASVS V2/V5, API3/API6
  - Row locks in id order + DB CHECK constraints -> no double spend / race   CWE-362
  - Idempotency-Key -> replayed requests don't move money twice              CWE-294
  - Per-user + per-IP rate limiting (Redis)                                   API4:2023
  - Body size limit, security headers, no stack traces to clients            ASVS V13/V16
  - Structured security event logging (auth_failure, authz_denied, ...)       ASVS V16, NIST CSF DE.CM
"""
import logging
import time
import uuid
from contextlib import asynccontextmanager

from fastapi import Depends, FastAPI, Header, HTTPException, Query, Request, status
from fastapi.exceptions import RequestValidationError
from fastapi.responses import JSONResponse
from sqlalchemy import or_, select, text
from sqlalchemy.exc import IntegrityError
from sqlalchemy.orm import Session

from . import ratelimit
from .auth import Principal, TokenVerifier, get_principal, require_role
from .config import Settings, get_settings
from .db import Account, Transfer, make_session_factory
from .events import EventPublisher
from .logging_setup import log_event, setup_logging
from .schemas import (AccountOut, TransferCreate, TransferList, TransferOut,
                      cents_to_str)

SECURITY_HEADERS = {
    "X-Content-Type-Options": "nosniff",
    "X-Frame-Options": "DENY",
    "Referrer-Policy": "no-referrer",
    "Content-Security-Policy": "default-src 'none'; frame-ancestors 'none'",
    "Cache-Control": "no-store",
    "Strict-Transport-Security": "max-age=31536000; includeSubDomains",
    "Permissions-Policy": "geolocation=(), camera=(), microphone=()",
    "Cross-Origin-Resource-Policy": "same-origin",
}
DOCS_HEADERS_EXEMPT = ("/docs", "/redoc", "/openapi.json")  # Swagger UI needs scripts
UNLIMITED_PATHS = ("/healthz", "/readyz")


def create_app(settings: Settings | None = None, redis_client=None, verifier=None,
               publisher=None) -> FastAPI:
    s = settings or get_settings()
    setup_logging(s.service_name)

    @asynccontextmanager
    async def lifespan(app: FastAPI):
        engine, SessionLocal = make_session_factory(s.database_url)
        r = redis_client
        if r is None:
            import redis
            r = redis.Redis.from_url(s.redis_url, socket_timeout=2, decode_responses=True)
        app.state.engine = engine
        app.state.SessionLocal = SessionLocal
        app.state.redis = r
        app.state.verifier = verifier or TokenVerifier(s, r)
        app.state.publisher = publisher or EventPublisher(s)
        log_event("service_start", env=s.app_env)
        yield
        app.state.publisher.close()
        engine.dispose()

    docs = s.enable_docs
    app = FastAPI(
        title="SecurePay transfer-service",
        version="0.1.0",
        lifespan=lifespan,
        docs_url="/docs" if docs else None,
        redoc_url=None,
        openapi_url="/openapi.json" if docs else None,
    )
    app.state.settings = s

    # ---------- middleware ----------
    @app.middleware("http")
    async def security_middleware(request: Request, call_next):
        start = time.perf_counter()
        rid = request.headers.get("x-request-id", "")
        try:
            rid = str(uuid.UUID(rid))
        except ValueError:
            rid = str(uuid.uuid4())
        request.state.request_id = rid
        src_ip = request.client.host if request.client else None

        # body size limit (cheap DoS guard)
        cl = request.headers.get("content-length")
        if cl is not None and (not cl.isdigit() or int(cl) > s.max_body_bytes):
            resp = JSONResponse({"detail": "request too large"}, status_code=413)
        elif request.url.path not in UNLIMITED_PATHS and not _ip_allowed(request, s, src_ip):
            log_event("rate_limited", logging.WARNING, scope="ip", src_ip=src_ip, path=request.url.path,
                      request_id=rid)
            resp = JSONResponse({"detail": "too many requests"}, status_code=429,
                                headers={"Retry-After": "60"})
        else:
            resp = await call_next(request)

        for k, v in SECURITY_HEADERS.items():
            if k == "Content-Security-Policy" and request.url.path.startswith(DOCS_HEADERS_EXEMPT):
                continue
            resp.headers.setdefault(k, v)
        resp.headers["X-Request-ID"] = rid

        log_event(
            "http_request",
            request_id=rid,
            src_ip=src_ip,
            user_sub=getattr(request.state, "user_sub", None),
            username=getattr(request.state, "username", None),
            method=request.method,
            path=request.url.path,
            status=resp.status_code,
            latency_ms=round((time.perf_counter() - start) * 1000, 2),
            user_agent=request.headers.get("user-agent", "")[:200],
            bytes_in=int(cl) if cl and cl.isdigit() else 0,
        )
        return resp

    # ---------- error handling: never leak internals ----------
    @app.exception_handler(RequestValidationError)
    async def validation_handler(request: Request, exc: RequestValidationError):
        errors = [{"loc": list(e.get("loc", [])), "msg": e.get("msg", "invalid")} for e in exc.errors()]
        log_event("input_validation_failed", logging.WARNING, request_id=request.state.request_id,
                  user_sub=getattr(request.state, "user_sub", None),
                  src_ip=request.client.host if request.client else None,
                  path=request.url.path, fields=[".".join(map(str, e["loc"])) for e in errors])
        return JSONResponse({"detail": errors}, status_code=422)

    @app.exception_handler(Exception)
    async def unhandled(request: Request, exc: Exception):
        log_event("unhandled_error", logging.ERROR, exc_info=exc,
                  request_id=getattr(request.state, "request_id", None), path=request.url.path)
        return JSONResponse({"detail": "internal error",
                             "request_id": getattr(request.state, "request_id", None)},
                            status_code=500)

    # ---------- dependencies ----------
    def get_db(request: Request):
        db: Session = request.app.state.SessionLocal()
        try:
            yield db
        finally:
            db.close()

    # ---------- health ----------
    @app.get("/healthz", include_in_schema=False)
    def healthz():
        return {"status": "ok"}

    @app.get("/readyz", include_in_schema=False)
    def readyz(request: Request, db: Session = Depends(get_db)):
        try:
            db.execute(text("SELECT 1"))
            request.app.state.redis.ping()
        except Exception:
            return JSONResponse({"status": "unavailable"}, status_code=503)
        return {"status": "ready"}

    # ---------- API ----------
    @app.get("/api/v1/accounts/me", response_model=AccountOut, tags=["accounts"])
    def my_account(p: Principal = Depends(get_principal), db: Session = Depends(get_db)):
        acct = _get_or_create_account(db, p, s)
        return AccountOut(id=acct.id, owner_username=acct.owner_username,
                          balance=cents_to_str(acct.balance_cents))

    @app.post("/api/v1/transfers", response_model=TransferOut, status_code=201, tags=["transfers"])
    def create_transfer(
        body: TransferCreate,
        request: Request,
        idempotency_key: uuid.UUID = Header(..., alias="Idempotency-Key"),
        p: Principal = Depends(get_principal),
        db: Session = Depends(get_db),
    ):
        r = request.app.state.redis
        try:
            ok = ratelimit.allow(r, f"transfer:{p.sub}", s.transfer_rate_limit_per_min)
        except Exception:
            ok = False  # fail closed on money movement
        if not ok:
            log_event("rate_limited", logging.WARNING, scope="user_transfer", user_sub=p.sub,
                      username=p.username, request_id=request.state.request_id)
            raise HTTPException(429, "too many transfers", headers={"Retry-After": "60"})

        amount_cents = int(body.amount * 100)
        if amount_cents > s.max_transfer_cents:
            raise HTTPException(422, "amount exceeds per-transfer limit")
        idem = str(idempotency_key)
        to_id = str(body.to_account_id)

        src = _get_or_create_account(db, p, s)
        replay = db.scalar(select(Transfer).where(Transfer.created_by_sub == p.sub,
                                                  Transfer.idempotency_key == idem))
        if replay is not None:
            log_event("transfer_idempotent_replay", user_sub=p.sub, transfer_id=replay.id,
                      request_id=request.state.request_id)
            return _transfer_out(replay)

        if to_id == src.id:
            raise HTTPException(422, "cannot transfer to own account")

        try:
            # lock both rows in a fixed order -> no deadlock, no double spend
            locked = {a.id: a for a in db.scalars(
                select(Account).where(Account.id.in_(sorted([src.id, to_id])))
                .order_by(Account.id).with_for_update()
                .execution_options(populate_existing=True))}
            if to_id not in locked:
                raise HTTPException(404, "destination account not found")
            s_acct, d_acct = locked[src.id], locked[to_id]
            if s_acct.balance_cents < amount_cents:
                log_event("transfer_rejected", logging.WARNING, reason="insufficient_funds",
                          user_sub=p.sub, amount_cents=amount_cents,
                          request_id=request.state.request_id)
                raise HTTPException(409, "insufficient funds")
            s_acct.balance_cents -= amount_cents
            d_acct.balance_cents += amount_cents
            t = Transfer(from_account_id=s_acct.id, to_account_id=d_acct.id,
                         amount_cents=amount_cents, memo=body.memo,
                         idempotency_key=idem, created_by_sub=p.sub)
            db.add(t)
            db.commit()
        except HTTPException:
            db.rollback()
            raise
        except IntegrityError:
            # concurrent request with the same Idempotency-Key won the race
            db.rollback()
            replay = db.scalar(select(Transfer).where(Transfer.created_by_sub == p.sub,
                                                      Transfer.idempotency_key == idem))
            if replay is None:
                raise
            return _transfer_out(replay)

        event = {
            "type": "transfer.created",
            "transfer_id": t.id,
            "from_account_id": t.from_account_id,
            "to_account_id": t.to_account_id,
            "amount_cents": t.amount_cents,
            "user_sub": p.sub,
            "username": p.username,
            "src_ip": request.client.host if request.client else None,
            "request_id": request.state.request_id,
            "ts": t.created_at.isoformat(),
        }
        request.app.state.publisher.publish(key=t.from_account_id, event=event)
        log_event("transfer_created", user_sub=p.sub, username=p.username, transfer_id=t.id,
                  amount_cents=t.amount_cents, to_account_id=t.to_account_id,
                  request_id=request.state.request_id)
        return _transfer_out(t)

    @app.get("/api/v1/transfers", response_model=TransferList, tags=["transfers"])
    def list_transfers(
        limit: int = Query(20, ge=1, le=100),
        offset: int = Query(0, ge=0, le=10_000),
        p: Principal = Depends(get_principal),
        db: Session = Depends(get_db),
    ):
        acct = _get_or_create_account(db, p, s)
        rows = db.scalars(
            select(Transfer)
            .where(or_(Transfer.from_account_id == acct.id, Transfer.to_account_id == acct.id))
            .order_by(Transfer.created_at.desc()).limit(limit).offset(offset)
        ).all()
        return TransferList(items=[_transfer_out(t) for t in rows], limit=limit, offset=offset)

    @app.get("/api/v1/transfers/{transfer_id}", response_model=TransferOut, tags=["transfers"])
    def get_transfer(transfer_id: uuid.UUID, request: Request,
                     p: Principal = Depends(get_principal), db: Session = Depends(get_db)):
        acct = _get_or_create_account(db, p, s)
        t = db.get(Transfer, str(transfer_id))
        # BOLA guard: same 404 whether it doesn't exist or isn't yours (no enumeration oracle)
        if t is None or acct.id not in (t.from_account_id, t.to_account_id):
            if t is not None:
                log_event("bola_attempt", logging.WARNING, user_sub=p.sub, username=p.username,
                          transfer_id=str(transfer_id), request_id=request.state.request_id,
                          src_ip=request.client.host if request.client else None)
            raise HTTPException(404, "not found")
        return _transfer_out(t)

    @app.get("/api/v1/admin/transfers", response_model=TransferList, tags=["admin"])
    def admin_list(
        limit: int = Query(50, ge=1, le=200),
        offset: int = Query(0, ge=0, le=100_000),
        p: Principal = Depends(require_role("admin")),
        db: Session = Depends(get_db),
    ):
        rows = db.scalars(select(Transfer).order_by(Transfer.created_at.desc())
                          .limit(limit).offset(offset)).all()
        return TransferList(items=[_transfer_out(t) for t in rows], limit=limit, offset=offset)

    @app.post("/api/v1/auth/logout", status_code=204, tags=["auth"])
    def logout(request: Request, p: Principal = Depends(get_principal)):
        request.app.state.verifier.revoke(p)
        log_event("token_revoked", user_sub=p.sub, username=p.username,
                  request_id=request.state.request_id)
        return None

    # receipt renderer: the web entry point for the binary-exploit demo
    from .receipts import router as receipts_router
    app.include_router(receipts_router)

    return app


# ---------- helpers ----------
def _ip_allowed(request: Request, s: Settings, src_ip: str | None) -> bool:
    try:
        return ratelimit.allow(request.app.state.redis, f"ip:{src_ip}", s.global_rate_limit_per_min)
    except Exception:
        return True  # global limiter fails open; money endpoints have their own fail-closed limiter


def _get_or_create_account(db: Session, p: Principal, s: Settings) -> Account:
    acct = db.scalar(select(Account).where(Account.owner_sub == p.sub))
    if acct is not None:
        return acct
    try:
        acct = Account(owner_sub=p.sub, owner_username=p.username[:64],
                       balance_cents=s.starting_balance_cents)
        db.add(acct)
        db.commit()
        log_event("account_created", user_sub=p.sub, username=p.username, account_id=acct.id)
        return acct
    except IntegrityError:
        db.rollback()
        return db.scalar(select(Account).where(Account.owner_sub == p.sub))


def _transfer_out(t: Transfer) -> TransferOut:
    return TransferOut(id=t.id, from_account_id=t.from_account_id, to_account_id=t.to_account_id,
                       amount=cents_to_str(t.amount_cents), memo=t.memo, status=t.status,
                       created_at=t.created_at)


app = create_app()
