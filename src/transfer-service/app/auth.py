"""JWT bearer authentication against Keycloak (OIDC) + RBAC + token revocation in Redis.

Defends against: alg=none / HS256 key-confusion (RS256 pinned), forged issuer/audience,
expired or replayed-after-logout tokens (jti denylist), and missing roles.
"""
import logging
import time
from dataclasses import dataclass, field

import jwt
from fastapi import Depends, HTTPException, Request, status
from fastapi.security import HTTPAuthorizationCredentials, HTTPBearer
from jwt import PyJWKClient

from .config import Settings
from .logging_setup import log_event

ALLOWED_ALGS = ["RS256"]
_bearer = HTTPBearer(auto_error=False)


@dataclass
class Principal:
    sub: str
    username: str
    roles: set[str] = field(default_factory=set)
    jti: str = ""
    exp: int = 0


class AuthError(Exception):
    def __init__(self, reason: str):
        self.reason = reason


class TokenVerifier:
    def __init__(self, settings: Settings, redis_client):
        self.s = settings
        self.redis = redis_client
        self._jwks = PyJWKClient(settings.oidc_jwks_url, cache_keys=True, lifespan=300, timeout=5)

    def _signing_key(self, token: str):
        return self._jwks.get_signing_key_from_jwt(token).key

    def verify(self, token: str) -> Principal:
        try:
            header = jwt.get_unverified_header(token)
        except jwt.PyJWTError:
            raise AuthError("malformed_token")
        if header.get("alg") not in ALLOWED_ALGS:
            raise AuthError("disallowed_alg")
        try:
            key = self._signing_key(token)
        except jwt.PyJWKClientError:
            raise AuthError("unknown_kid")
        try:
            claims = jwt.decode(
                token,
                key,
                algorithms=ALLOWED_ALGS,
                audience=self.s.oidc_audience,
                issuer=self.s.oidc_issuer,
                leeway=self.s.jwt_leeway_seconds,
                options={"require": ["exp", "iat", "iss", "aud", "sub", "jti"]},
            )
        except jwt.ExpiredSignatureError:
            raise AuthError("expired")
        except jwt.InvalidAudienceError:
            raise AuthError("bad_audience")
        except jwt.InvalidIssuerError:
            raise AuthError("bad_issuer")
        except jwt.PyJWTError:
            raise AuthError("invalid_token")

        # fail closed if Redis is unreachable: we cannot prove the token wasn't revoked
        try:
            if self.redis.exists(f"revoked:{claims['jti']}"):
                raise AuthError("revoked")
        except AuthError:
            raise
        except Exception:
            raise AuthError("revocation_check_unavailable")

        roles = set(claims.get("realm_access", {}).get("roles", []))
        return Principal(
            sub=claims["sub"],
            username=claims.get("preferred_username", claims["sub"]),
            roles=roles,
            jti=claims["jti"],
            exp=int(claims["exp"]),
        )

    def revoke(self, p: Principal) -> None:
        ttl = max(p.exp - int(time.time()) + self.s.jwt_leeway_seconds, 1)
        self.redis.set(f"revoked:{p.jti}", "1", ex=ttl)


def get_principal(
    request: Request,
    creds: HTTPAuthorizationCredentials | None = Depends(_bearer),
) -> Principal:
    if creds is None or creds.scheme.lower() != "bearer":
        _deny(request, "missing_token")
    verifier: TokenVerifier = request.app.state.verifier
    try:
        p = verifier.verify(creds.credentials)
    except AuthError as e:
        _deny(request, e.reason)
    request.state.user_sub = p.sub
    request.state.username = p.username
    return p


def _deny(request: Request, reason: str):
    log_event(
        "auth_failure",
        logging.WARNING,
        reason=reason,
        request_id=getattr(request.state, "request_id", None),
        src_ip=request.client.host if request.client else None,
        method=request.method,
        path=request.url.path,
    )
    raise HTTPException(
        status_code=status.HTTP_401_UNAUTHORIZED,
        detail="authentication required",
        headers={"WWW-Authenticate": "Bearer"},
    )


def require_role(role: str):
    def checker(request: Request, p: Principal = Depends(get_principal)) -> Principal:
        if role not in p.roles:
            log_event(
                "authz_denied",
                logging.WARNING,
                user_sub=p.sub,
                username=p.username,
                required_role=role,
                request_id=getattr(request.state, "request_id", None),
                src_ip=request.client.host if request.client else None,
                path=request.url.path,
            )
            raise HTTPException(status_code=status.HTTP_403_FORBIDDEN, detail="forbidden")
        return p

    return checker
