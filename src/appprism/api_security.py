"""Same-origin protections for the local browser service."""

import hashlib
import hmac
import logging
import re
import secrets
import threading
from urllib.parse import urlsplit

from starlette.responses import JSONResponse, PlainTextResponse
from starlette.types import ASGIApp, Message, Receive, Scope, Send

_TOKEN_RE = re.compile(r"^[A-Za-z0-9_-]{43}$")
_LOGGER = logging.getLogger(__name__)
_SAFE_METHODS = {"GET", "HEAD", "OPTIONS"}
_SECURITY_HEADERS = {
    b"content-security-policy": (
        b"default-src 'self'; base-uri 'none'; object-src 'none'; "
        b"frame-ancestors 'none'; form-action 'self'; connect-src 'self'; "
        b"img-src 'self' data:; style-src 'self'; script-src 'self'"
    ),
    b"referrer-policy": b"no-referrer",
    b"x-content-type-options": b"nosniff",
    b"x-frame-options": b"DENY",
}


def _validate_origin(value: str) -> tuple[str, str]:
    try:
        parsed = urlsplit(value)
        port = parsed.port
    except (AttributeError, ValueError) as exc:
        raise ValueError(
            "expected origin must be a concrete IPv4 loopback origin"
        ) from exc

    if (
        parsed.scheme != "http"
        or parsed.hostname != "127.0.0.1"
        or parsed.username is not None
        or parsed.password is not None
        or parsed.path
        or parsed.query
        or parsed.fragment
        or port is None
        or not 1 <= port <= 65535
        or parsed.netloc != f"127.0.0.1:{port}"
    ):
        raise ValueError("expected origin must be a concrete IPv4 loopback origin")
    return value, parsed.netloc


class ApiSecurityState:
    """One-time bootstrap and bearer-token digests held only in process memory."""

    def __init__(self, expected_origin: str, bootstrap_secret: str | None) -> None:
        self.expected_origin, self.expected_host = _validate_origin(expected_origin)
        if bootstrap_secret is not None and not _TOKEN_RE.fullmatch(bootstrap_secret):
            raise ValueError("bootstrap secret must be a 256-bit base64url token")
        self._bootstrap_digest = (
            hashlib.sha256(bootstrap_secret.encode("ascii")).digest()
            if bootstrap_secret is not None
            else None
        )
        self._access_token_digest: bytes | None = None
        self._lock = threading.Lock()

    def exchange(self, candidate: str | None) -> str | None:
        if candidate is None or not _TOKEN_RE.fullmatch(candidate):
            return None
        candidate_digest = hashlib.sha256(candidate.encode("ascii")).digest()
        with self._lock:
            if self._bootstrap_digest is None or not hmac.compare_digest(
                candidate_digest, self._bootstrap_digest
            ):
                return None
            self._bootstrap_digest = None
            token = secrets.token_urlsafe(32)
            self._access_token_digest = hashlib.sha256(token.encode("ascii")).digest()
            return token

    def authorize(self, authorization: str | None) -> bool:
        if authorization is None:
            return False
        scheme, separator, token = authorization.partition(" ")
        if (
            not separator
            or scheme.casefold() != "bearer"
            or not _TOKEN_RE.fullmatch(token)
        ):
            return False
        digest = hashlib.sha256(token.encode("ascii")).digest()
        with self._lock:
            stored = self._access_token_digest
            return stored is not None and hmac.compare_digest(digest, stored)


class LocalApiSecurityMiddleware:
    """Reject untrusted local origins and authenticate all `/api` endpoints."""

    def __init__(self, app: ASGIApp, security: ApiSecurityState) -> None:
        self.app = app
        self.security = security

    @staticmethod
    def _values(scope: Scope, name: bytes) -> list[bytes]:
        return [value for key, value in scope["headers"] if key.lower() == name]

    async def __call__(self, scope: Scope, receive: Receive, send: Send) -> None:
        if scope["type"] != "http":
            await self.app(scope, receive, send)
            return

        path = scope.get("path", "")
        is_api = path == "/api" or path.startswith("/api/")
        response_started = False

        async def send_with_security_headers(message: Message) -> None:
            nonlocal response_started
            if message["type"] == "http.response.start":
                response_started = True
                headers = list(message.get("headers", []))
                replacements = dict(_SECURITY_HEADERS)
                if is_api:
                    replacements[b"cache-control"] = b"no-store"
                headers = [
                    (name, value)
                    for name, value in headers
                    if name.lower() not in replacements
                ]
                headers.extend(replacements.items())
                message = {**message, "headers": headers}
            await send(message)

        async def reject(status_code: int, detail: str) -> None:
            response = JSONResponse({"detail": detail}, status_code=status_code)
            await response(scope, receive, send_with_security_headers)

        hosts = self._values(scope, b"host")
        if len(hosts) != 1 or hosts[0].decode("latin-1") != self.security.expected_host:
            await reject(400, "Invalid host")
            return

        origins = self._values(scope, b"origin")
        if len(origins) > 1:
            await reject(403, "Forbidden origin")
            return
        origin = origins[0].decode("latin-1") if origins else None
        if origin is not None and origin != self.security.expected_origin:
            await reject(403, "Forbidden origin")
            return

        method = scope.get("method", "GET").upper()
        if method not in _SAFE_METHODS and origin != self.security.expected_origin:
            await reject(403, "Same-origin request required")
            return

        is_bootstrap = path == "/api/session" and method == "POST"
        if is_bootstrap and len(self._values(scope, b"x-appprism-bootstrap")) != 1:
            await reject(401, "Invalid or expired bootstrap")
            return
        if is_api and not is_bootstrap:
            authorizations = self._values(scope, b"authorization")
            authorization = (
                authorizations[0].decode("latin-1")
                if len(authorizations) == 1
                else None
            )
            if not self.security.authorize(authorization):
                await reject(401, "Authentication required")
                return

        try:
            await self.app(scope, receive, send_with_security_headers)
        except Exception:
            _LOGGER.exception("Unhandled local service error")
            if response_started:
                raise
            response = PlainTextResponse("Internal Server Error", status_code=500)
            await response(scope, receive, send_with_security_headers)
