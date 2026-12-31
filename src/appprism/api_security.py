"""Same-origin protections and reload-safe local sessions for the browser service."""

import hashlib
import hmac
import logging
import re
import secrets
import threading
import time
from http.cookies import SimpleCookie
from urllib.parse import urlsplit

from starlette.responses import JSONResponse, PlainTextResponse
from starlette.types import ASGIApp, Message, Receive, Scope, Send

_TOKEN_RE = re.compile(r"^[A-Za-z0-9_-]{43}$")
_LOGGER = logging.getLogger(__name__)
_SAFE_METHODS = {"GET", "HEAD", "OPTIONS"}
SESSION_COOKIE_NAME = "appprism_session"
SESSION_TTL_SECONDS = 24 * 60 * 60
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


def _digest(token: str) -> bytes:
    return hashlib.sha256(token.encode("ascii")).digest()


class ApiSecurityState:
    """One-time bootstrap plus memory-only bearer and HttpOnly cookie+CSRF session."""

    def __init__(
        self,
        expected_origin: str,
        bootstrap_secret: str | None,
        *,
        ttl_seconds: int = SESSION_TTL_SECONDS,
    ) -> None:
        self.expected_origin, self.expected_host = _validate_origin(expected_origin)
        if bootstrap_secret is not None and not _TOKEN_RE.fullmatch(bootstrap_secret):
            raise ValueError("bootstrap secret must be a 256-bit base64url token")
        self._bootstrap_digest = (
            _digest(bootstrap_secret) if bootstrap_secret is not None else None
        )
        self._access_token_digest: bytes | None = None
        self._cookie_digest: bytes | None = None
        self._csrf_digest: bytes | None = None
        self._csrf_token: str | None = None
        self._expires_at = 0.0
        self._ttl_seconds = ttl_seconds
        self._lock = threading.Lock()

    def _active_locked(self) -> bool:
        return (
            self._access_token_digest is not None
            and time.monotonic() < self._expires_at
        )

    def exchange(self, candidate: str | None) -> str | None:
        pair = self.exchange_session(candidate)
        return pair[0] if pair is not None else None

    def exchange_session(self, candidate: str | None) -> tuple[str, str, str] | None:
        """Consume the one-time bootstrap secret and return (access, cookie, csrf)."""
        if candidate is None or not _TOKEN_RE.fullmatch(candidate):
            return None
        candidate_digest = _digest(candidate)
        with self._lock:
            if self._bootstrap_digest is None or not hmac.compare_digest(
                candidate_digest, self._bootstrap_digest
            ):
                return None
            self._bootstrap_digest = None
            access = secrets.token_urlsafe(32)
            cookie = secrets.token_urlsafe(32)
            csrf = secrets.token_urlsafe(32)
            self._access_token_digest = _digest(access)
            self._cookie_digest = _digest(cookie)
            self._csrf_digest = _digest(csrf)
            self._csrf_token = csrf
            self._expires_at = time.monotonic() + self._ttl_seconds
            return access, cookie, csrf

    def resume_from_cookie(self, cookie_value: str | None) -> tuple[str, str] | None:
        """Issue a fresh in-memory bearer token after a browser reload (same cookie)."""
        if cookie_value is None or not _TOKEN_RE.fullmatch(cookie_value):
            return None
        candidate_digest = _digest(cookie_value)
        with self._lock:
            if (
                not self._active_locked()
                or self._cookie_digest is None
                or not hmac.compare_digest(candidate_digest, self._cookie_digest)
            ):
                return None
            access = secrets.token_urlsafe(32)
            self._access_token_digest = _digest(access)
            assert self._csrf_token is not None
            return access, self._csrf_token

    def revoke(self) -> None:
        with self._lock:
            self._access_token_digest = None
            self._cookie_digest = None
            self._csrf_digest = None
            self._csrf_token = None
            self._expires_at = 0.0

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
        digest = _digest(token)
        with self._lock:
            if not self._active_locked() or self._access_token_digest is None:
                return False
            return hmac.compare_digest(digest, self._access_token_digest)

    def authorize_cookie(
        self, cookie_value: str | None, csrf_header: str | None, *, safe_method: bool
    ) -> bool:
        if cookie_value is None or not _TOKEN_RE.fullmatch(cookie_value):
            return False
        cookie_digest = _digest(cookie_value)
        with self._lock:
            if (
                not self._active_locked()
                or self._cookie_digest is None
                or not hmac.compare_digest(cookie_digest, self._cookie_digest)
            ):
                return False
            if safe_method:
                return True
            if csrf_header is None or not _TOKEN_RE.fullmatch(csrf_header):
                return False
            if self._csrf_digest is None:
                return False
            return hmac.compare_digest(_digest(csrf_header), self._csrf_digest)


def extract_session_cookie(cookie_headers: list[bytes]) -> str | None:
    if not cookie_headers:
        return None
    raw = "; ".join(value.decode("latin-1") for value in cookie_headers)
    parsed = SimpleCookie()
    try:
        parsed.load(raw)
    except Exception:  # noqa: BLE001 - malformed Cookie header is unauthenticated
        return None
    morsel = parsed.get(SESSION_COOKIE_NAME)
    return morsel.value if morsel is not None else None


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
            # Reject non-HTTP protocols (e.g. WebSocket) until explicitly authorized.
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

        referers = self._values(scope, b"referer")
        if len(referers) > 1:
            await reject(403, "Forbidden origin")
            return
        if referers:
            parsed_ref = urlsplit(referers[0].decode("latin-1"))
            ref_origin = f"{parsed_ref.scheme}://{parsed_ref.netloc}"
            if ref_origin != self.security.expected_origin:
                await reject(403, "Forbidden origin")
                return

        fetch_sites = self._values(scope, b"sec-fetch-site")
        if fetch_sites and fetch_sites[0].decode("latin-1").lower() == "cross-site":
            await reject(403, "Forbidden cross-site request")
            return

        method = scope.get("method", "GET").upper()
        if method not in _SAFE_METHODS and origin != self.security.expected_origin:
            await reject(403, "Same-origin request required")
            return

        is_bootstrap = path == "/api/session" and method == "POST"
        is_resume = path == "/api/session" and method == "GET"
        if is_bootstrap and len(self._values(scope, b"x-appprism-bootstrap")) != 1:
            await reject(401, "Invalid or expired bootstrap")
            return
        if is_api and not is_bootstrap and not is_resume:
            authorizations = self._values(scope, b"authorization")
            authorization = (
                authorizations[0].decode("latin-1")
                if len(authorizations) == 1
                else None
            )
            authed = self.security.authorize(authorization)
            if not authed:
                cookie_value = extract_session_cookie(self._values(scope, b"cookie"))
                csrf_headers = self._values(scope, b"x-appprism-csrf")
                csrf_value = (
                    csrf_headers[0].decode("latin-1")
                    if len(csrf_headers) == 1
                    else None
                )
                authed = self.security.authorize_cookie(
                    cookie_value, csrf_value, safe_method=method in _SAFE_METHODS
                )
            if not authed:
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
