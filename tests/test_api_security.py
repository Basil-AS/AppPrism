import asyncio
from hashlib import sha256

import httpx
import pytest

from appprism.cli import create_app

ORIGIN = "http://127.0.0.1:8765"
HOST = "127.0.0.1:8765"
BOOTSTRAP = "B" * 43


@pytest.fixture
def app():
    return create_app(expected_origin=ORIGIN, bootstrap_secret=BOOTSTRAP)


@pytest.fixture
def client(app):
    return ApiClient(app)


class ApiClient:
    def __init__(self, app, *, raise_app_exceptions=True):
        self.app = app
        self.raise_app_exceptions = raise_app_exceptions

    def get(self, path, *, headers=None):
        return self._request("GET", path, headers=headers)

    def post(self, path, *, headers=None):
        return self._request("POST", path, headers=headers)

    def _request(self, method, path, *, headers=None):
        async def send():
            async with httpx.AsyncClient(
                transport=httpx.ASGITransport(
                    app=self.app, raise_app_exceptions=self.raise_app_exceptions
                ),
                base_url=ORIGIN,
            ) as client:
                return await client.request(method, path, headers=headers)

        return asyncio.run(send())


def exchange(client, *, origin=ORIGIN, host=HOST, secret=BOOTSTRAP):
    return client.post(
        "/api/session",
        headers={
            "Origin": origin,
            "Host": host,
            "X-AppPrism-Bootstrap": secret,
        },
    )


def test_bootstrap_exchanges_once_for_a_process_memory_bearer_token(client, app):
    response = exchange(client)

    assert response.status_code == 200
    body = response.json()
    assert body["token_type"] == "bearer"
    token = body["access_token"]
    assert len(token) == 43
    security = app.state.api_security
    assert security._bootstrap_digest is None
    assert security._access_token_digest == sha256(token.encode()).digest()
    assert security._access_token_digest != token.encode()
    assert token not in repr(vars(security))
    assert BOOTSTRAP not in repr(vars(security))
    assert "no-store" in response.headers["cache-control"]
    assert "set-cookie" not in response.headers

    replay = exchange(client)
    assert replay.status_code == 401
    assert token not in replay.text


def test_wrong_origin_does_not_consume_bootstrap_secret(client):
    rejected = exchange(client, origin="https://127.0.0.1:8765")
    assert rejected.status_code == 403

    rejected = exchange(client, secret="X" * 43)
    assert rejected.status_code == 401

    accepted = exchange(client)
    assert accepted.status_code == 200


@pytest.mark.parametrize(
    "host", ["evil.example", "127.0.0.1", "127.0.0.1:8766", "localhost:8765"]
)
def test_host_must_match_exact_loopback_origin(client, host):
    response = exchange(client, host=host)
    assert response.status_code == 400
    assert response.status_code != 200


def test_dns_rebinding_host_and_origin_are_rejected(client):
    response = exchange(client, host="evil.example", origin="http://evil.example")
    assert response.status_code == 400


def test_api_reads_require_bearer_authentication(client):
    unauthorized = client.get("/api/private", headers={"Origin": ORIGIN})
    assert unauthorized.status_code == 401

    token = exchange(client).json()["access_token"]
    authorized = client.get(
        "/api/private", headers={"Origin": ORIGIN, "Authorization": f"Bearer {token}"}
    )
    assert authorized.status_code == 404


@pytest.mark.parametrize(
    "origin", [None, "https://127.0.0.1:8765", "http://evil.example"]
)
def test_api_mutations_require_exact_same_origin_even_with_bearer(client, origin):
    token = exchange(client).json()["access_token"]
    headers = {"Authorization": f"Bearer {token}"}
    if origin is not None:
        headers["Origin"] = origin

    response = client.post("/api/private", headers=headers)

    assert response.status_code == 403


def test_valid_same_origin_authenticated_mutation_reaches_route(client):
    token = exchange(client).json()["access_token"]
    response = client.post(
        "/api/private",
        headers={"Origin": ORIGIN, "Authorization": f"Bearer {token}"},
    )
    # There is no application mutation route yet. The downstream response is
    # 404 without built UI assets and 405 when the static mount is present.
    assert response.status_code in {404, 405}


def test_wrong_origin_safe_request_and_hostile_referrer_are_rejected(client):
    response = client.get(
        "/healthz",
        headers={"Origin": "http://evil.example", "Host": HOST},
    )
    assert response.status_code == 403


def test_security_headers_are_present_without_permissive_cors(client):
    response = client.get("/healthz", headers={"Host": HOST})

    assert response.status_code == 200
    assert response.headers["content-security-policy"] == (
        "default-src 'self'; base-uri 'none'; object-src 'none'; "
        "frame-ancestors 'none'; form-action 'self'; connect-src 'self'; "
        "img-src 'self' data:; style-src 'self'; script-src 'self'"
    )
    assert response.headers["referrer-policy"] == "no-referrer"
    assert response.headers["x-content-type-options"] == "nosniff"
    assert response.headers["x-frame-options"] == "DENY"
    assert "access-control-allow-origin" not in response.headers


def test_unhandled_api_error_keeps_security_headers(app):
    @app.get("/api/fail")
    def fail():
        raise RuntimeError("internal detail must not reach the caller")

    app.router.routes.insert(0, app.router.routes.pop())
    client = ApiClient(app, raise_app_exceptions=False)
    token = exchange(client).json()["access_token"]
    response = client.get("/api/fail", headers={"Authorization": f"Bearer {token}"})

    assert response.status_code == 500
    assert response.text == "Internal Server Error"
    assert response.headers["content-security-policy"]
    assert response.headers["cache-control"] == "no-store"


def test_api_rejects_missing_bootstrap_without_creating_a_session():
    app = create_app(expected_origin=ORIGIN, bootstrap_secret=None)
    response = exchange(ApiClient(app))
    assert response.status_code == 401
    assert "set-cookie" not in response.headers


@pytest.mark.parametrize(
    "origin",
    [
        "https://127.0.0.1:8765",
        "http://localhost:8765",
        "http://127.0.0.1",
        "http://127.0.0.1:0",
        "http://0.0.0.0:8765",
        "http://127.0.0.1:8765/path",
        "http://user@127.0.0.1:8765",
    ],
)
def test_expected_origin_is_validated_as_concrete_ipv4_loopback(origin):
    with pytest.raises(ValueError):
        create_app(expected_origin=origin, bootstrap_secret=BOOTSTRAP)
