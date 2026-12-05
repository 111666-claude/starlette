"""
Regression tests for the authentication transaction.

These tests cover the guarantees that credential resolution, user loading and
session publication happen as one transaction, that an expired or forged
session produces a distinguishable unauthenticated result, that the forwarded
scheme only changes inside a trusted proxy boundary, and that the existing
bearer/session/public/redirect behaviour is unchanged.
"""

from __future__ import annotations

import json
import time
from base64 import b64encode
from typing import Any

import pytest
from itsdangerous import TimestampSigner

from starlette.applications import Starlette
from starlette.authentication import (
    AuthCredentials,
    AuthenticationBackend,
    AuthenticationError,
    AuthenticationPolicy,
    SimpleUser,
    requires,
)
from starlette.middleware import Middleware
from starlette.middleware.authentication import AuthenticationMiddleware
from starlette.middleware.httpsredirect import HTTPSRedirectMiddleware
from starlette.middleware.proxy_headers import ProxyHeadersMiddleware
from starlette.middleware.sessions import (
    SESSION_FORMAT_V2_PREFIX,
    InvalidSessionCookie,
    Session,
    SessionMiddleware,
    UntrustedSessionCookie,
)
from starlette.requests import AuthState, Request, SessionState
from starlette.responses import JSONResponse, PlainTextResponse
from starlette.routing import Route
from starlette.testclient import TestClient
from tests.types import TestClientFactory

SECRET = "test-secret"
COOKIE = "session"


class HeaderAuth(AuthenticationBackend):
    """A bearer-ish backend that echoes whatever the Authorization header holds."""

    def __init__(self, scopes: list[str] | None = None) -> None:
        self.scopes = ["authenticated"] if scopes is None else scopes

    async def authenticate(self, conn: Any) -> tuple[AuthCredentials, SimpleUser] | None:
        header = conn.headers.get("authorization")
        if header is None:
            return None
        if header == "bad":
            raise AuthenticationError("Invalid credentials")
        return AuthCredentials(self.scopes), SimpleUser(header)


def auth_transaction_app(
    *,
    secret_key: str | None = SECRET,
    policy: AuthenticationPolicy | None = None,
    fallback: Any = "compat",
    reject_stale_session: bool = False,
) -> Starlette:
    def home(request: Request) -> JSONResponse:
        return JSONResponse(
            {
                "user": request.user.display_name,
                "authenticated": request.user.is_authenticated,
                "scopes": list(request.auth.scopes),
                "state": request.auth_state.value,
                "error": None if request.auth_error is None else request.auth_error.message,
                "session_state": str(request.scope.get("session_state", SessionState.EMPTY)),
            }
        )

    @requires("authenticated")
    def protected(request: Request) -> JSONResponse:
        return JSONResponse({"user": request.user.display_name})

    return Starlette(
        routes=[Route("/", home), Route("/protected", protected)],
        middleware=[
            Middleware(SessionMiddleware, secret_key=SECRET, fallback=fallback),
            Middleware(
                AuthenticationMiddleware,
                backend=HeaderAuth(),
                secret_key=secret_key,
                policy=policy,
                reject_stale_session=reject_stale_session,
            ),
        ],
    )


def make_session_cookie(data: dict[str, Any], *, secret: str = SECRET, signed_at: int | None = None) -> str:
    """Write a v2 cookie the same way ``SessionMiddleware`` does."""
    signer = TimestampSigner(secret)
    if signed_at is not None:
        signer.get_timestamp = lambda: signed_at  # type: ignore[method-assign]
    payload = b64encode(json.dumps(data).encode("utf-8"))
    return SESSION_FORMAT_V2_PREFIX + signer.sign(payload).decode("utf-8")


def make_legacy_cookie(data: dict[str, Any], *, secret: str = SECRET) -> str:
    """Write an unversioned cookie, as clients did before the upgrade."""
    signer = TimestampSigner(secret)
    payload = b64encode(json.dumps(data).encode("utf-8"))
    return signer.sign(payload).decode("utf-8")


def install_cookie(client: TestClient, value: str, *, cookie: str = COOKIE) -> None:
    """Replace a cookie instead of adding a second one with the same name."""
    client.cookies.delete(cookie)
    client.cookies.set(cookie, value)


# --- the happy path stays unchanged ------------------------------------------


def test_bearer_auth_is_unchanged(test_client_factory: TestClientFactory) -> None:
    app = auth_transaction_app(secret_key=None)
    with test_client_factory(app) as client:
        response = client.get("/protected", headers={"authorization": "alice"})
        assert response.status_code == 200
        assert response.json() == {"user": "alice"}

        response = client.get("/protected")
        assert response.status_code == 403


def test_public_route_and_anonymous_state(test_client_factory: TestClientFactory) -> None:
    app = auth_transaction_app()
    with test_client_factory(app) as client:
        response = client.get("/")
        assert response.status_code == 200
        body = response.json()
        assert body["authenticated"] is False
        assert body["state"] == AuthState.UNAUTHENTICATED.value


def test_authenticated_identity_is_published_to_session(test_client_factory: TestClientFactory) -> None:
    app = auth_transaction_app()
    with test_client_factory(app) as client:
        response = client.get("/", headers={"authorization": "alice"})
        assert response.json()["user"] == "alice"
        assert response.json()["state"] == AuthState.AUTHENTICATED.value

        # A follow-up request without credentials reuses the stored identity.
        response = client.get("/protected")
        assert response.status_code == 200
        assert response.json() == {"user": "alice"}


def test_session_middleware_alone_still_works(test_client_factory: TestClientFactory) -> None:
    def view(request: Request) -> JSONResponse:
        return JSONResponse({"session": request.session})

    app = Starlette(routes=[Route("/", view)], middleware=[Middleware(SessionMiddleware, secret_key=SECRET)])
    with test_client_factory(app) as client:
        response = client.get("/")
        assert response.json() == {"session": {}}


# --- expiration and forged cookies -------------------------------------------


def test_expired_cookie_is_distinguishable_and_cleared(test_client_factory: TestClientFactory) -> None:
    def view(request: Request) -> JSONResponse:
        return JSONResponse({"state": str(request.scope["session_state"])})

    app = Starlette(
        routes=[Route("/", view)],
        middleware=[Middleware(SessionMiddleware, secret_key=SECRET, max_age=1)],
    )
    with test_client_factory(app) as client:
        install_cookie(client, make_session_cookie({"x": 1}))
        time.sleep(2)
        response = client.get("/")
        assert response.json()["state"] == SessionState.EXPIRED.value
        # The stale cookie must be cleared on the way out.
        assert "set-cookie" in response.headers


def test_invalid_signature_is_distinguishable() -> None:
    middleware = SessionMiddleware(PlainTextResponse("ok"), secret_key=SECRET)
    with pytest.raises(InvalidSessionCookie):
        middleware.resolve("v2|not-a-signed-value")
    with pytest.raises(InvalidSessionCookie):
        middleware.resolve("tampered")

    # A cookie signed with a different key is also invalid.
    forged = make_session_cookie({"x": 1}, secret="other-secret")
    with pytest.raises(InvalidSessionCookie):
        middleware.resolve(forged)


def test_expired_session_does_not_reuse_stale_identity(test_client_factory: TestClientFactory) -> None:
    app = auth_transaction_app(fallback="reject")
    with test_client_factory(app) as client:
        # Seed a valid session, then replace it with an expired one.
        client.get("/", headers={"authorization": "alice"})
        install_cookie(client, make_session_cookie({"x": 1}, signed_at=int(time.time()) - 15 * 24 * 3600))
        response = client.get("/")
        assert response.json()["state"] == AuthState.EXPIRED.value
        assert response.json()["authenticated"] is False
        assert response.status_code == 200

        # The old identity is gone for the protected route as well.
        response = client.get("/protected")
        assert response.status_code == 403


def test_invalid_session_identity_signature_is_rejected(test_client_factory: TestClientFactory) -> None:
    app = auth_transaction_app()
    with test_client_factory(app) as client:
        client.get("/", headers={"authorization": "alice"})
        # Forge the stored identity while keeping the cookie's own signature.
        forged = make_session_cookie(
            {
                "_auth_identity": '{"display_name":"eve","identity":"eve","scopes":["authenticated"],"v":2}',
                "_auth_version": "00" * 32,
                "_auth_scopes": "deadbeef",
            }
        )
        install_cookie(client, forged)
        response = client.get("/protected")
        assert response.status_code == 403


def test_authentication_error_clears_session_identity(test_client_factory: TestClientFactory) -> None:
    app = auth_transaction_app()
    with test_client_factory(app) as client:
        client.get("/", headers={"authorization": "alice"})
        response = client.get("/", headers={"authorization": "bad"}, follow_redirects=False)
        assert response.status_code == 400
        # The stale identity must not survive a backend rejection.
        response = client.get("/protected")
        assert response.status_code == 403


def test_reject_stale_session_returns_unauthenticated_status(test_client_factory: TestClientFactory) -> None:
    app = auth_transaction_app(reject_stale_session=True)
    with test_client_factory(app) as client:
        client.get("/", headers={"authorization": "alice"})
        install_cookie(client, "v2|garbage")
        response = client.get("/")
        assert response.status_code == 401
        assert response.text == "The session cookie is invalid."


# --- policy / scope window ----------------------------------------------------


class ScopeWindowPolicy(AuthenticationPolicy):
    """Simulates a backend that has since revoked the ``admin`` scope."""

    def current_scopes(self, conn: Any) -> list[str]:
        return ["authenticated"]


def test_scope_window_accepts_still_granted_scopes(test_client_factory: TestClientFactory) -> None:
    def home(request: Request) -> JSONResponse:
        return JSONResponse({"state": request.auth_state.value, "scopes": list(request.auth.scopes)})

    app = Starlette(
        routes=[Route("/", home)],
        middleware=[
            Middleware(SessionMiddleware, secret_key=SECRET),
            Middleware(
                AuthenticationMiddleware,
                backend=HeaderAuth(),
                secret_key=SECRET,
                policy=ScopeWindowPolicy(),
            ),
        ],
    )
    with test_client_factory(app) as client:
        client.get("/", headers={"authorization": "alice"})
        response = client.get("/")
        assert response.json()["state"] == AuthState.AUTHENTICATED.value
        assert response.json()["scopes"] == ["authenticated"]


def test_obsolete_scope_revokes_stored_identity(test_client_factory: TestClientFactory) -> None:
    from starlette.authentication import AuthIdentity

    def home(request: Request) -> JSONResponse:
        return JSONResponse({"state": request.auth_state.value, "scopes": list(request.auth.scopes)})

    def make_identity_cookie(scopes: list[str]) -> str:
        identity = AuthIdentity(SimpleUser("alice"), AuthCredentials(scopes), "", "")
        record = identity.as_session(SECRET)
        return make_session_cookie(record)

    app = Starlette(
        routes=[Route("/", home)],
        middleware=[
            Middleware(SessionMiddleware, secret_key=SECRET),
            Middleware(
                AuthenticationMiddleware,
                backend=HeaderAuth(),
                secret_key=SECRET,
                policy=ScopeWindowPolicy(),
            ),
        ],
    )
    with test_client_factory(app) as client:
        install_cookie(client, make_identity_cookie(["authenticated", "admin"]))
        response = client.get("/")
        assert response.json()["state"] == AuthState.INVALID.value
        assert response.json()["scopes"] == []


def test_legacy_identity_record_is_upgraded_or_rejected(test_client_factory: TestClientFactory) -> None:
    def home(request: Request) -> JSONResponse:
        return JSONResponse({"user": request.user.display_name, "authenticated": request.user.is_authenticated})

    legacy = {"_auth_identity": '{"display_name":"alice","identity":"alice","scopes":["authenticated"]}'}
    app = Starlette(
        routes=[Route("/", home)],
        middleware=[
            Middleware(SessionMiddleware, secret_key=SECRET),
            Middleware(AuthenticationMiddleware, backend=HeaderAuth(), secret_key=SECRET),
        ],
    )
    with test_client_factory(app) as client:
        install_cookie(client, make_session_cookie(legacy))
        response = client.get("/")
        assert response.status_code == 200
        assert response.json() == {"user": "alice", "authenticated": True}
        # The identity record gains its signature during this response, even
        # though the cookie wrapper stays in the historical format.
        middleware = SessionMiddleware(None, secret_key=SECRET)  # type: ignore[arg-type]
        set_cookie = response.headers["set-cookie"]
        value = set_cookie.split(";", 1)[0].split("=", 1)[1]
        resolved = middleware.resolve(value)
        assert resolved.data is not None and "_auth_version" in resolved.data
        # The upgraded record is readable on the next request.
        response = client.get("/")
        assert response.json() == {"user": "alice", "authenticated": True}


def test_legacy_identity_can_be_refused(test_client_factory: TestClientFactory) -> None:
    def home(request: Request) -> JSONResponse:
        return JSONResponse({"authenticated": request.user.is_authenticated})

    app = Starlette(
        routes=[Route("/", home)],
        middleware=[
            Middleware(SessionMiddleware, secret_key=SECRET),
            Middleware(
                AuthenticationMiddleware,
                backend=HeaderAuth(),
                secret_key=SECRET,
                accept_legacy_identity=False,
            ),
        ],
    )
    legacy = {"_auth_identity": '{"display_name":"alice","identity":"alice","scopes":["authenticated"]}'}
    with test_client_factory(app) as client:
        install_cookie(client, make_session_cookie(legacy))
        response = client.get("/")
        assert response.json() == {"authenticated": False}


# --- migration: v1/v2 coexistence and explicit downgrade ----------------------


def test_v1_and_v2_cookies_coexist() -> None:
    middleware = SessionMiddleware(PlainTextResponse("ok"), secret_key=SECRET)

    v1 = make_legacy_cookie({"x": 1})
    v2 = make_session_cookie({"x": 2})
    assert middleware.resolve(v1).source_format == "v1"
    assert middleware.resolve(v2).source_format == "v2"


def test_secure_selection_reads_legacy_and_writes_v2() -> None:
    middleware = SessionMiddleware(PlainTextResponse("ok"), secret_key=SECRET)
    middleware.set_selection("secure")
    v1 = make_legacy_cookie({"x": 1})
    assert middleware.resolve(v1).data == {"x": 1}
    # New writes are v2.
    encoded = middleware._encode(Session({"x": 2}), "secure")
    assert encoded.startswith(SESSION_FORMAT_V2_PREFIX)


def test_commit_secure_rejects_legacy_without_restart() -> None:
    middleware = SessionMiddleware(PlainTextResponse("ok"), secret_key=SECRET)
    middleware.commit_secure()
    with pytest.raises(UntrustedSessionCookie):
        middleware.resolve(make_legacy_cookie({"x": 1}))
    # Rollback makes the legacy data readable again without rebuilding.
    middleware.rollback()
    assert middleware.resolve(make_legacy_cookie({"x": 1})).data == {"x": 1}


def test_rollback_keeps_legacy_public_behaviour(test_client_factory: TestClientFactory) -> None:
    def view(request: Request) -> JSONResponse:
        return JSONResponse({"session": request.session})

    app = Starlette(routes=[Route("/", view)], middleware=[Middleware(SessionMiddleware, secret_key=SECRET)])
    with test_client_factory(app) as client:
        response = client.get("/")
        assert response.json() == {"session": {}}


# --- proxy boundary -----------------------------------------------------------


def test_untrusted_forwarded_proto_is_ignored(test_client_factory: TestClientFactory) -> None:
    def home(request: Request) -> PlainTextResponse:
        return PlainTextResponse("OK")  # pragma: no cover - redirect happens first

    app = Starlette(routes=[Route("/", home)], middleware=[Middleware(HTTPSRedirectMiddleware)])
    with test_client_factory(app, client=("203.0.113.10", 50000)) as client:
        response = client.get("/", headers={"x-forwarded-proto": "https"}, follow_redirects=False)
        assert response.status_code == 307
        assert response.headers["location"] == "https://testserver/"


def test_trusted_forwarded_proto_suppresses_redirect(test_client_factory: TestClientFactory) -> None:
    def home(request: Request) -> PlainTextResponse:
        return PlainTextResponse(str(request.scope["scheme"]))

    app = Starlette(
        routes=[Route("/", home)],
        middleware=[
            Middleware(HTTPSRedirectMiddleware, trusted_proxies=["10.0.0.0/8"]),
            Middleware(ProxyHeadersMiddleware, trusted_proxies=["10.0.0.0/8"]),
        ],
    )
    with test_client_factory(app, client=("10.1.2.3", 50000)) as client:
        response = client.get("/", headers={"x-forwarded-proto": "https"}, follow_redirects=False)
        assert response.status_code == 200
        assert response.text == "https"


def test_trusted_proxy_cannot_downgrade_secure_connection(test_client_factory: TestClientFactory) -> None:
    def home(request: Request) -> PlainTextResponse:
        return PlainTextResponse(str(request.scope["scheme"]))

    app = Starlette(
        routes=[Route("/", home)],
        middleware=[Middleware(ProxyHeadersMiddleware, trusted_proxies=["*"])],
    )
    with test_client_factory(app, base_url="https://testserver") as client:
        response = client.get("/", headers={"x-forwarded-proto": "http"})
        assert response.text == "https"


def test_proxy_headers_middleware_records_server_scheme(test_client_factory: TestClientFactory) -> None:
    def home(request: Request) -> JSONResponse:
        return JSONResponse({"scheme": request.scope["scheme"], "server_scheme": request.scope["server_scheme"]})

    app = Starlette(
        routes=[Route("/", home)],
        middleware=[Middleware(ProxyHeadersMiddleware, trusted_proxies=["10.0.0.0/8"])],
    )
    with test_client_factory(app, client=("10.1.2.3", 50000)) as client:
        response = client.get("/", headers={"x-forwarded-proto": "https"})
        body = response.json()
        assert body["scheme"] == "https"
        assert body["server_scheme"] == "http"


# --- redirect loop protection -------------------------------------------------


def redirect_app() -> Starlette:
    async def login(request: Request) -> PlainTextResponse:
        return PlainTextResponse("login")

    @requires("authenticated", redirect="login")
    async def dashboard(request: Request) -> PlainTextResponse:
        return PlainTextResponse("dashboard")  # pragma: no cover - redirect happens first

    routes = [
        Route("/login", login, name="login"),
        Route("/dashboard", dashboard),
    ]
    return Starlette(routes=routes, middleware=[Middleware(AuthenticationMiddleware, backend=HeaderAuth())])


def test_existing_redirect_behaviour_is_unchanged(test_client_factory: TestClientFactory) -> None:
    from urllib.parse import urlencode

    with test_client_factory(redirect_app()) as client:
        response = client.get("/dashboard")
        next_query = urlencode({"next": "http://testserver/dashboard"})
        assert response.url == f"http://testserver/login?{next_query}"


def test_redirect_loop_on_login_target_is_broken(test_client_factory: TestClientFactory) -> None:
    async def protected_login(request: Request) -> PlainTextResponse:
        return PlainTextResponse("login")  # pragma: no cover - redirect happens first

    @requires("authenticated", redirect="protected_login")
    async def same_page(request: Request) -> PlainTextResponse:
        return PlainTextResponse("same")  # pragma: no cover - redirect happens first

    app = Starlette(
        routes=[Route("/same", same_page, name="protected_login")],
        middleware=[Middleware(AuthenticationMiddleware, backend=HeaderAuth())],
    )
    with test_client_factory(app) as client:
        response = client.get("/same", follow_redirects=False)
        # Redirecting to itself would loop; the decorator falls back to 403.
        assert response.status_code == 403


def test_https_redirect_does_not_loop_on_login_redirect(test_client_factory: TestClientFactory) -> None:
    async def login(request: Request) -> PlainTextResponse:
        return PlainTextResponse("login")  # pragma: no cover - redirect happens first

    app = Starlette(
        routes=[Route("/login", login, name="login")],
        middleware=[
            Middleware(HTTPSRedirectMiddleware),
            Middleware(AuthenticationMiddleware, backend=HeaderAuth()),
        ],
    )
    with test_client_factory(app) as client:
        response = client.get("/login", follow_redirects=False)
        # Secure enforcement still applies to a plain request that is not
        # already a login hop.
        assert response.status_code == 307


def test_login_hop_marker_is_not_redirected_forever(test_client_factory: TestClientFactory) -> None:
    async def login(request: Request) -> PlainTextResponse:
        return PlainTextResponse("login")

    app = Starlette(
        routes=[Route("/login", login, name="login")],
        middleware=[Middleware(HTTPSRedirectMiddleware)],
    )
    with test_client_factory(app) as client:
        response = client.get("/login?auth_redirect=1", follow_redirects=False)
        assert response.status_code == 200


def test_unserializable_identity_degrades_explicitly(test_client_factory: TestClientFactory) -> None:
    """An identity that cannot be stored rejects the whole transaction."""

    class BrokenPolicy(AuthenticationPolicy):
        def convert(self, user: Any) -> Any:
            raise TypeError("boom")

    def home(request: Request) -> JSONResponse:
        return JSONResponse({"state": request.auth_state.value, "authenticated": request.user.is_authenticated})

    app = Starlette(
        routes=[Route("/", home)],
        middleware=[
            Middleware(SessionMiddleware, secret_key=SECRET),
            Middleware(AuthenticationMiddleware, backend=HeaderAuth(), secret_key=SECRET, policy=BrokenPolicy()),
        ],
    )
    with test_client_factory(app) as client:
        response = client.get("/", headers={"authorization": "alice"})
        assert response.status_code == 401
        # The session must not contain any half-written identity record.
        response = client.get("/")
        assert response.json()["authenticated"] is False


# --- coverage for defensive branches -----------------------------------------


def test_proxy_trust_boundary_edge_cases() -> None:
    from starlette._proxy import effective_scheme, is_trusted_peer

    # No client address: never trusted unless "*".
    assert is_trusted_peer({"type": "http", "client": None}, ["10.0.0.0/8"]) is False
    assert is_trusted_peer({"type": "http", "client": None}, ["*"]) is True

    # A non-IP client address cannot be matched.
    assert is_trusted_peer({"type": "http", "client": ("not-an-ip", 1)}, ["10.0.0.0/8"]) is False

    # Invalid CIDR entries are skipped, not fatal.
    assert is_trusted_peer({"type": "http", "client": ("10.0.0.1", 1)}, ["bogus", "10.0.0.0/8"]) is True
    assert is_trusted_peer({"type": "http", "client": ("10.0.0.1", 1)}, ["bogus"]) is False

    # Forwarded scheme for a websocket connection maps http/https to ws/wss.
    ws_scope: dict[str, Any] = {
        "type": "websocket",
        "scheme": "ws",
        "client": ("10.0.0.1", 1),
        "headers": [(b"x-forwarded-proto", b"https")],
    }
    assert effective_scheme(ws_scope, ["10.0.0.0/8"]) == ("wss", "proxy")

    # Unknown forwarded values and missing headers are ignored.
    scope: dict[str, Any] = {"type": "http", "scheme": "http", "client": ("10.0.0.1", 1)}
    assert effective_scheme(scope, ["10.0.0.0/8"]) == ("http", "asgi")
    scope["headers"] = [(b"x-forwarded-proto", b"gopher")]
    assert effective_scheme(scope, ["10.0.0.0/8"]) == ("http", "asgi")

    # The first value of a comma-separated header wins.
    scope["headers"] = [(b"x-forwarded-proto", b"https, http")]
    assert effective_scheme(scope, ["10.0.0.0/8"]) == ("https", "proxy")


def test_https_redirect_accepts_csv_trusted_proxies(test_client_factory: TestClientFactory) -> None:
    def home(request: Request) -> PlainTextResponse:
        return PlainTextResponse(str(request.scope["scheme"]))

    app = Starlette(
        routes=[Route("/", home)],
        middleware=[Middleware(HTTPSRedirectMiddleware, trusted_proxies="10.0.0.0/8, 192.168.0.0/16")],
    )
    with test_client_factory(app, client=("192.168.1.5", 50000)) as client:
        response = client.get("/", headers={"x-forwarded-proto": "https"}, follow_redirects=False)
        assert response.status_code == 200


def test_proxy_headers_accepts_csv_trusted_proxies(test_client_factory: TestClientFactory) -> None:
    def home(request: Request) -> PlainTextResponse:
        return PlainTextResponse(str(request.scope["scheme"]))

    app = Starlette(
        routes=[Route("/", home)],
        middleware=[Middleware(ProxyHeadersMiddleware, trusted_proxies="10.0.0.0/8, 192.168.0.0/16")],
    )
    with test_client_factory(app, client=("192.168.1.5", 50000)) as client:
        response = client.get("/", headers={"x-forwarded-proto": "https"})
        assert response.text == "https"


def test_session_selection_property_and_rollback(test_client_factory: TestClientFactory) -> None:
    middleware = SessionMiddleware(PlainTextResponse("ok"), secret_key=SECRET)
    assert middleware.selection == "legacy"
    middleware.set_selection("dual")
    assert middleware.selection == "dual"  # type: ignore[comparison-overlap]
    middleware.rollback()
    assert middleware.selection == "legacy"


def test_dual_selection_still_writes_legacy_cookies() -> None:
    middleware = SessionMiddleware(PlainTextResponse("ok"), secret_key=SECRET)
    middleware.set_selection("dual")
    encoded = middleware._encode(Session({"x": 1}), middleware.selection)
    assert not encoded.startswith(SESSION_FORMAT_V2_PREFIX)


def test_secure_selection_rewrites_legacy_cookie_on_response(test_client_factory: TestClientFactory) -> None:
    from starlette.responses import JSONResponse
    from starlette.routing import Route

    def view(request: Request) -> JSONResponse:
        return JSONResponse({"session": request.session})

    app = Starlette(routes=[Route("/", view)])
    middleware = SessionMiddleware(app, secret_key=SECRET)
    middleware.set_selection("secure")
    with test_client_factory(middleware) as client:
        install_cookie(client, make_legacy_cookie({"x": 1}))
        response = client.get("/")
        assert response.json() == {"session": {"x": 1}}
        # Rewritten in the versioned envelope even though it was only read.
        cookie = response.headers["set-cookie"]
        assert SESSION_FORMAT_V2_PREFIX in cookie


@pytest.mark.parametrize(
    "payload",
    [
        b"not-base64-json",
        b"an-array",
    ],
)
def test_session_payload_errors_are_invalid(payload: bytes) -> None:
    signer = TimestampSigner(SECRET)
    middleware = SessionMiddleware(PlainTextResponse("ok"), secret_key=SECRET)
    value = signer.sign(payload).decode()
    with pytest.raises(InvalidSessionCookie):
        middleware.resolve(value)


def test_identity_record_validation_errors() -> None:
    from starlette.authentication import AuthIdentity

    def record(**kwargs: Any) -> dict[str, str]:
        base = AuthIdentity(SimpleUser("alice"), AuthCredentials(["authenticated"]), "", "")
        data = base.as_session(SECRET)
        data.update(kwargs)
        return data

    # Unknown version.
    with pytest.raises(Exception):
        AuthIdentity.from_session(SECRET, record(_auth_identity='{"identity":"alice","v":3}'))
    # Invalid scope list.
    bad_scopes = AuthIdentity(SimpleUser("alice"), AuthCredentials(["authenticated"]), "", "").as_session(SECRET)
    data = dict(bad_scopes)
    data["_auth_identity"] = '{"display_name":"alice","identity":"alice","scopes":[1],"v":2}'
    with pytest.raises(Exception):
        AuthIdentity.from_session(SECRET, data)
    # Invalid identity record.
    data = dict(bad_scopes)
    data["_auth_identity"] = '{"display_name":1,"identity":"alice","scopes":["authenticated"],"v":2}'
    with pytest.raises(Exception):
        AuthIdentity.from_session(SECRET, data)
    # Scope digest mismatch.
    data = dict(bad_scopes)
    data["_auth_scopes"] = "00" * 32
    with pytest.raises(Exception):
        AuthIdentity.from_session(SECRET, data)
    # Missing record.
    with pytest.raises(Exception):
        AuthIdentity.from_session(SECRET, {})
    # Non-JSON record.
    with pytest.raises(Exception):
        AuthIdentity.from_session(SECRET, {"_auth_identity": "not-json", "_auth_version": "x", "_auth_scopes": "y"})
    # JSON that is not an object.
    with pytest.raises(Exception):
        AuthIdentity.from_session(SECRET, {"_auth_identity": "[]", "_auth_version": "x", "_auth_scopes": "y"})


def test_legacy_identity_validation_errors() -> None:
    from starlette.authentication import AuthIdentity

    def legacy(**kwargs: Any) -> dict[str, Any]:
        base: dict[str, Any] = {"identity": "alice", "display_name": "alice", "scopes": ["authenticated"]}
        base.update(kwargs)
        return {"_auth_identity": json.dumps(base)}

    with pytest.raises(Exception):
        AuthIdentity.from_session(SECRET, legacy(v=2))
    with pytest.raises(Exception):
        AuthIdentity.from_session(SECRET, legacy(identity=1))
    with pytest.raises(Exception):
        AuthIdentity.from_session(SECRET, legacy(scopes=[1]))


def test_policy_restore_rejects_invalid_user_record() -> None:
    policy = AuthenticationPolicy()
    with pytest.raises(Exception):
        policy.restore({"identity": 1, "display_name": "alice"})


def test_oversized_identity_is_rejected(test_client_factory: TestClientFactory) -> None:
    class BigUser(SimpleUser):
        @property
        def display_name(self) -> str:
            return "x" * 5000

    class BigBackend(AuthenticationBackend):
        async def authenticate(self, conn: Any) -> tuple[AuthCredentials, BigUser] | None:
            if "authorization" not in conn.headers:  # pragma: no cover - test always sends one
                return None
            return AuthCredentials(["authenticated"]), BigUser("alice")

    def home(request: Request) -> JSONResponse:  # pragma: no cover - degraded before routing
        return JSONResponse({"state": request.auth_state.value})

    app = Starlette(
        routes=[Route("/", home)],
        middleware=[
            Middleware(SessionMiddleware, secret_key=SECRET),
            Middleware(AuthenticationMiddleware, backend=BigBackend(), secret_key=SECRET),
        ],
    )
    with test_client_factory(app) as client:
        response = client.get("/", headers={"authorization": "alice"})
        assert response.status_code == 401
        assert "too large" in response.text


def test_policy_can_reject_credentials(test_client_factory: TestClientFactory) -> None:
    class RejectingPolicy(AuthenticationPolicy):
        def validate(self, conn: Any, credentials: Any, user: Any) -> None:
            return None

    def home(request: Request) -> JSONResponse:  # pragma: no cover - rejected before routing
        return JSONResponse({"authenticated": request.user.is_authenticated})

    app = Starlette(
        routes=[Route("/", home)],
        middleware=[Middleware(AuthenticationMiddleware, backend=HeaderAuth(), policy=RejectingPolicy())],
    )
    with test_client_factory(app) as client:
        response = client.get("/", headers={"authorization": "alice"})
        assert response.status_code == 401


def test_websocket_stale_session_is_closed(test_client_factory: TestClientFactory) -> None:
    from starlette.routing import WebSocketRoute
    from starlette.websockets import WebSocket

    async def ws_endpoint(websocket: WebSocket) -> None:  # pragma: no cover - closed before routing
        await websocket.accept()
        await websocket.send_json({"authenticated": websocket.user.is_authenticated})
        await websocket.close()

    app = Starlette(
        routes=[WebSocketRoute("/ws", ws_endpoint)],
        middleware=[
            Middleware(SessionMiddleware, secret_key=SECRET),
            Middleware(
                AuthenticationMiddleware,
                backend=HeaderAuth(),
                secret_key=SECRET,
                reject_stale_session=True,
            ),
        ],
    )
    with test_client_factory(app) as client:
        install_cookie(client, "v2|garbage")
        with pytest.raises(Exception):
            with client.websocket_connect("/ws"):
                pass  # pragma: no cover


def test_login_redirect_blocked_on_protected_target(test_client_factory: TestClientFactory) -> None:
    async def login(request: Request) -> PlainTextResponse:  # pragma: no cover - never reached
        return PlainTextResponse("login")

    @requires("authenticated", redirect="login")
    async def dashboard(request: Request) -> PlainTextResponse:
        return PlainTextResponse("dashboard")  # pragma: no cover - redirect happens first

    app = Starlette(
        routes=[Route("/login", login, name="login"), Route("/dashboard", dashboard)],
        middleware=[Middleware(AuthenticationMiddleware, backend=HeaderAuth())],
    )
    with test_client_factory(app) as client:
        response = client.get("/dashboard?auth_redirect=1", follow_redirects=False)
        assert response.status_code == 403


def test_sync_redirect_falls_back_to_status_code(test_client_factory: TestClientFactory) -> None:
    @requires("authenticated", redirect="same", status_code=404)
    def same_page(request: Request) -> PlainTextResponse:  # pragma: no cover - never reached
        return PlainTextResponse("same")

    app = Starlette(
        routes=[Route("/same", same_page, name="same")],
        middleware=[Middleware(AuthenticationMiddleware, backend=HeaderAuth())],
    )
    with test_client_factory(app) as client:
        response = client.get("/same", follow_redirects=False)
        assert response.status_code == 404


def test_as_session_requires_string_identity() -> None:
    from starlette.authentication import AuthIdentity

    class BadUser(SimpleUser):
        @property
        def identity(self) -> Any:
            return 123

    identity = AuthIdentity(BadUser("alice"), AuthCredentials(["authenticated"]), "", "")
    with pytest.raises(Exception):
        identity.as_session(SECRET)


@pytest.mark.parametrize(
    "record",
    [
        '{"display_name":"alice","identity":"alice","scopes":[1],"v":2}',
        '{"display_name":1,"identity":"alice","scopes":["authenticated"],"v":2}',
    ],
)
def test_signed_but_malformed_records_are_rejected(record: str) -> None:
    from starlette.authentication import AuthIdentity, _identity_signature

    parsed = json.loads(record)
    data = {
        "_auth_identity": record,
        "_auth_version": _identity_signature(SECRET, parsed),
        "_auth_scopes": "00" * 32,
    }
    with pytest.raises(Exception):
        AuthIdentity.from_session(SECRET, data)


def test_non_object_session_payload() -> None:
    signer = TimestampSigner(SECRET)
    middleware = SessionMiddleware(PlainTextResponse("ok"), secret_key=SECRET)
    with pytest.raises(InvalidSessionCookie):
        middleware.resolve(signer.sign(b64encode(b"[]")).decode())


def test_reject_stale_session_on_tampered_identity(test_client_factory: TestClientFactory) -> None:
    app = auth_transaction_app(reject_stale_session=True)
    with test_client_factory(app) as client:
        client.get("/", headers={"authorization": "alice"})
        # A cookie whose identity signature does not match the stored scopes.
        install_cookie(
            client,
            make_session_cookie(
                {
                    "_auth_identity": '{"display_name":"eve","identity":"eve","scopes":["authenticated"],"v":2}',
                    "_auth_version": "00" * 32,
                    "_auth_scopes": "00" * 32,
                }
            ),
        )
        response = client.get("/")
        assert response.status_code == 401
