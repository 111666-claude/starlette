from __future__ import annotations

from collections.abc import Sequence

from starlette._proxy import effective_scheme
from starlette.datastructures import URL
from starlette.responses import PlainTextResponse, RedirectResponse
from starlette.types import ASGIApp, Receive, Scope, Send


class HTTPSRedirectMiddleware:
    """
    Redirect insecure HTTP and WebSocket connections to their secure scheme.

    The scheme is taken from the ASGI server, unless a trusted proxy supplied
    ``X-Forwarded-Proto``. Trusting the forwarded header is opt-in through
    ``trusted_proxies`` so that a directly reachable client cannot claim a
    plain connection is already secure and suppress the redirect, or claim a
    secure one is insecure and create a redirect loop.

    A request that is already marked as a login redirect is never redirected
    again; it continues to the application so the login flow can complete.
    """

    def __init__(self, app: ASGIApp, trusted_proxies: Sequence[str] | str = ()) -> None:
        self.app = app
        if isinstance(trusted_proxies, str):
            self.trusted_proxies = [entry.strip() for entry in trusted_proxies.split(",") if entry.strip()]
        else:
            self.trusted_proxies = list(trusted_proxies)

    async def __call__(self, scope: Scope, receive: Receive, send: Send) -> None:
        if scope["type"] not in ("http", "websocket"):
            await self.app(scope, receive, send)
            return
        scheme, _ = effective_scheme(scope, self.trusted_proxies)
        if scheme in ("http", "ws"):
            # A request arriving through a login redirect is already the target
            # of the single redirect hop; bouncing it back to the same target
            # would loop.
            if LOGIN_REDIRECT_QUERY.encode("ascii") in _query(scope):
                await self.app(scope, receive, send)
                return
            url = URL(scope=scope)
            if not url.netloc:
                await PlainTextResponse("Invalid host header", status_code=400)(scope, receive, send)
                return
            redirect_scheme = {"http": "https", "ws": "wss"}[scheme]
            netloc = url.hostname if url.port in (80, 443) else url.netloc
            url = url.replace(scheme=redirect_scheme, netloc=netloc)
            response = RedirectResponse(url, status_code=307)
            await response(scope, receive, send)
        else:
            await self.app(scope, receive, send)


LOGIN_REDIRECT_QUERY = "auth_redirect"


def _query(scope: Scope) -> bytes:
    return bytes(scope.get("query_string", b""))
