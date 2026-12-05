from __future__ import annotations

from collections.abc import Sequence

from starlette._proxy import apply_effective_scheme
from starlette.types import ASGIApp, Receive, Scope, Send


class ProxyHeadersMiddleware:
    """
    Apply ``X-Forwarded-Proto`` from trusted peers to the request scheme.

    This middleware exists so that the scheme used by
    ``HTTPSRedirectMiddleware``, ``request.url`` and login redirects all agree
    behind a reverse proxy. The forwarded header has no effect unless the
    immediate peer matches ``trusted_proxies``; a request that arrives from an
    untrusted address keeps its ASGI scheme and cannot influence redirects.

    ``trusted_proxies`` accepts exact IPs and CIDR ranges. ``"*"`` trusts every
    peer and should only be used when the application is not directly
    reachable.
    """

    def __init__(self, app: ASGIApp, trusted_proxies: Sequence[str] | str = ()) -> None:
        self.app = app
        if isinstance(trusted_proxies, str):
            self.trusted_proxies = [entry.strip() for entry in trusted_proxies.split(",") if entry.strip()]
        else:
            self.trusted_proxies = list(trusted_proxies)

    async def __call__(self, scope: Scope, receive: Receive, send: Send) -> None:
        if scope["type"] in ("http", "websocket"):
            apply_effective_scheme(scope, self.trusted_proxies)
        await self.app(scope, receive, send)
