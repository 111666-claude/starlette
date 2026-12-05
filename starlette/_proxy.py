from __future__ import annotations

import ipaddress
from collections.abc import Sequence

from starlette.types import Scope

FORWARDED_PROTO_HEADER = b"x-forwarded-proto"
FORWARDED_HOST_HEADER = b"x-forwarded-host"
FORWARDED_FOR_HEADER = b"x-forwarded-for"

_HTTP_SCHEMES = {"http", "https"}
_WS_SCHEMES = {"ws", "wss"}
_SECURE_SCHEMES = {"https", "wss"}

# Where the effective scheme was taken from. Applications and redirect logic
# can use this instead of guessing from the value.
SCHEME_SOURCE_ASGI = "asgi"
SCHEME_SOURCE_PROXY = "proxy"
SCHEME_SOURCE_KEY = "scheme_source"


def is_trusted_peer(scope: Scope, trusted_hosts: Sequence[str]) -> bool:
    """
    Decide whether the immediate peer is inside the trusted proxy boundary.

    ``trusted_hosts`` accepts exact IPs and CIDR ranges, plus ``"*"`` to trust
    any peer. An empty list trusts nobody, which keeps the historical behaviour
    unchanged for applications that never opt in.
    """
    if not trusted_hosts:
        return False
    if "*" in trusted_hosts:
        return True
    client = scope.get("client")
    if not client:
        return False
    try:
        ip = ipaddress.ip_address(client[0])
    except ValueError:
        return False
    for entry in trusted_hosts:
        try:
            network = ipaddress.ip_network(entry, strict=False)
        except ValueError:
            continue
        if ip.version == network.version and ip in network:
            return True
    return False


def first_header(scope: Scope, name: bytes) -> str | None:
    """Return the first value of a request header, without the proxy list."""
    for key, value in scope.get("headers", []):
        if key.lower() == name:
            try:
                return str(value.decode("latin-1").split(",", 1)[0].strip())
            except UnicodeDecodeError:  # pragma: no cover - latin-1 cannot fail
                return None
    return None


def effective_scheme(scope: Scope, trusted_hosts: Sequence[str]) -> tuple[str, str]:
    """
    Return ``(scheme, source)`` for the connection.

    ``scope["scheme"]`` set by the ASGI server is authoritative. A forwarded
    scheme is only honoured when the immediate peer is trusted, so a client
    that can reach the application directly cannot make it believe a plain
    connection is secure (or turn a secure one into a redirect loop).

    The forwarded value must describe the same kind of connection: an HTTP
    connection accepts ``http``/``https`` and a WebSocket connection accepts
    ``ws``/``wss`` (``http``/``https`` are translated to the websocket pair).
    Anything else is ignored.
    """
    scheme = str(scope.get("scheme", "http")).lower()
    if not is_trusted_peer(scope, trusted_hosts):
        return scheme, SCHEME_SOURCE_ASGI
    forwarded = first_header(scope, FORWARDED_PROTO_HEADER)
    if forwarded is None:
        return scheme, SCHEME_SOURCE_ASGI
    forwarded = forwarded.lower()
    if scheme in _WS_SCHEMES:
        mapped = {"http": "ws", "https": "wss", "ws": "ws", "wss": "wss"}.get(forwarded)
    else:
        mapped = {"http": "http", "https": "https"}.get(forwarded)
    if mapped is None:
        return scheme, SCHEME_SOURCE_ASGI
    # A trusted proxy may report a more secure scheme than the direct
    # connection (terminating TLS), but never a less secure one: telling an
    # already-secure connection it is plaintext is a downgrade and is ignored.
    if scheme in _SECURE_SCHEMES and mapped not in _SECURE_SCHEMES:
        return scheme, SCHEME_SOURCE_ASGI
    return mapped, SCHEME_SOURCE_PROXY


def apply_effective_scheme(scope: Scope, trusted_hosts: Sequence[str]) -> bool:
    """
    Publish the effective scheme on the scope from a trusted proxy.

    The ASGI-provided value is retained in ``scope["server_scheme"]`` so code
    can still tell what the direct connection used. Returns whether the scheme
    was rewritten.
    """
    scheme, source = effective_scheme(scope, trusted_hosts)
    if source != SCHEME_SOURCE_PROXY:
        return False
    scope.setdefault("server_scheme", scope.get("scheme"))
    scope["scheme"] = scheme
    scope[SCHEME_SOURCE_KEY] = source
    return True
