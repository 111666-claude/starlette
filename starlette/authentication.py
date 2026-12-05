from __future__ import annotations

import functools
import hashlib
import hmac
import inspect
import json
from collections.abc import Callable, Sequence
from dataclasses import dataclass
from typing import Any, ParamSpec
from urllib.parse import urlencode

from starlette._utils import is_async_callable
from starlette.exceptions import HTTPException
from starlette.requests import (
    AuthenticationFailure,
    AuthState,
    HTTPConnection,
    Request,
    SessionState,
)
from starlette.responses import RedirectResponse
from starlette.websockets import WebSocket

_P = ParamSpec("_P")

# Re-exported for ``from starlette.authentication import ...`` users.
__all__ = [
    "AuthCredentials",
    "AuthIdentity",
    "AuthenticationBackend",
    "AuthenticationError",
    "AuthenticationFailure",
    "AuthenticationPolicy",
    "AuthState",
    "BaseUser",
    "SessionIdentityError",
    "SessionState",
    "SimpleUser",
    "UnauthenticatedUser",
    "has_required_scope",
    "requires",
    "scope_digest",
]

# Session keys owned by the authentication transaction. Everything else in the
# session is application data and is preserved verbatim.
SESSION_IDENTITY_KEY = "_auth_identity"
SESSION_VERSION_KEY = "_auth_version"
SESSION_CREDENTIALS_KEY = "_auth_scopes"

# Scope keys published by the transaction. They are intentionally separate
# from the historical "auth"/"user" keys so that a request which fails the
# transaction never exposes a half-committed identity.
AUTH_IDENTITY_KEY = "auth_identity"
AUTH_VERSION_KEY = "auth_version"
AUTH_COMMIT_KEY = "auth_committed"
AUTH_POLICY_KEY = "auth_policy"


def has_required_scope(conn: HTTPConnection, scopes: Sequence[str]) -> bool:
    return all(scope in conn.auth.scopes for scope in scopes)


# Query parameter that marks a request as having been sent through login. A
# redirect target that itself carries this marker is not redirected again, so
# a misconfigured `redirect=` (for example to the same protected page) cannot
# produce a loop.
LOGIN_REDIRECT_MARKER = "auth_redirect"


def redirect_to_login(request: Request, redirect: str) -> RedirectResponse | None:
    """
    Build the login redirect for an unauthenticated request.

    Returns ``None`` when redirecting would loop: the request already carries
    the login marker (the login page itself would redirect back), or the target
    URL is the current URL. Callers then fall back to the configured status
    code instead of emitting a redirect the client will bounce on forever.

    The historical ``next`` query parameter is preserved unchanged.
    """
    if LOGIN_REDIRECT_MARKER in request.query_params:
        return None
    next_url = request.url_for(redirect)
    if str(next_url) == str(request.url):
        return None
    orig_request_qparam = urlencode({"next": str(request.url)})
    return RedirectResponse(url=f"{next_url}?{orig_request_qparam}", status_code=303)


def requires(
    scopes: str | Sequence[str],
    status_code: int = 403,
    redirect: str | None = None,
) -> Callable[[Callable[_P, Any]], Callable[_P, Any]]:
    scopes_list = [scopes] if isinstance(scopes, str) else list(scopes)

    def decorator(
        func: Callable[_P, Any],
    ) -> Callable[_P, Any]:
        sig = inspect.signature(func)
        for idx, parameter in enumerate(sig.parameters.values()):
            if parameter.name == "request" or parameter.name == "websocket":
                type_ = parameter.name
                break
        else:
            raise Exception(f'No "request" or "websocket" argument on function "{func}"')

        if type_ == "websocket":
            # Handle websocket functions. (Always async)
            @functools.wraps(func)
            async def websocket_wrapper(*args: _P.args, **kwargs: _P.kwargs) -> None:
                websocket = kwargs.get("websocket", args[idx] if idx < len(args) else None)
                assert isinstance(websocket, WebSocket), (
                    "Parameter with name 'websocket' is required to be of type 'WebSocket'"
                    f" not '{type(websocket).__name__}'"
                )

                if not has_required_scope(websocket, scopes_list):
                    await websocket.close()
                else:
                    await func(*args, **kwargs)

            return websocket_wrapper

        elif is_async_callable(func):
            # Handle async request/response functions.
            @functools.wraps(func)
            async def async_wrapper(*args: _P.args, **kwargs: _P.kwargs) -> Any:
                request = kwargs.get("request", args[idx] if idx < len(args) else None)
                assert isinstance(request, Request), (
                    f"Parameter with name 'request' is required to be of type 'Request' not '{type(request).__name__}'"
                )

                if not has_required_scope(request, scopes_list):
                    if redirect is not None:
                        redirect_response = redirect_to_login(request, redirect)
                        if redirect_response is not None:
                            return redirect_response
                    raise HTTPException(status_code=status_code)
                return await func(*args, **kwargs)

            return async_wrapper

        else:
            # Handle sync request/response functions.
            @functools.wraps(func)
            def sync_wrapper(*args: _P.args, **kwargs: _P.kwargs) -> Any:
                request = kwargs.get("request", args[idx] if idx < len(args) else None)
                assert isinstance(request, Request), (
                    f"Parameter with name 'request' is required to be of type 'Request' not '{type(request).__name__}'"
                )

                if not has_required_scope(request, scopes_list):
                    if redirect is not None:
                        redirect_response = redirect_to_login(request, redirect)
                        if redirect_response is not None:
                            return redirect_response
                    raise HTTPException(status_code=status_code)
                return func(*args, **kwargs)

            return sync_wrapper

    return decorator


class AuthenticationError(Exception):
    pass


class AuthenticationBackend:
    async def authenticate(self, conn: HTTPConnection) -> tuple[AuthCredentials, BaseUser] | None:
        raise NotImplementedError()  # pragma: no cover


class AuthCredentials:
    def __init__(self, scopes: Sequence[str] | None = None):
        self.scopes = [] if scopes is None else list(scopes)


class BaseUser:
    @property
    def is_authenticated(self) -> bool:
        raise NotImplementedError()  # pragma: no cover

    @property
    def display_name(self) -> str:
        raise NotImplementedError()  # pragma: no cover

    @property
    def identity(self) -> str:
        raise NotImplementedError()  # pragma: no cover


class SimpleUser(BaseUser):
    def __init__(self, username: str, display_name: str | None = None) -> None:
        self.username = username
        self._display_name = username if display_name is None else display_name

    @property
    def is_authenticated(self) -> bool:
        return True

    @property
    def display_name(self) -> str:
        return self._display_name

    @property
    def identity(self) -> str:
        return self.username


class UnauthenticatedUser(BaseUser):
    @property
    def is_authenticated(self) -> bool:
        return False

    @property
    def display_name(self) -> str:
        return ""

    @property
    def identity(self) -> str:
        return ""


# --- session <-> identity conversion -----------------------------------------


class SessionIdentityError(Exception):
    """A stored session identity cannot be converted safely."""


def _scope_digest(scopes: Sequence[str]) -> str:
    # Sorted so the order a backend happens to return does not create a
    # spurious version change.
    return hashlib.sha256("\x1f".join(sorted(scopes)).encode("utf-8")).hexdigest()


# Public alias used by the middleware and by custom policies.
scope_digest = _scope_digest


class AuthenticationPolicy:
    """
    Validates a backend and session result before it can become the current
    identity.

    The default policy is deliberately permissive: it exists so the
    transaction has something to commit against, not to change what a backend
    is allowed to return. Subclass it -- or pass any object with the same
    methods -- to add scope windows, signature checks or identity allowlists.
    """

    def validate(
        self,
        conn: HTTPConnection,
        credentials: AuthCredentials,
        user: BaseUser,
    ) -> AuthCredentials | None:
        """Return the credentials to commit, or ``None`` to reject them."""
        return credentials

    def current_scopes(self, conn: HTTPConnection) -> Sequence[str] | None:
        """
        Return the scopes currently granted to the user of this connection.

        ``None`` means the policy does not track scope windows and the session
        credentials are accepted as stored. A policy that hardens
        authorisation should override this and return the current grant, so a
        session cannot keep an obsolete scope after the backend stopped
        returning it.
        """
        return None

    def validate_session(
        self,
        conn: HTTPConnection,
        data: dict[str, Any],
        credentials: AuthCredentials,
        user: BaseUser,
    ) -> AuthCredentials | None:
        """
        Validate identity data restored from the session.

        This runs after the stored signature has been verified. Returning
        ``None`` revokes the stale session.
        """
        granted = self.current_scopes(conn)
        if granted is not None and not all(scope in granted for scope in credentials.scopes):
            return None
        return credentials

    def convert(self, user: BaseUser) -> BaseUser:
        """Convert a freshly authenticated user for storage in the session."""
        return user

    def restore(self, data: dict[str, Any]) -> BaseUser:
        """Rebuild a user from session data."""
        identity = data.get("identity")
        display_name = data.get("display_name")
        if not isinstance(identity, str) or not isinstance(display_name, str):
            raise SessionIdentityError("invalid user record")
        return SimpleUser(identity, display_name)


@dataclass(frozen=True)
class AuthIdentity:
    """The durable, signed identity stored in the session."""

    user: BaseUser
    credentials: AuthCredentials
    # HMAC over (identity, scopes). A mismatch means the stored data was not
    # produced by this deployment and must not be trusted.
    signature: str
    version: str

    def as_session(self, secret_key: str) -> dict[str, str]:
        if not isinstance(self.user.identity, str):
            raise SessionIdentityError("user identity must be a string")
        record = {
            "identity": self.user.identity,
            "display_name": self.user.display_name,
            "scopes": list(self.credentials.scopes),
            "v": 2,
        }
        signature = _identity_signature(secret_key, record)
        return {
            SESSION_IDENTITY_KEY: json.dumps(record, separators=(",", ":"), sort_keys=True),
            SESSION_VERSION_KEY: signature,
            SESSION_CREDENTIALS_KEY: _scope_digest(self.credentials.scopes),
        }

    @classmethod
    def from_session(
        cls,
        secret_key: str,
        data: dict[str, Any],
        *,
        accept_legacy: bool = True,
    ) -> AuthIdentity:
        """
        Read an identity record that previous versions of this middleware may
        have written.

        Records written by an earlier implementation used a flat session dict
        with no version marker. ``accept_legacy`` allows those to be read and,
        on the next write, upgraded to the current signed format. If a legacy
        record cannot be understood exactly, it raises instead of guessing, so
        the caller degrades instead of honouring half a record.
        """
        raw = data.get(SESSION_IDENTITY_KEY)
        signature = data.get(SESSION_VERSION_KEY)
        scopes_digest = data.get(SESSION_CREDENTIALS_KEY)
        if not isinstance(raw, str) or not isinstance(signature, str) or not isinstance(scopes_digest, str):
            # A record written by an earlier implementation has the identity
            # but no companion signature.
            if accept_legacy and isinstance(raw, str) and signature is None:
                return cls._from_legacy(secret_key, data)
            raise SessionIdentityError("missing session identity record")
        record = _parse_record(raw)
        version = record.get("v")
        if version != 2:
            raise SessionIdentityError("unsupported session identity version")
        if not hmac.compare_digest(signature, _identity_signature(secret_key, record)):
            raise SessionIdentityError("session identity signature mismatch")
        scopes = record.get("scopes")
        identity = record.get("identity")
        display_name = record.get("display_name")
        if not isinstance(scopes, list) or not all(isinstance(item, str) for item in scopes):
            raise SessionIdentityError("invalid scope list")
        if not isinstance(identity, str) or not isinstance(display_name, str):
            raise SessionIdentityError("invalid identity record")
        if not hmac.compare_digest(scopes_digest, _scope_digest(scopes)):
            raise SessionIdentityError("session credentials digest mismatch")
        return cls(SimpleUser(identity, display_name), AuthCredentials(scopes), signature, scopes_digest)

    @classmethod
    def _from_legacy(cls, secret_key: str, data: dict[str, Any]) -> AuthIdentity:
        # v1: the payload association was a plain JSON object under the
        # identity key, without a separate signature. The enclosing cookie is
        # still verified by ``SessionMiddleware``; this record only adds the
        # deployment secret on top. The v2 signature is computed so the next
        # write upgrades it.
        record = _parse_record(data[SESSION_IDENTITY_KEY])
        identity = record.get("identity")
        scopes = record.get("scopes", [])
        display_name = record.get("display_name", identity)
        if record.get("v") not in (None, 1):
            raise SessionIdentityError("unsupported legacy session identity version")
        if not isinstance(identity, str) or not isinstance(display_name, str):
            raise SessionIdentityError("invalid legacy identity record")
        if not isinstance(scopes, list) or not all(isinstance(item, str) for item in scopes):
            raise SessionIdentityError("invalid legacy scope list")
        canonical = {"identity": identity, "display_name": display_name, "scopes": list(scopes), "v": 2}
        signature = _identity_signature(secret_key, canonical)
        return cls(SimpleUser(identity, display_name), AuthCredentials(scopes), signature, _scope_digest(scopes))


def _parse_record(raw: str) -> dict[str, Any]:
    try:
        record = json.loads(raw)
    except ValueError as exc:
        raise SessionIdentityError("session identity is not JSON") from exc
    if not isinstance(record, dict):
        raise SessionIdentityError("session identity is not an object")
    return record


def _identity_signature(secret_key: str, record: dict[str, Any]) -> str:
    canonical = json.dumps(record, separators=(",", ":"), sort_keys=True)
    return hmac.new(secret_key.encode("utf-8"), canonical.encode("utf-8"), hashlib.sha256).hexdigest()
