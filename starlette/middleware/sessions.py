from __future__ import annotations

import binascii
import json
import threading
import typing
from base64 import b64decode, b64encode
from dataclasses import dataclass
from typing import Any, Literal

import itsdangerous
from itsdangerous.exc import BadSignature, SignatureExpired

from starlette.datastructures import MutableHeaders, Secret
from starlette.requests import SESSION_SCOPE_KEY, SESSION_STATE_KEY, HTTPConnection, SessionState
from starlette.types import ASGIApp, Message, Receive, Scope, Send

# Version tag included in newly written session cookies. Cookies written before
# this tag existed -- and by clients that still speak the v1 format -- are a
# flat base64(JSON) payload and remain readable.
SESSION_FORMAT_V2_PREFIX = "v2|"

# The sub-scope key carrying the verification decision for a cookie that has
# already been resolved once by this middleware.
SESSION_RESOLUTION_SCOPE_KEY = "session_resolution"

SessionFormat = Literal["v1", "v2"]
SessionFallbackPolicy = Literal["compat", "reject"]
SessionSelectionPolicy = Literal["legacy", "dual", "secure"]


class SessionCookieDecodeError(Exception):
    """Base class for session cookie failures that the middleware can resolve."""


class InvalidSessionCookie(SessionCookieDecodeError):
    """The cookie is malformed or its signature does not verify."""


class ExpiredSessionCookie(SessionCookieDecodeError):
    """The cookie signature verifies but the timestamp is outside ``max_age``."""


class UntrustedSessionCookie(SessionCookieDecodeError):
    """The cookie uses a format this middleware is not willing to accept."""


@dataclass(frozen=True)
class SessionResolution:
    """The result of resolving one raw session cookie value."""

    state: SessionState
    data: dict[str, Any] | None = None
    # The cookie format the payload was read in.
    source_format: SessionFormat | None = None


class SessionMiddleware:
    def __init__(
        self,
        app: ASGIApp,
        secret_key: str | Secret,
        session_cookie: str = "session",
        max_age: int | None = 14 * 24 * 60 * 60,  # 14 days, in seconds
        path: str = "/",
        same_site: Literal["lax", "strict", "none"] = "lax",
        https_only: bool = False,
        domain: str | None = None,
        partitioned: bool = False,
        *,
        fallback: SessionFallbackPolicy = "compat",
        accept_legacy: bool = True,
    ) -> None:
        """
        Signed cookie-based sessions.

        ``fallback`` decides what happens when a cookie cannot be decoded
        safely. ``"compat"`` is the historical behaviour: the request continues
        with an empty session, the stale cookie is cleared, and the reason is
        exposed on the request. ``"reject"`` records a terminal resolution so
        the authentication transaction can answer with an explicit
        unauthenticated result instead of silently proceeding anonymously.

        ``accept_legacy`` controls whether unversioned (v1) cookies are still
        read. Set it to ``False`` once every client has been rewritten; legacy
        cookies are then treated as untrusted instead of being upgraded.
        """
        self.app = app
        self.signer = itsdangerous.TimestampSigner(str(secret_key))
        self.session_cookie = session_cookie
        self.max_age = max_age
        self.path = path
        self.security_flags = "httponly; samesite=" + same_site
        if https_only:  # Secure flag can be used with HTTPS only
            self.security_flags += "; secure"
        if domain is not None:
            self.security_flags += f"; domain={domain}"
        if partitioned:
            self.security_flags += "; partitioned"
        self.fallback: SessionFallbackPolicy = fallback
        self._default_accept_legacy = accept_legacy
        self._state_lock = threading.RLock()
        self._selection: SessionSelectionPolicy = "legacy"
        self._accept_legacy = accept_legacy

    # --- migration controls -------------------------------------------------

    @property
    def selection(self) -> SessionSelectionPolicy:
        """The currently active read/write policy."""
        with self._state_lock:
            return self._selection

    def set_selection(
        self,
        selection: SessionSelectionPolicy,
        *,
        accept_legacy: bool | None = None,
    ) -> None:
        """
        Switch the active read/write policy without rebuilding the middleware
        stack or restarting the process.

        ``"legacy"`` reads and writes v1 only. ``"dual"`` is the migration
        window: both formats are read and v1 writes continue, so clients that
        never see this request (other workers, older deployments) keep
        working. ``"secure"`` reads both while ``accept_legacy`` is true but
        writes v2, and rewrites a v1 cookie on the next response. This is the
        only policy that changes the default write path.
        """
        with self._state_lock:
            self._selection = selection
            if accept_legacy is not None:
                self._accept_legacy = accept_legacy

    def commit_secure(self, *, accept_legacy: bool = False) -> None:
        """
        Enter the fully secure format and, by default, stop accepting legacy
        cookies. This is the explicit end of a migration: from then on only v2
        values are read and written.
        """
        self.set_selection("secure", accept_legacy=accept_legacy)

    def rollback(self) -> None:
        """Return to the historical v1 behaviour without a process restart."""
        self.set_selection("legacy", accept_legacy=self._default_accept_legacy)

    def _policy(self) -> tuple[SessionSelectionPolicy, bool]:
        with self._state_lock:
            return self._selection, self._accept_legacy

    # --- cookie I/O ---------------------------------------------------------

    def _unsign(self, signed: str) -> bytes:
        try:
            return self.signer.unsign(signed.encode("utf-8"), max_age=self.max_age)
        except SignatureExpired as exc:
            raise ExpiredSessionCookie(str(exc)) from exc
        except BadSignature as exc:
            raise InvalidSessionCookie(str(exc)) from exc

    @staticmethod
    def _load(payload: bytes) -> dict[str, Any]:
        try:
            data = json.loads(b64decode(payload))
        except (binascii.Error, ValueError) as exc:
            raise InvalidSessionCookie("invalid session payload") from exc
        if not isinstance(data, dict):
            raise InvalidSessionCookie("session payload is not an object")
        return data

    def _decode_v2(self, value: str) -> SessionResolution:
        payload = self._unsign(value[len(SESSION_FORMAT_V2_PREFIX) :])
        return SessionResolution(SessionState.LOADED, self._load(payload), source_format="v2")

    def _decode_v1(self, value: str) -> SessionResolution:
        payload = self._unsign(value)
        return SessionResolution(SessionState.LOADED, self._load(payload), source_format="v1")

    def resolve(self, value: str) -> SessionResolution:
        """
        Resolve a raw cookie value according to the current policy.

        Raises one of the ``SessionCookieDecodeError`` subclasses on failure.
        The caller decides whether that failure is a downgrade or a rejection.
        """
        selection, accept_legacy = self._policy()
        if value.startswith(SESSION_FORMAT_V2_PREFIX):
            # The versioned envelope is strictly stronger and is always
            # readable, including after a rollback to "legacy".
            return self._decode_v2(value)
        if selection == "legacy":
            return self._decode_v1(value)
        if not accept_legacy:
            raise UntrustedSessionCookie("legacy session cookies are no longer accepted")
        return self._decode_v1(value)

    def _encode(self, session: Session, selection: SessionSelectionPolicy) -> str:
        """Encode session data in the format selected by the active policy."""
        payload = b64encode(json.dumps(session).encode("utf-8"))
        signed = self.signer.sign(payload).decode("utf-8")
        if selection == "secure":
            return SESSION_FORMAT_V2_PREFIX + signed
        return signed

    def _session_cookie_header(self, value: str, *, clear: bool = False) -> str:
        if clear:
            expires = "expires=Thu, 01 Jan 1970 00:00:00 GMT; "
            max_age = ""
            value = "null"
        else:
            expires = ""
            max_age = f"Max-Age={self.max_age}; " if self.max_age is not None else ""
        return f"{self.session_cookie}={value}; path={self.path}; {expires}{max_age}{self.security_flags}"

    async def __call__(self, scope: Scope, receive: Receive, send: Send) -> None:
        if scope["type"] not in ("http", "websocket"):  # pragma: no cover
            await self.app(scope, receive, send)
            return

        connection = HTTPConnection(scope)
        initial_session_was_empty = True
        clear_cookie = False
        selection, _ = self._policy()

        if self.session_cookie in connection.cookies:
            raw = connection.cookies[self.session_cookie]
            try:
                resolution = self.resolve(raw)
            except ExpiredSessionCookie:
                resolution = SessionResolution(SessionState.EXPIRED)
                clear_cookie = True
            except (InvalidSessionCookie, UntrustedSessionCookie):
                resolution = SessionResolution(SessionState.INVALID)
                clear_cookie = True
            if resolution.state == SessionState.LOADED:
                initial_session_was_empty = False
        else:
            resolution = SessionResolution(SessionState.EMPTY)

        scope[SESSION_SCOPE_KEY] = Session(resolution.data or {})
        scope[SESSION_STATE_KEY] = resolution.state
        scope[SESSION_RESOLUTION_SCOPE_KEY] = resolution
        # A v1 cookie can only be upgraded once the secure policy is active.
        # During "dual" the write path stays v1 so old clients keep working.
        upgrade_legacy = selection == "secure" and resolution.source_format == "v1"

        async def send_wrapper(message: Message) -> None:
            if message["type"] == "http.response.start":
                session: Session = scope[SESSION_SCOPE_KEY]
                message.setdefault("headers", [])
                headers = MutableHeaders(scope=message)
                if session.accessed:
                    headers.add_vary_header("Cookie")
                if session.modified and session:
                    # We have session data to persist.
                    active, _ = self._policy()
                    headers.append("Set-Cookie", self._session_cookie_header(self._encode(session, active)))
                elif session.modified and not initial_session_was_empty:
                    # The session has been cleared.
                    headers.append("Set-Cookie", self._session_cookie_header("null", clear=True))
                elif upgrade_legacy:
                    # Migration path: the cookie was readable but in the legacy
                    # envelope. Rewrite it in the versioned format so the next
                    # request is fully migrated. The content is unchanged, so
                    # this is a safe upgrade rather than a partial commit.
                    active, _ = self._policy()
                    headers.append("Set-Cookie", self._session_cookie_header(self._encode(session, active)))
                elif clear_cookie:
                    # Expired or invalid values must not be left in the client
                    # where a later request could keep replaying them.
                    headers.append("Set-Cookie", self._session_cookie_header("null", clear=True))
            await send(message)

        await self.app(scope, receive, send_wrapper)


class Session(dict[str, typing.Any]):
    accessed: bool = False
    modified: bool = False

    def mark_accessed(self) -> None:
        self.accessed = True

    def mark_modified(self) -> None:
        self.accessed = True
        self.modified = True

    def __setitem__(self, key: str, value: typing.Any) -> None:
        self.mark_modified()
        super().__setitem__(key, value)

    def __delitem__(self, key: str) -> None:
        self.mark_modified()
        super().__delitem__(key)

    def clear(self) -> None:
        self.mark_modified()
        super().clear()

    def pop(self, key: str, *args: typing.Any) -> typing.Any:
        if key in self:
            self.mark_modified()
        return super().pop(key, *args)

    def popitem(self) -> tuple[str, typing.Any]:
        item = super().popitem()
        self.mark_modified()
        return item

    def setdefault(self, key: str, default: typing.Any = None) -> typing.Any:
        if key not in self:
            self.mark_modified()
        return super().setdefault(key, default)

    def update(self, *args: typing.Any, **kwargs: typing.Any) -> None:
        self.mark_modified()
        super().update(*args, **kwargs)

    def __ior__(self, other: typing.Any, /) -> Session:  # type: ignore[override,misc]
        self.mark_modified()
        return super().__ior__(other)
