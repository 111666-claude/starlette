from __future__ import annotations

from collections.abc import Callable

from starlette.authentication import (
    AUTH_COMMIT_KEY,
    AUTH_IDENTITY_KEY,
    AUTH_POLICY_KEY,
    AUTH_VERSION_KEY,
    SESSION_CREDENTIALS_KEY,
    SESSION_IDENTITY_KEY,
    SESSION_VERSION_KEY,
    AuthCredentials,
    AuthenticationBackend,
    AuthenticationError,
    AuthenticationFailure,
    AuthenticationPolicy,
    AuthIdentity,
    BaseUser,
    SessionIdentityError,
    UnauthenticatedUser,
    scope_digest,
)
from starlette.datastructures import Secret
from starlette.requests import (
    AUTH_ERROR_SCOPE_KEY,
    AUTH_STATE_SCOPE_KEY,
    SESSION_SCOPE_KEY,
    SESSION_STATE_KEY,
    AuthState,
    HTTPConnection,
    SessionState,
)
from starlette.responses import PlainTextResponse, Response
from starlette.types import ASGIApp, Receive, Scope, Send

# Hard ceiling on the size of the serialized identity we are willing to store
# in a cookie. Session cookies are usually capped at ~4 KB; a record that
# exceeds this cannot be delivered reliably, so it is rejected explicitly
# rather than truncated.
MAX_IDENTITY_SIZE = 2048


class AuthenticationMiddleware:
    def __init__(
        self,
        app: ASGIApp,
        backend: AuthenticationBackend,
        on_error: Callable[[HTTPConnection, AuthenticationError], Response] | None = None,
        *,
        secret_key: str | Secret | None = None,
        policy: AuthenticationPolicy | None = None,
        accept_legacy_identity: bool = True,
        reject_stale_session: bool = False,
    ) -> None:
        """
        Resolve credentials, users and the session identity in one transaction.

        The middleware never exposes a partially resolved identity. Credentials
        from the backend are parsed, the user is loaded (or restored from the
        session), the policy validates both, and only then are ``scope["auth"]``
        and ``scope["user"]`` replaced. Any failure leaves the previous identity
        untouched on the request, clears the stored session identity, and records
        a distinguishable ``scope["auth_state"]``.

        ``secret_key`` enables session-backed identities. Without it the
        middleware behaves exactly like the historical implementation: a backend
        result is used for the current request and nothing is persisted.

        ``accept_legacy_identity`` allows a pre-signature identity record already
        stored in the session to be upgraded in place. If the record cannot be
        converted safely it is rejected, never partially accepted.

        ``reject_stale_session`` turns an expired or invalid session cookie into
        a terminal unauthenticated response instead of continuing anonymously.
        """
        self.app = app
        self.backend = backend
        self.on_error: Callable[[HTTPConnection, AuthenticationError], Response] = (
            on_error if on_error is not None else self.default_on_error
        )
        self.secret_key = None if secret_key is None else str(secret_key)
        self.policy = AuthenticationPolicy() if policy is None else policy
        self.accept_legacy_identity = accept_legacy_identity
        self.reject_stale_session = reject_stale_session

    # --- transaction helpers ------------------------------------------------

    def _fail(self, scope: Scope, failure: AuthenticationFailure) -> None:
        """Record a terminal failure without publishing any identity."""
        scope[AUTH_STATE_SCOPE_KEY] = failure.state
        scope[AUTH_ERROR_SCOPE_KEY] = failure
        scope.pop("auth", None)
        scope.pop("user", None)
        scope.pop(AUTH_IDENTITY_KEY, None)
        scope[AUTH_COMMIT_KEY] = False

    def _clear_session_identity(self, scope: Scope) -> None:
        """
        Revoke the stored identity in one step.

        Only the authentication-owned keys are removed; application data in
        the session is preserved. The session's mutation tracking makes the
        session middleware rewrite the cookie.
        """
        session = scope.get(SESSION_SCOPE_KEY)
        if session is None:
            return
        for key in (SESSION_IDENTITY_KEY, SESSION_VERSION_KEY, SESSION_CREDENTIALS_KEY):
            if key in session:
                del session[key]

    def _publish(
        self,
        scope: Scope,
        credentials: AuthCredentials,
        user: BaseUser,
        *,
        state: AuthState,
        identity: AuthIdentity | None = None,
    ) -> None:
        scope["auth"] = credentials
        scope["user"] = user
        scope[AUTH_STATE_SCOPE_KEY] = state
        scope.pop(AUTH_ERROR_SCOPE_KEY, None)
        scope[AUTH_COMMIT_KEY] = True
        if identity is not None:
            scope[AUTH_IDENTITY_KEY] = identity
            scope[AUTH_VERSION_KEY] = identity.version
        else:
            scope.pop(AUTH_IDENTITY_KEY, None)
            scope.pop(AUTH_VERSION_KEY, None)
        scope[AUTH_POLICY_KEY] = self.policy

    def _store_identity(self, scope: Scope, credentials: AuthCredentials, user: BaseUser) -> AuthIdentity | None:
        """
        Serialize and validate the identity before touching the session.

        Returns ``None`` when there is nowhere to persist it (no
        ``SessionMiddleware`` or no ``secret_key``). Serialization failures
        raise ``SessionIdentityError`` so the caller degrades explicitly.
        """
        if self.secret_key is None or SESSION_SCOPE_KEY not in scope:
            return None
        try:
            converted = self.policy.convert(user)
            record = AuthIdentity(converted, credentials, "", "").as_session(self.secret_key)
        except (AttributeError, TypeError, ValueError) as exc:
            raise SessionIdentityError("authentication identity cannot be serialized") from exc
        if len(record[SESSION_IDENTITY_KEY]) > MAX_IDENTITY_SIZE:
            raise SessionIdentityError("authentication identity is too large to store in a session")
        identity = AuthIdentity(converted, credentials, record[SESSION_VERSION_KEY], record[SESSION_CREDENTIALS_KEY])
        session = scope[SESSION_SCOPE_KEY]
        session.update(record)
        return identity

    def _restore_identity(self, scope: Scope) -> AuthIdentity | None:
        """
        Restore and validate a session-backed identity.

        Returns ``None`` when the session holds no authentication record. Raises
        ``SessionIdentityError`` when a record exists but cannot be trusted, so
        the caller clears it instead of falling back to it.
        """
        if self.secret_key is None:
            return None
        session = scope.get(SESSION_SCOPE_KEY)
        if session is None or SESSION_IDENTITY_KEY not in session:
            # No authentication was ever stored in this session; that is the
            # normal state for sessions written by application code.
            return None
        try:
            stored = AuthIdentity.from_session(self.secret_key, session, accept_legacy=self.accept_legacy_identity)
            data = {
                "identity": stored.user.identity,
                "display_name": stored.user.display_name,
                "scopes": list(stored.credentials.scopes),
            }
            user = self.policy.restore(data)
            credentials = self.policy.validate_session(HTTPConnection(scope), data, stored.credentials, user)
            if credentials is None:
                raise SessionIdentityError("session identity was rejected by policy")
        except (SessionIdentityError, TypeError, ValueError, KeyError) as exc:
            raise SessionIdentityError("stored session identity is invalid") from exc
        identity = AuthIdentity(user, credentials, stored.signature, scope_digest(credentials.scopes))
        # Rewrite the record when it came from an older format or when the
        # policy adjusted the scopes. It is rewritten only after the whole
        # record passed validation, so the upgrade is all-or-nothing.
        if session.get(SESSION_CREDENTIALS_KEY) != identity.version:
            session.update(identity.as_session(self.secret_key))
        return identity

    def _anonymous_state(self, scope: Scope) -> AuthState | None:
        """Map a bad session cookie to a distinguishable authentication state."""
        session_state = scope.get(SESSION_STATE_KEY)
        if session_state == SessionState.EXPIRED:
            return AuthState.EXPIRED
        if session_state == SessionState.INVALID:
            return AuthState.INVALID
        return None

    async def _send_failure(self, scope: Scope, receive: Receive, send: Send) -> None:
        failure: AuthenticationFailure = scope[AUTH_ERROR_SCOPE_KEY]
        if scope["type"] == "websocket":
            await send({"type": "websocket.close", "code": 1000})
            return
        await PlainTextResponse(failure.message, status_code=failure.status_code)(scope, receive, send)

    # --- ASGI entry point ---------------------------------------------------

    async def __call__(self, scope: Scope, receive: Receive, send: Send) -> None:
        if scope["type"] not in ["http", "websocket"]:
            await self.app(scope, receive, send)
            return

        conn = HTTPConnection(scope)
        scope.setdefault(AUTH_COMMIT_KEY, False)
        stale_state = self._anonymous_state(scope)

        try:
            result = await self.backend.authenticate(conn)
        except AuthenticationError as exc:
            # Credentials that were supplied did not verify. A previously
            # stored identity must not survive that, even if the request
            # continues as an error response.
            self._clear_session_identity(scope)
            self._fail(scope, AuthenticationFailure(str(exc), state=AuthState.INVALID))
            response = self.on_error(conn, exc)
            if scope["type"] == "websocket":
                await send({"type": "websocket.close", "code": 1000})
            else:
                await response(scope, receive, send)
            return

        if result is not None:
            credentials, user = result
            try:
                committed = self.policy.validate(conn, credentials, user)
                if committed is None:
                    raise AuthenticationFailure("credentials were rejected by policy", state=AuthState.REJECTED)
                identity = self._store_identity(scope, committed, user)
            except AuthenticationFailure as failure:
                self._clear_session_identity(scope)
                self._fail(scope, failure)
                await self._send_failure(scope, receive, send)
                return
            except SessionIdentityError as exc:
                # The identity cannot be stored safely. Rejecting the whole
                # transaction is the explicit downgrade: publishing a user
                # that cannot be recovered next request would be a partial
                # commit.
                store_failure = AuthenticationFailure(str(exc), state=AuthState.ERROR)
                self._clear_session_identity(scope)
                self._fail(scope, store_failure)
                await self._send_failure(scope, receive, send)
                return
            self._publish(
                scope,
                committed,
                identity.user if identity is not None else user,
                state=AuthState.AUTHENTICATED,
                identity=identity,
            )
            await self.app(scope, receive, send)
            return

        # No authorization material was supplied. A session cookie that failed
        # verification must not be silently reused as an anonymous request --
        # the stored identity is cleared and the reason is exposed.
        if stale_state is not None:
            self._clear_session_identity(scope)
            message = (
                "The session cookie is expired."
                if stale_state == AuthState.EXPIRED
                else "The session cookie is invalid."
            )
            stale_failure = AuthenticationFailure(message, state=stale_state)
            self._fail(scope, stale_failure)
            if self.reject_stale_session:
                await self._send_failure(scope, receive, send)
                return
            # Compatible behaviour: continue as anonymous, but with a state
            # and error that distinguish the stale cookie from a fresh
            # unauthenticated request.
            scope["auth"] = AuthCredentials()
            scope["user"] = UnauthenticatedUser()
            scope[AUTH_COMMIT_KEY] = True
            await self.app(scope, receive, send)
            return

        try:
            identity = self._restore_identity(scope)
        except SessionIdentityError as exc:
            # The session holds an identity that no longer verifies (wrong
            # secret, revoked scope window, truncated or legacy data).
            self._clear_session_identity(scope)
            restore_failure = AuthenticationFailure(str(exc), state=AuthState.INVALID)
            self._fail(scope, restore_failure)
            if self.reject_stale_session:
                await self._send_failure(scope, receive, send)
                return
            scope["auth"] = AuthCredentials()
            scope["user"] = UnauthenticatedUser()
            scope[AUTH_COMMIT_KEY] = True
            await self.app(scope, receive, send)
            return

        if identity is not None:
            self._publish(scope, identity.credentials, identity.user, state=AuthState.AUTHENTICATED, identity=identity)
        else:
            self._publish(scope, AuthCredentials(), UnauthenticatedUser(), state=AuthState.UNAUTHENTICATED)
        await self.app(scope, receive, send)

    @staticmethod
    def default_on_error(conn: HTTPConnection, exc: Exception) -> Response:
        return PlainTextResponse(str(exc), status_code=400)
