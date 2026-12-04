"""
Deterministic lifecycle primitives for WebSocket sessions.

Starlette's :class:`~starlette.websockets.WebSocket` is an ASGI facade: the
ASGI server (for example Uvicorn with the ``websockets`` implementation) owns
the RFC 6455 handshake, frame fragmentation/reassembly and ping/pong exchange.
The application-facing session still needs a deterministic way to reason about
the moments where handshake completion, incoming messages and close handling
overlap.

This module provides the small, backend-agnostic kernel used by
:class:`~starlette.websockets.WebSocket` and
:class:`~starlette.testclient.WebSocketTestSession`:

* :class:`WebSocketPhase` models the four observable phases
  ``handshake -> open -> closing -> closed``.
* :class:`WebSocketLifecycle` guards the transitions and records the *first*
  close reason, so concurrent close paths cannot overwrite it.
* :class:`ResourceRegistry` releases background resources (tasks, streams,
  listeners, permits, caches) in reverse registration order, exactly once, and
  reports the result of every release so the caller can confirm cleanup.
* :class:`LifecycleOutcome` and :class:`LifecycleReport` make the terminal
  result observable as success, failure or cancellation.
"""

from __future__ import annotations

import enum
import inspect
from collections.abc import Awaitable, Callable
from dataclasses import dataclass

import anyio

__all__ = [
    "CloseReason",
    "LifecycleOutcome",
    "LifecycleReport",
    "ResourceReleaseResult",
    "ResourceRegistry",
    "WebSocketLifecycle",
    "WebSocketPhase",
]


class WebSocketPhase(enum.StrEnum):
    """
    The four phases of a WebSocket session.

    The values are the lowercase phase names, so the phase is directly
    observable (and serializable) as ``"handshake"``, ``"open"``,
    ``"closing"`` or ``"closed"``.
    """

    HANDSHAKE = "handshake"
    OPEN = "open"
    CLOSING = "closing"
    CLOSED = "closed"


class LifecycleOutcome(enum.StrEnum):
    """The observable terminal result of a lifecycle teardown."""

    SUCCEEDED = "succeeded"
    FAILED = "failed"
    CANCELLED = "cancelled"


@dataclass(frozen=True)
class CloseReason:
    """
    The first close reason observed for a session.

    ``source`` identifies where the reason originated: ``"remote"`` for an
    incoming ``websocket.disconnect``, ``"local"`` for a close sent by the
    application, ``"transport"`` for a transport error (such as an ``OSError``
    while sending, normalized to code ``1006``) or ``"cancelled"`` for
    cancellation-driven teardown.
    """

    code: int
    reason: str
    source: str


@dataclass(frozen=True)
class ResourceReleaseResult:
    """The result of releasing a single registered resource."""

    name: str
    released: bool
    error: str | None = None


@dataclass(frozen=True)
class LifecycleReport:
    """
    The confirmed result of a managed teardown.

    ``confirmed`` is ``True`` only when the session reached the ``closed`` phase
    and every registered resource was released without an error.
    """

    phase: WebSocketPhase
    outcome: LifecycleOutcome | None
    close: CloseReason | None
    releases: tuple[ResourceReleaseResult, ...] = ()

    @property
    def confirmed(self) -> bool:
        return self.phase is WebSocketPhase.CLOSED and all(release.released for release in self.releases)


class WebSocketLifecycle:
    """
    Guarded four-state machine with first-close-reason semantics.

    The machine is deliberately tolerant of racing callers: transitioning to a
    later phase or recording a close reason is idempotent, and the first close
    reason wins.  All methods are synchronous except :meth:`wait_closed`, which
    lets a caller await the moment the session reaches ``closed``.
    """

    def __init__(self, phase: WebSocketPhase = WebSocketPhase.HANDSHAKE) -> None:
        self._phase = phase
        self._close: CloseReason | None = None
        self._outcome: LifecycleOutcome | None = None
        self._closed = anyio.Event()

    @property
    def phase(self) -> WebSocketPhase:
        """The current phase."""
        return self._phase

    @property
    def close(self) -> CloseReason | None:
        """The first recorded close reason, or ``None`` if no close happened."""
        return self._close

    @property
    def close_code(self) -> int | None:
        """The code of the first recorded close reason."""
        return self._close.code if self._close is not None else None

    @property
    def close_reason(self) -> str | None:
        """The reason text of the first recorded close reason."""
        return self._close.reason if self._close is not None else None

    @property
    def outcome(self) -> LifecycleOutcome | None:
        """The terminal outcome, once :meth:`complete` or :meth:`cancel` ran."""
        return self._outcome

    @property
    def is_closed(self) -> bool:
        """Whether the machine has reached the ``closed`` phase."""
        return self._phase is WebSocketPhase.CLOSED

    def mark_open(self) -> None:
        """
        Move from ``handshake`` to ``open`` once the handshake completed.

        Calling this after the session is already open is a no-op; terminal
        phases are never rolled back.
        """
        if self._phase is WebSocketPhase.HANDSHAKE:
            self._phase = WebSocketPhase.OPEN

    def begin_close(self, code: int, reason: str | None, source: str) -> CloseReason:
        """
        Enter the ``closing`` phase and record the close reason.

        The first reason recorded for the session is retained; later calls with
        a different code/reason/source return the original
        :class:`CloseReason` unchanged.  A session that already reached
        ``closed`` keeps its terminal phase.
        """
        if self._close is None:
            self._close = CloseReason(code=code, reason=reason or "", source=source)
        if self._phase in (WebSocketPhase.HANDSHAKE, WebSocketPhase.OPEN):
            self._phase = WebSocketPhase.CLOSING
        return self._close

    def complete(self, outcome: LifecycleOutcome = LifecycleOutcome.SUCCEEDED) -> None:
        """
        Move to ``closed`` and record the terminal outcome.

        The phase transition and the closed event are idempotent. The outcome
        is updated to the latest completion report: sending a close message
        records the delivery result, while the managed ``aclose`` teardown can
        refine it with the result of the reverse-order resource release. The
        first close *reason* is unaffected and remains pinned by
        :meth:`begin_close`.
        """
        self._phase = WebSocketPhase.CLOSED
        self._outcome = outcome
        self._closed.set()

    def cancel(self) -> None:
        """Mark the session closed because its driving task was cancelled."""
        self._phase = WebSocketPhase.CLOSED
        self._outcome = LifecycleOutcome.CANCELLED
        self._closed.set()

    async def wait_closed(self) -> None:
        """Block until the session reaches the ``closed`` phase."""
        await self._closed.wait()


ResourceReleaseCallback = Callable[[], Awaitable[None] | None]


class ResourceRegistry:
    """
    A LIFO registry for the background resources owned by a WebSocket session.

    Resources are registered in acquisition order and released in reverse
    registration order, matching the order in which nested scopes and task
    groups are torn down.  :meth:`release` is idempotent and serialized: the
    callbacks run at most once, every callback is attempted even if an earlier
    (in release order) one fails, and the cached
    :class:`ResourceReleaseResult` tuple is returned to every caller.
    """

    def __init__(self) -> None:
        self._entries: list[tuple[str, ResourceReleaseCallback]] = []
        self._lock = anyio.Lock()
        self._report: tuple[ResourceReleaseResult, ...] | None = None

    @property
    def released(self) -> bool:
        """Whether :meth:`release` has run (and its report was cached)."""
        return self._report is not None

    def register(self, name: str, release: ResourceReleaseCallback) -> None:
        """
        Register a named cleanup callback.

        The callback may be a regular function (synchronous release, e.g.
        removing a listener or releasing a permit) or an async callable.
        Registration after release is a programming error and raises
        :class:`RuntimeError` so repeated setup cannot silently accumulate
        resources on a torn-down session.
        """
        if self._report is not None:
            raise RuntimeError(f"Cannot register resource {name!r} after the registry was released.")
        self._entries.append((name, release))

    async def release(self) -> tuple[ResourceReleaseResult, ...]:
        """
        Release all registered resources in reverse registration order.

        Returns one :class:`ResourceReleaseResult` per resource, in release
        order.  Exceptions raised by a cleanup callback are captured on its
        result so the remaining resources are still released and the caller
        can confirm exactly what was released.
        """
        async with self._lock:
            if self._report is not None:
                return self._report

            results: list[ResourceReleaseResult] = []
            for name, release in reversed(self._entries):
                try:
                    result = release()
                    if inspect.isawaitable(result):
                        await result
                except Exception as exc:
                    results.append(
                        ResourceReleaseResult(
                            name=name,
                            released=False,
                            error=f"{type(exc).__name__}: {exc}",
                        )
                    )
                else:
                    results.append(ResourceReleaseResult(name=name, released=True))

            self._report = tuple(results)
            return self._report

    def __len__(self) -> int:
        return len(self._entries)
