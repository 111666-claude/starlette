from __future__ import annotations

import enum
import json
from collections.abc import AsyncIterator, Iterable
from typing import Any, Self, cast

import anyio

from starlette.requests import HTTPConnection, StateT
from starlette.responses import Response
from starlette.types import Message, Receive, Scope, Send
from starlette.websocket_lifecycle import (
    LifecycleOutcome,
    LifecycleReport,
    ResourceRegistry,
    WebSocketLifecycle,
    WebSocketPhase,
)

__all__ = [
    "WebSocket",
    "WebSocketClose",
    "WebSocketDisconnect",
    "WebSocketDisconnected",
    "WebSocketState",
    "WebSocketLifecycle",
    "WebSocketPhase",
    "LifecycleOutcome",
    "LifecycleReport",
    "ResourceRegistry",
]


class WebSocketState(enum.Enum):
    CONNECTING = 0
    CONNECTED = 1
    DISCONNECTED = 2
    RESPONSE = 3


class WebSocketDisconnect(Exception):
    def __init__(self, code: int = 1000, reason: str | None = None) -> None:
        self.code = code
        self.reason = reason or ""


class WebSocketDisconnected(RuntimeError):
    """
    Raised when attempting to use a disconnected WebSocket.
    """


class WebSocket(HTTPConnection[StateT]):
    def __init__(self, scope: Scope, receive: Receive, send: Send) -> None:
        super().__init__(scope)
        assert scope["type"] == "websocket"
        self._receive = receive
        self._send = send
        self.client_state = WebSocketState.CONNECTING
        self.application_state = WebSocketState.CONNECTING
        # The unified four-phase lifecycle (handshake/open/closing/closed)
        # and the registry of background resources owned by this session.
        self._lifecycle = WebSocketLifecycle()
        self.resources = ResourceRegistry()
        # Serializes concurrent ASGI receive calls so each message (including
        # the terminal disconnect) is delivered to exactly one consumer.
        self._receive_lock = anyio.Lock()

    @property
    def lifecycle_state(self) -> WebSocketPhase:
        """
        The current connection phase: ``handshake``, ``open``, ``closing`` or
        ``closed``.

        This is the unified lifecycle view; ``client_state`` and
        ``application_state`` remain the ASGI-specific two-axis state used by
        the ``receive``/``send`` state machine.
        """
        return self._lifecycle.phase

    @property
    def lifecycle_outcome(self) -> LifecycleOutcome | None:
        """The terminal teardown outcome (``succeeded``/``failed``/``cancelled``)."""
        return self._lifecycle.outcome

    @property
    def close_code(self) -> int | None:
        """
        The code of the first close reason observed for this session.

        The first reason wins across an incoming ``websocket.disconnect``, an
        application-sent ``websocket.close`` and a transport error normalized
        to code ``1006``.
        """
        return self._lifecycle.close_code

    @property
    def close_reason(self) -> str | None:
        """The reason text of the first close reason observed for this session."""
        return self._lifecycle.close_reason

    async def wait_closed(self) -> None:
        """Wait until the lifecycle reaches the ``closed`` phase."""
        await self._lifecycle.wait_closed()

    async def receive(self) -> Message:
        """
        Receive ASGI websocket messages, ensuring valid state transitions.

        Concurrent calls are serialized by the receive lock: every ASGI
        message is handed to exactly one caller, and the terminal
        ``websocket.disconnect`` is recorded once with the first close code
        and reason. Cancelling a waiting receive releases the lock so the
        session remains usable by another consumer.
        """
        async with self._receive_lock:
            if self.client_state == WebSocketState.CONNECTING:
                message = await self._receive()
                message_type = message["type"]
                if message_type != "websocket.connect":
                    raise RuntimeError(f'Expected ASGI message "websocket.connect", but got {message_type!r}')
                self.client_state = WebSocketState.CONNECTED
                return message
            elif self.client_state == WebSocketState.CONNECTED:
                message = await self._receive()
                message_type = message["type"]
                if message_type not in {"websocket.receive", "websocket.disconnect"}:
                    raise RuntimeError(
                        f'Expected ASGI message "websocket.receive" or "websocket.disconnect", but got {message_type!r}'
                    )
                if message_type == "websocket.disconnect":
                    self.client_state = WebSocketState.DISCONNECTED
                    self._lifecycle.begin_close(
                        message.get("code", 1000),
                        message.get("reason"),
                        source="remote",
                    )
                    self._lifecycle.complete(LifecycleOutcome.SUCCEEDED)
                return message
            else:
                raise WebSocketDisconnected('Cannot call "receive" once a disconnect message has been received.')

    async def send(self, message: Message) -> None:
        """
        Send ASGI websocket messages, ensuring valid state transitions.
        """
        if self.application_state == WebSocketState.CONNECTING:
            message_type = message["type"]
            if message_type not in {"websocket.accept", "websocket.close", "websocket.http.response.start"}:
                raise RuntimeError(
                    'Expected ASGI message "websocket.accept", "websocket.close" or "websocket.http.response.start", '
                    f"but got {message_type!r}"
                )
            if message_type == "websocket.close":
                self.application_state = WebSocketState.DISCONNECTED
                self._lifecycle.begin_close(
                    message.get("code", 1000),
                    message.get("reason"),
                    source="local",
                )
            elif message_type == "websocket.http.response.start":
                self.application_state = WebSocketState.RESPONSE
            else:
                self.application_state = WebSocketState.CONNECTED
            try:
                await self._send(message)
            except BaseException:
                if message_type == "websocket.close":
                    self._lifecycle.complete(LifecycleOutcome.FAILED)
                raise
            if message_type == "websocket.accept":
                self._lifecycle.mark_open()
            elif message_type == "websocket.close":
                self._lifecycle.complete(LifecycleOutcome.SUCCEEDED)
        elif self.application_state == WebSocketState.CONNECTED:
            message_type = message["type"]
            if message_type not in {"websocket.send", "websocket.close"}:
                raise RuntimeError(
                    f'Expected ASGI message "websocket.send" or "websocket.close", but got {message_type!r}'
                )
            is_close = message_type == "websocket.close"
            if is_close:
                self.application_state = WebSocketState.DISCONNECTED
                self._lifecycle.begin_close(
                    message.get("code", 1000),
                    message.get("reason"),
                    source="local",
                )
            try:
                await self._send(message)
            except OSError:
                self.application_state = WebSocketState.DISCONNECTED
                # A transport failure is an abnormal closure (1006). If a
                # close reason was recorded first, it is preserved.
                self._lifecycle.begin_close(1006, None, source="transport")
                self._lifecycle.complete(LifecycleOutcome.FAILED)
                raise WebSocketDisconnect(code=1006)
            if is_close:
                self._lifecycle.complete(LifecycleOutcome.SUCCEEDED)
        elif self.application_state == WebSocketState.RESPONSE:
            message_type = message["type"]
            if message_type != "websocket.http.response.body":
                raise RuntimeError(f'Expected ASGI message "websocket.http.response.body", but got {message_type!r}')
            if not message.get("more_body", False):
                self.application_state = WebSocketState.DISCONNECTED
                self._lifecycle.complete(LifecycleOutcome.SUCCEEDED)
            await self._send(message)
        else:
            raise WebSocketDisconnected('Cannot call "send" once a close message has been sent.')

    async def accept(
        self,
        subprotocol: str | None = None,
        headers: Iterable[tuple[bytes, bytes]] | None = None,
    ) -> None:
        headers = headers or []

        if self.client_state == WebSocketState.CONNECTING:  # pragma: no branch
            # If we haven't yet seen the 'connect' message, then wait for it first.
            await self.receive()
        await self.send({"type": "websocket.accept", "subprotocol": subprotocol, "headers": headers})

    def _raise_on_disconnect(self, message: Message) -> None:
        if message["type"] == "websocket.disconnect":
            raise WebSocketDisconnect(message["code"], message.get("reason"))

    async def receive_text(self) -> str:
        if self.application_state != WebSocketState.CONNECTED:
            raise WebSocketDisconnected('WebSocket is not connected. Need to call "accept" first.')
        message = await self.receive()
        self._raise_on_disconnect(message)
        return cast(str, message["text"])

    async def receive_bytes(self) -> bytes:
        if self.application_state != WebSocketState.CONNECTED:
            raise WebSocketDisconnected('WebSocket is not connected. Need to call "accept" first.')
        message = await self.receive()
        self._raise_on_disconnect(message)
        return cast(bytes, message["bytes"])

    async def receive_json(self, mode: str = "text") -> Any:
        if mode not in {"text", "binary"}:
            raise RuntimeError('The "mode" argument should be "text" or "binary".')
        if self.application_state != WebSocketState.CONNECTED:
            raise WebSocketDisconnected('WebSocket is not connected. Need to call "accept" first.')
        message = await self.receive()
        self._raise_on_disconnect(message)

        if mode == "text":
            text = message["text"]
        else:
            text = message["bytes"].decode("utf-8")
        return json.loads(text)

    async def iter_text(self) -> AsyncIterator[str]:
        try:
            while True:
                yield await self.receive_text()
        except WebSocketDisconnect:
            pass

    async def iter_bytes(self) -> AsyncIterator[bytes]:
        try:
            while True:
                yield await self.receive_bytes()
        except WebSocketDisconnect:
            pass

    async def iter_json(self) -> AsyncIterator[Any]:
        try:
            while True:
                yield await self.receive_json()
        except WebSocketDisconnect:
            pass

    async def send_text(self, data: str) -> None:
        await self.send({"type": "websocket.send", "text": data})

    async def send_bytes(self, data: bytes) -> None:
        await self.send({"type": "websocket.send", "bytes": data})

    async def send_json(self, data: Any, mode: str = "text") -> None:
        if mode not in {"text", "binary"}:
            raise RuntimeError('The "mode" argument should be "text" or "binary".')
        text = json.dumps(data, separators=(",", ":"), ensure_ascii=False)
        if mode == "text":
            await self.send({"type": "websocket.send", "text": text})
        else:
            await self.send({"type": "websocket.send", "bytes": text.encode("utf-8")})

    async def close(self, code: int = 1000, reason: str | None = None) -> None:
        await self.send({"type": "websocket.close", "code": code, "reason": reason or ""})

    async def aclose(self, code: int = 1000, reason: str | None = None) -> LifecycleReport:
        """
        Close the session and confirm that its background resources are released.

        This is the managed, idempotent counterpart of :meth:`close`. It never
        sends more than one ``websocket.close`` message (the existing
        :meth:`send` state machine rejects a second close), records the first
        close reason, runs every registered cleanup callback in reverse
        registration order exactly once, and returns a
        :class:`~starlette.websocket_lifecycle.LifecycleReport` describing the
        outcome and each resource release.

        Cleanup runs inside a shielded cancel scope, so cancellation of the
        calling task stops further reads but still lets the reverse-order
        cleanup complete; the cancellation is then reported as
        ``LifecycleOutcome.CANCELLED`` and re-raised.
        """
        outcome = LifecycleOutcome.SUCCEEDED
        report: LifecycleReport | None = None
        try:
            with anyio.CancelScope(shield=True):
                if self.application_state in (WebSocketState.CONNECTING, WebSocketState.CONNECTED):
                    try:
                        await self.close(code=code, reason=reason)
                    except WebSocketDisconnect:
                        # send() converts a transport OSError into code 1006.
                        outcome = LifecycleOutcome.FAILED
                    except WebSocketDisconnected:
                        # A concurrent path already closed the application side;
                        # the lifecycle keeps the first recorded close reason.
                        pass

                releases = await self.resources.release()
                if any(not result.released for result in releases):
                    outcome = LifecycleOutcome.FAILED

                self._lifecycle.complete(outcome)
                report = LifecycleReport(
                    phase=self._lifecycle.phase,
                    outcome=self._lifecycle.outcome,
                    close=self._lifecycle.close,
                    releases=releases,
                )
            # The shield above deferred cancellation requested by the caller's
            # scope until cleanup finished. Check now so a cancelled teardown
            # is reported as such and the cancellation keeps propagating.
            await anyio.lowlevel.checkpoint_if_cancelled()
        except anyio.get_cancelled_exc_class():
            self._lifecycle.cancel()
            raise
        assert report is not None
        return report

    async def __aenter__(self) -> Self:
        return self

    async def __aexit__(self, exc_type: Any, exc_value: Any, traceback: Any) -> bool:
        # Always run the confirmed teardown; never suppress the body exception.
        await self.aclose()
        return False

    async def send_denial_response(self, response: Response) -> None:
        if "websocket.http.response" in self.scope.get("extensions", {}):
            await response(self.scope, self.receive, self.send)
        else:
            raise RuntimeError("The server doesn't support the Websocket Denial Response extension.")


class WebSocketClose:
    def __init__(self, code: int = 1000, reason: str | None = None) -> None:
        self.code = code
        self.reason = reason or ""

    async def __call__(self, scope: Scope, receive: Receive, send: Send) -> None:
        await send({"type": "websocket.close", "code": self.code, "reason": self.reason})
