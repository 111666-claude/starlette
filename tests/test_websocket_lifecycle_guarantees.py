"""
Tests for the WebSocket lifecycle guarantees.

These tests exercise the four-phase state machine
(``handshake -> open -> closing -> closed``), exactly-once delivery of the
terminal disconnect, cancellation-safe read shutdown, reverse-order resource
cleanup with confirmable results, and the idempotent TestClient session close
that previously injected a duplicate ``websocket.disconnect``.

Every async test runs on both the asyncio and trio backends via the anyio
pytest plugin; tests built on ``test_client_factory`` are parametrized the same
way by the shared fixture.
"""

from __future__ import annotations

import threading
from typing import Any

import anyio
import pytest

from starlette.testclient import WebSocketTestSession
from starlette.types import Message, Scope
from starlette.websocket_lifecycle import (
    CloseReason,
    LifecycleOutcome,
    LifecycleReport,
    ResourceRegistry,
    ResourceReleaseResult,
    WebSocketLifecycle,
    WebSocketPhase,
)
from starlette.websockets import (
    WebSocket,
    WebSocketDisconnect,
    WebSocketDisconnected,
)
from tests.types import TestClientFactory

WEBSOCKET_SCOPE: Scope = {"type": "websocket", "path": "/", "headers": []}


def connect_message() -> Message:
    return {"type": "websocket.connect"}


def disconnect_message(code: int = 1000, reason: str | None = None) -> Message:
    return {"type": "websocket.disconnect", "code": code, "reason": reason}


class ScriptedReceive:
    """
    Receive callable returning a scripted queue of ASGI messages.

    Pulling more messages than were scripted fails loudly, so a test cannot
    accidentally read past its intended scenario.
    """

    def __init__(self, messages: list[Message]) -> None:
        self._messages = list(messages)
        self.calls = 0

    async def __call__(self) -> Message:
        self.calls += 1
        if not self._messages:
            raise AssertionError("ScriptedReceive received more messages than scripted")
        return self._messages.pop(0)


class ParkingReceive:
    """
    Receive callable whose second call parks until cancelled and whose third
    call returns a terminal disconnect.
    """

    def __init__(self) -> None:
        self.calls = 0
        self.parked = anyio.Event()

    async def __call__(self) -> Message:
        self.calls += 1
        if self.calls == 1:
            return connect_message()
        if self.calls == 2:
            self.parked.set()
            await anyio.sleep_forever()
        return disconnect_message(1001, "Going Away")


class RecordingSend:
    def __init__(self) -> None:
        self.messages: list[Message] = []

    async def __call__(self, message: Message) -> None:
        self.messages.append(message)


async def connect_websocket(messages: list[Message] | None = None) -> tuple[WebSocket, ScriptedReceive, RecordingSend]:
    receive = ScriptedReceive(messages or [connect_message()])
    send = RecordingSend()
    websocket = WebSocket(WEBSOCKET_SCOPE, receive, send)
    await websocket.accept()
    return websocket, receive, send


@pytest.mark.anyio
async def test_scripted_receive_rejects_reading_beyond_script() -> None:
    receive = ScriptedReceive([])
    with pytest.raises(AssertionError, match="more messages than scripted"):
        await receive()


# ---------------------------------------------------------------------------
# Four-state machine kernel
# ---------------------------------------------------------------------------


def test_phase_enum_defines_handshake_open_closing_closed() -> None:
    assert [phase.value for phase in WebSocketPhase] == ["handshake", "open", "closing", "closed"]
    assert WebSocketPhase("handshake") is WebSocketPhase.HANDSHAKE
    assert WebSocketPhase.CLOSED.value == "closed"
    assert LifecycleOutcome.SUCCEEDED.value == "succeeded"
    assert LifecycleOutcome.FAILED.value == "failed"
    assert LifecycleOutcome.CANCELLED.value == "cancelled"


def test_lifecycle_transitions_keep_first_close_reason() -> None:
    lifecycle = WebSocketLifecycle()
    assert lifecycle.phase is WebSocketPhase.HANDSHAKE
    assert lifecycle.outcome is None
    assert lifecycle.close is None
    assert lifecycle.close_code is None
    assert lifecycle.close_reason is None
    assert not lifecycle.is_closed

    lifecycle.mark_open()
    assert lifecycle.phase.value == "open"
    lifecycle.mark_open()  # idempotent while open

    first = lifecycle.begin_close(1001, "Going Away", source="remote")
    assert isinstance(first, CloseReason)
    assert first is lifecycle.close
    assert first.code == 1001
    assert first.reason == "Going Away"
    assert first.source == "remote"
    assert lifecycle.phase is WebSocketPhase.CLOSING
    assert lifecycle.close_code == 1001
    assert lifecycle.close_reason == "Going Away"

    # A racing close with a different code/reason must not overwrite the first.
    second = lifecycle.begin_close(1000, "normal closure", source="local")
    assert second is first
    assert lifecycle.close_code == 1001
    assert lifecycle.close_reason == "Going Away"

    lifecycle.complete(LifecycleOutcome.SUCCEEDED)
    assert lifecycle.phase is WebSocketPhase.CLOSED
    assert lifecycle.is_closed
    assert lifecycle.outcome is LifecycleOutcome.SUCCEEDED

    # A later full-teardown report refines the outcome, while the first close
    # reason recorded above is preserved.
    lifecycle.complete(LifecycleOutcome.FAILED)
    assert lifecycle.outcome is LifecycleOutcome.FAILED
    assert lifecycle.close_code == 1001
    assert lifecycle.close_reason == "Going Away"

    # Opening a closed machine is a no-op; terminal phases are never rolled back.
    lifecycle.mark_open()
    assert lifecycle.phase is WebSocketPhase.CLOSED


@pytest.mark.anyio
async def test_lifecycle_complete_unblocks_wait_closed() -> None:
    lifecycle = WebSocketLifecycle()
    lifecycle.complete()
    await lifecycle.wait_closed()
    assert lifecycle.phase is WebSocketPhase.CLOSED
    assert lifecycle.outcome is LifecycleOutcome.SUCCEEDED


@pytest.mark.anyio
async def test_lifecycle_cancel_is_observable_and_unblocks_wait() -> None:
    lifecycle = WebSocketLifecycle()

    async def cancel_soon() -> None:
        await anyio.sleep(0)
        lifecycle.cancel()

    async with anyio.create_task_group() as task_group:
        task_group.start_soon(cancel_soon)
        await lifecycle.wait_closed()

    assert lifecycle.phase is WebSocketPhase.CLOSED
    assert lifecycle.outcome is LifecycleOutcome.CANCELLED
    await lifecycle.wait_closed()  # already closed: returns immediately


def test_lifecycle_report_confirmed_requires_all_resources() -> None:
    report = LifecycleReport(
        phase=WebSocketPhase.CLOSED,
        outcome=LifecycleOutcome.SUCCEEDED,
        close=None,
        releases=(),
    )
    assert report.confirmed is True

    with_failure = LifecycleReport(
        phase=WebSocketPhase.CLOSED,
        outcome=LifecycleOutcome.FAILED,
        close=None,
        releases=(ResourceReleaseResult(name="task", released=False, error="RuntimeError: x"),),
    )
    assert with_failure.confirmed is False


# ---------------------------------------------------------------------------
# Reverse-order resource registry
# ---------------------------------------------------------------------------


@pytest.mark.anyio
async def test_registry_lifo_failure_isolation_and_idempotent_release() -> None:
    order: list[str] = []
    registry = ResourceRegistry()

    async def release_async_first() -> None:
        order.append("async-first")

    def release_sync_second() -> None:
        order.append("sync-second")

    def release_failing() -> None:
        raise RuntimeError("boom")

    def release_last() -> None:
        order.append("last")

    registry.register("async-first", release_async_first)
    registry.register("sync-second", release_sync_second)
    registry.register("failing", release_failing)
    registry.register("last", release_last)

    assert len(registry) == 4
    assert registry.released is False

    results = await registry.release()
    assert [result.name for result in results] == ["last", "failing", "sync-second", "async-first"]
    assert order == ["last", "sync-second", "async-first"]

    failed = results[1]
    assert isinstance(failed, ResourceReleaseResult)
    assert failed.released is False
    assert failed.error is not None and "RuntimeError: boom" in failed.error
    assert all(result.released for result in results if result.name != "failing")
    assert registry.released is True

    # Repeated release returns the cached report and never re-invokes callbacks.
    assert await registry.release() == results
    assert order == ["last", "sync-second", "async-first"]

    with pytest.raises(RuntimeError, match="after the registry was released"):
        registry.register("late", lambda: None)


@pytest.mark.anyio
async def test_registry_cleans_tasks_listeners_caches_and_permits_lifo() -> None:
    permit = anyio.Semaphore(1)
    await permit.acquire()
    assert permit.value == 0

    class Listener:
        def __init__(self) -> None:
            self.removed = False

        def remove(self) -> None:
            self.removed = True

    listener = Listener()
    cache: dict[str, int] = {"session": 1}
    order: list[str] = []

    task_cancel_scope = anyio.CancelScope()
    task_started = anyio.Event()

    async def background_reader() -> None:
        with task_cancel_scope:
            task_started.set()
            await anyio.sleep_forever()

    def release_background_task() -> None:
        order.append("task")
        task_cancel_scope.cancel()

    def release_listener() -> None:
        order.append("listener")
        listener.remove()

    def release_cache() -> None:
        order.append("cache")
        cache.clear()

    def release_permit() -> None:
        order.append("permit")
        permit.release()

    registry = ResourceRegistry()
    registry.register("background-reader", release_background_task)
    registry.register("listener", release_listener)
    registry.register("cache", release_cache)
    registry.register("permit", release_permit)

    async with anyio.create_task_group() as task_group:
        task_group.start_soon(background_reader)
        await task_started.wait()
        results = await registry.release()
        # The registered task cleanup cancels the parked reader; the task group
        # waits for it when the block exits.

    assert order == ["permit", "cache", "listener", "task"]
    assert listener.removed is True
    assert cache == {}
    assert permit.value == 1
    assert all(result.released for result in results)

    # Repeated execution must not re-release or accumulate anything.
    await registry.release()
    assert order == ["permit", "cache", "listener", "task"]
    assert len(registry) == 4


# ---------------------------------------------------------------------------
# WebSocket delivery semantics under concurrency and cancellation
# ---------------------------------------------------------------------------


@pytest.mark.anyio
async def test_websocket_lifecycle_reports_open_after_accept() -> None:
    websocket, _receive, send = await connect_websocket()
    assert websocket.lifecycle_state is WebSocketPhase.OPEN
    assert websocket.lifecycle_outcome is None
    assert websocket.close_code is None
    assert websocket.close_reason is None
    assert [message["type"] for message in send.messages] == ["websocket.accept"]


@pytest.mark.anyio
async def test_concurrent_receivers_deliver_messages_and_disconnect_once() -> None:
    receive = ScriptedReceive(
        [
            connect_message(),
            {"type": "websocket.receive", "text": "hello"},
            disconnect_message(1001, "Going Away"),
        ]
    )
    send = RecordingSend()
    websocket = WebSocket(WEBSOCKET_SCOPE, receive, send)
    await websocket.accept()

    outcomes: list[tuple[str, int | None, str | None]] = []

    async def reader() -> None:
        try:
            data = await websocket.receive_text()
            outcomes.append(("message", None, data))
        except WebSocketDisconnect as exc:
            outcomes.append(("disconnect", exc.code, exc.reason))
        except WebSocketDisconnected:
            outcomes.append(("gone", None, None))

    async with anyio.create_task_group() as task_group:
        for _ in range(4):
            task_group.start_soon(reader)

    messages = [outcome for outcome in outcomes if outcome[0] == "message"]
    disconnects = [outcome for outcome in outcomes if outcome[0] == "disconnect"]
    assert messages == [("message", None, "hello")]
    assert len(disconnects) == 1
    assert disconnects[0] == ("disconnect", 1001, "Going Away")
    assert sum(1 for outcome in outcomes if outcome[0] == "gone") == 2
    assert websocket.close_code == 1001
    assert websocket.close_reason == "Going Away"
    assert websocket.lifecycle_state is WebSocketPhase.CLOSED
    # connect pull + the text + the single disconnect pull; losers never touched the transport.
    assert receive.calls == 3


@pytest.mark.anyio
async def test_cancelled_read_stops_reading_and_releases_receive_lock() -> None:
    receive = ParkingReceive()
    send = RecordingSend()
    websocket = WebSocket(WEBSOCKET_SCOPE, receive, send)
    await websocket.accept()

    async def reader() -> None:
        await websocket.receive_text()

    async with anyio.create_task_group() as task_group:
        task_group.start_soon(reader)
        await receive.parked.wait()
        task_group.cancel_scope.cancel()

    assert receive.calls == 2

    # The cancelled wait released the lock; the session can still consume the
    # terminal disconnect, whose first reason is preserved.
    message = await websocket.receive()
    assert message["type"] == "websocket.disconnect"
    assert message["code"] == 1001
    assert websocket.close_code == 1001
    assert websocket.close_reason == "Going Away"
    assert websocket.lifecycle_state is WebSocketPhase.CLOSED


@pytest.mark.anyio
async def test_aclose_is_idempotent_releases_resources_and_preserves_first_reason() -> None:
    websocket, _receive, send = await connect_websocket()
    order: list[str] = []

    async def release_a() -> None:
        order.append("a")

    def release_b() -> None:
        order.append("b")

    websocket.resources.register("a", release_a)
    websocket.resources.register("b", release_b)

    report = await websocket.aclose(1001, "Done")
    assert isinstance(report, LifecycleReport)
    assert report.confirmed is True
    assert report.phase is WebSocketPhase.CLOSED
    assert report.outcome is LifecycleOutcome.SUCCEEDED
    await websocket.wait_closed()  # already closed: returns immediately
    assert [result.name for result in report.releases] == ["b", "a"]
    assert order == ["b", "a"]
    assert websocket.close_code == 1001
    assert websocket.close_reason == "Done"

    close_messages = [message for message in send.messages if message["type"] == "websocket.close"]
    assert len(close_messages) == 1
    assert close_messages[0]["code"] == 1001

    # A later close with a conflicting reason is absorbed; nothing is re-sent
    # or re-released.
    second_report = await websocket.aclose(1000, "Other")
    assert second_report.close is not None
    assert second_report.close.code == 1001
    assert second_report.releases == report.releases
    assert [message for message in send.messages if message["type"] == "websocket.close"] == close_messages
    assert order == ["b", "a"]
    assert websocket.lifecycle_outcome is LifecycleOutcome.SUCCEEDED


@pytest.mark.anyio
async def test_aclose_reports_failed_when_close_send_fails() -> None:
    async def receive() -> Message:
        return connect_message()

    async def send(message: Message) -> None:
        if message["type"] == "websocket.close":
            raise OSError("connection reset by peer")

    websocket = WebSocket(WEBSOCKET_SCOPE, receive, send)
    await websocket.accept()

    report = await websocket.aclose(code=1001, reason="Going Away")
    assert report.outcome is LifecycleOutcome.FAILED
    assert websocket.lifecycle_outcome is LifecycleOutcome.FAILED
    # The initiated close reason is the first recorded one; the transport error
    # is still surfaced by send() as the abnormal 1006 WebSocketDisconnect.
    assert report.close is not None
    assert report.close.code == 1001


@pytest.mark.anyio
async def test_close_before_accept_send_failure_marks_lifecycle_failed() -> None:
    async def send(message: Message) -> None:
        raise OSError("no route to host")

    websocket = WebSocket(WEBSOCKET_SCOPE, ScriptedReceive([connect_message()]), send)
    # The handshake was never accepted, so application_state is still CONNECTING.
    with pytest.raises(OSError, match="no route to host"):
        await websocket.close()

    assert websocket.lifecycle_state is WebSocketPhase.CLOSED
    assert websocket.lifecycle_outcome is LifecycleOutcome.FAILED
    assert websocket.close_code == 1000


@pytest.mark.anyio
async def test_accept_send_failure_propagates_and_leaves_handshake_phase() -> None:
    async def receive() -> Message:
        return connect_message()

    async def send(message: Message) -> None:
        raise OSError("connection reset")

    websocket = WebSocket(WEBSOCKET_SCOPE, receive, send)
    with pytest.raises(OSError, match="connection reset"):
        await websocket.accept()

    # The accept never reached the wire; the lifecycle stays in handshake and
    # the original transport error propagates unchanged.
    assert websocket.lifecycle_state is WebSocketPhase.HANDSHAKE
    assert websocket.lifecycle_outcome is None


@pytest.mark.anyio
async def test_aclose_with_failing_resource_reports_failed_and_still_releases_rest() -> None:
    websocket, _receive, _send = await connect_websocket()
    order: list[str] = []

    def release_bad() -> None:
        raise RuntimeError("cleanup failed")

    def release_good() -> None:
        order.append("good")

    # Registered first -> released last; registered second -> released first.
    websocket.resources.register("bad", release_bad)
    websocket.resources.register("good", release_good)

    report = await websocket.aclose()

    assert report.outcome is LifecycleOutcome.FAILED
    assert report.confirmed is False
    assert order == ["good"]  # the good cleanup ran before the failing one
    results = {result.name: result for result in report.releases}
    assert results["good"].released is True
    assert results["bad"].released is False
    assert results["bad"].error is not None and "cleanup failed" in results["bad"].error
    assert websocket.lifecycle_outcome is LifecycleOutcome.FAILED


@pytest.mark.anyio
async def test_transport_oserror_on_data_send_records_abnormal_1006() -> None:
    async def receive() -> Message:
        return connect_message()

    async def send(message: Message) -> None:
        if message["type"] == "websocket.send":
            raise OSError("broken pipe")

    websocket = WebSocket(WEBSOCKET_SCOPE, receive, send)
    await websocket.accept()

    with pytest.raises(WebSocketDisconnect) as exc_info:
        await websocket.send_text("hello")
    assert exc_info.value.code == 1006
    assert websocket.close_code == 1006
    # An abnormal closure has no reason text; the codebase normalizes it to "".
    assert websocket.close_reason == ""
    assert websocket.lifecycle_state is WebSocketPhase.CLOSED
    assert websocket.lifecycle_outcome is LifecycleOutcome.FAILED


class _AlreadyClosedWebSocket(WebSocket):
    async def close(self, code: int = 1000, reason: str | None = None) -> None:
        raise WebSocketDisconnected("Cannot call close once a close message has been sent.")


@pytest.mark.anyio
async def test_aclose_tolerates_concurrent_duplicate_close() -> None:
    websocket = _AlreadyClosedWebSocket(WEBSOCKET_SCOPE, ScriptedReceive([connect_message()]), RecordingSend())
    await websocket.accept()
    report = await websocket.aclose()
    assert report.confirmed is True
    assert websocket.lifecycle_state is WebSocketPhase.CLOSED
    assert websocket.lifecycle_outcome is LifecycleOutcome.SUCCEEDED


@pytest.mark.anyio
async def test_async_context_manager_closes_and_still_propagates_body_error() -> None:
    receive = ScriptedReceive([connect_message()])
    send = RecordingSend()
    websocket = WebSocket(WEBSOCKET_SCOPE, receive, send)

    async with websocket:
        await websocket.accept()
        assert websocket.lifecycle_state is WebSocketPhase.OPEN

    assert websocket.lifecycle_state is WebSocketPhase.CLOSED
    assert any(message["type"] == "websocket.close" for message in send.messages)

    error_receive = ScriptedReceive([connect_message()])
    error_send = RecordingSend()
    error_websocket = WebSocket(WEBSOCKET_SCOPE, error_receive, error_send)
    with pytest.raises(ValueError, match="boom"):
        async with error_websocket:
            await error_websocket.accept()
            raise ValueError("boom")

    assert error_websocket.lifecycle_state is WebSocketPhase.CLOSED
    assert any(message["type"] == "websocket.close" for message in error_send.messages)


@pytest.mark.anyio
async def test_aclose_cancellation_still_releases_resources_and_reports_cancelled() -> None:
    entered = anyio.Event()
    gate = anyio.Event()
    released = False

    async def gated_release() -> None:
        nonlocal released
        entered.set()
        await gate.wait()
        released = True

    websocket, _receive, _send = await connect_websocket()
    websocket.resources.register("gated", gated_release)
    outer_scope = anyio.CancelScope()
    observed: list[str] = []
    cancelled_exc = anyio.get_cancelled_exc_class()

    async def worker() -> None:
        with outer_scope:
            try:
                await websocket.aclose()
            except BaseException as exc:
                observed.append(type(exc).__name__)

    async with anyio.create_task_group() as task_group:
        task_group.start_soon(worker)
        await entered.wait()
        outer_scope.cancel()
        gate.set()

    assert released is True
    assert websocket.resources.released is True
    assert websocket.lifecycle_state is WebSocketPhase.CLOSED
    assert websocket.lifecycle_outcome is LifecycleOutcome.CANCELLED
    assert observed == [cancelled_exc.__name__]


# ---------------------------------------------------------------------------
# WebSocketTestSession: duplicate disconnect and resource release
# ---------------------------------------------------------------------------


def test_session_close_is_idempotent_and_keeps_first_reason(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    session = WebSocketTestSession.__new__(WebSocketTestSession)
    session._close_lock = threading.Lock()
    session._first_close = None
    session._phase = WebSocketPhase.HANDSHAKE

    injected: list[Message] = []

    def fake_send(message: Message) -> None:
        injected.append(message)

    monkeypatch.setattr(session, "send", fake_send)

    first = session.close(code=1001, reason="Going Away")
    # The session exit callback closes with the default code.
    second = session.close(1000)

    assert isinstance(first, CloseReason)
    assert second is first
    assert first.code == 1001
    assert first.reason == "Going Away"
    assert first.source == "client"
    assert len(injected) == 1
    assert injected[0] == {"type": "websocket.disconnect", "code": 1001, "reason": "Going Away"}
    assert session.lifecycle_state is WebSocketPhase.CLOSING
    assert session.close_code == 1001
    assert session.close_reason == "Going Away"
    assert session.released is False


def test_session_exit_delivers_single_first_disconnect_to_raw_app(
    test_client_factory: TestClientFactory,
) -> None:
    disconnect_codes: list[int] = []

    async def raw_app(scope: Scope, receive: Any, send: Any) -> None:
        await send({"type": "websocket.accept", "subprotocol": None, "headers": []})
        while True:
            message = await receive()
            if message["type"] == "websocket.disconnect":
                disconnect_codes.append(int(message.get("code") or 1000))

    client = test_client_factory(raw_app)
    with client.websocket_connect("/") as session:
        session.close(code=1001, reason="Going Away")

    # The user close (1001) is the first and only disconnect injected; the
    # exit callback's default close must not add a conflicting duplicate.
    assert disconnect_codes == [1001]
    assert session.close_code == 1001
    assert session.close_reason == "Going Away"
    assert session.lifecycle_state is WebSocketPhase.CLOSED
    assert session.released is True


def test_session_without_explicit_close_sends_one_default_disconnect(
    test_client_factory: TestClientFactory,
) -> None:
    disconnect_codes: list[int] = []

    async def raw_app(scope: Scope, receive: Any, send: Any) -> None:
        await send({"type": "websocket.accept", "subprotocol": None, "headers": []})
        while True:
            message = await receive()
            if message["type"] == "websocket.disconnect":
                disconnect_codes.append(int(message.get("code") or 1000))

    client = test_client_factory(raw_app)
    with client.websocket_connect("/") as session:
        pass

    assert disconnect_codes == [1000]
    assert session.close_code == 1000
    assert session.close_reason == ""
    assert session.released is True


def test_repeated_sessions_release_portal_threads_and_tasks(
    test_client_factory: TestClientFactory,
) -> None:
    async def echo_app(scope: Scope, receive: Any, send: Any) -> None:
        websocket = WebSocket(scope, receive, send)
        await websocket.accept()
        data = await websocket.receive_text()
        await websocket.send_text(data)
        await websocket.close()

    client = test_client_factory(echo_app)

    for index in range(20):
        with client.websocket_connect("/") as session:
            session.send_text(f"message-{index}")
            assert session.receive_text() == f"message-{index}"
        assert session.lifecycle_state is WebSocketPhase.CLOSED
        assert session.released is True

    leaked_portal_threads = [
        thread.name for thread in threading.enumerate() if thread.is_alive() and "-portal-" in thread.name
    ]
    assert leaked_portal_threads == []
