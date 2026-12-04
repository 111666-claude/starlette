"""
Regression tests for the request-scoped form parsing lifecycle.

The guarantees exercised here mirror the large-form upload failure modes:

* a multipart body that is truncated (the client went away or the connection
  was cut) is a protocol error -- never a partially populated ``FormData``;
* limit violations keep their established ``MultiPartException`` / HTTP 400
  categories and messages, and every spooled temporary file is released;
* a client ``http.disconnect`` stops the read loop and leaves the request in
  a terminal failed state, so a repeated parse cannot read the finished
  receive channel again or trigger a second response;
* cancellation tears down parser resources;
* JSON, urlencoded, small multipart and empty bodies keep working, and a
  later request on the same client is handled normally after a failure.
"""

from __future__ import annotations

from collections.abc import AsyncGenerator
from typing import Any
from unittest import mock

import anyio
import pytest

from starlette.applications import Starlette
from starlette.datastructures import FormData, Headers, UploadFile
from starlette.exceptions import HTTPException
from starlette.formparsers import MultiPartException, MultiPartParser
from starlette.requests import ClientDisconnect, Request
from starlette.responses import JSONResponse
from starlette.routing import Route
from starlette.types import Message, Receive, Scope, Send
from tests.types import TestClientFactory

BOUNDARY = "lifecycle-boundary"
CONTENT_TYPE = f"multipart/form-data; boundary={BOUNDARY}"


def field_part(name: str, value: bytes) -> bytes:
    return (
        f"--{BOUNDARY}\r\n".encode()
        + f'Content-Disposition: form-data; name="{name}"\r\n\r\n'.encode()
        + value
        + b"\r\n"
    )


def file_part(name: str, filename: str, data: bytes, *, headers: bytes = b"") -> bytes:
    return (
        f"--{BOUNDARY}\r\n".encode()
        + f'Content-Disposition: form-data; name="{name}"; filename="{filename}"\r\n'.encode()
        + b"Content-Type: application/octet-stream\r\n"
        + headers
        + b"\r\n"
        + data
        + b"\r\n"
    )


def closing_boundary() -> bytes:
    return f"--{BOUNDARY}--\r\n".encode()


def truncated_upload() -> bytes:
    """A well-framed first field plus a file part cut mid-data (no closing)."""
    return field_part("note", b"hello") + file_part("big", "big.bin", b"partial-file-data")[:-20]


def complete_upload() -> bytes:
    return field_part("note", b"hello") + file_part("big", "big.bin", b"file-contents") + closing_boundary()


class ScriptedReceive:
    """Receive callable returning a scripted queue of ASGI messages.

    Pulling more messages than were scripted fails loudly, so a test cannot
    accidentally read past its intended scenario.
    """

    def __init__(self, messages: list[Message]) -> None:
        self._messages = list(messages)
        self.calls = 0

    async def __call__(self) -> Message:
        self.calls += 1
        if not self._messages:
            raise AssertionError(f"receive called more times than scripted (call #{self.calls})")
        return self._messages.pop(0)


class RecordingSend:
    def __init__(self) -> None:
        self.messages: list[Message] = []

    async def __call__(self, message: Message) -> None:
        self.messages.append(message)


def http_scope(path: str = "/upload", *, with_app: bool = True) -> Scope:
    scope: Scope = {
        "type": "http",
        "http_version": "1.1",
        "method": "POST",
        "path": path,
        "raw_path": path.encode(),
        "root_path": "",
        "scheme": "http",
        "query_string": b"",
        "headers": [(b"content-type", CONTENT_TYPE.encode())],
        "client": ("testclient", 50000),
        "server": ("testserver", 80),
        "state": {},
    }
    if with_app:
        scope["app"] = object()
    return scope


async def byte_stream(body: bytes) -> AsyncGenerator[bytes, None]:
    yield body


@pytest.mark.anyio
async def test_scripted_receive_rejects_reading_beyond_script() -> None:
    receive = ScriptedReceive([])
    with pytest.raises(AssertionError, match="more times than scripted"):
        await receive()


def make_app(*, max_part_size: int = 1024 * 1024) -> Starlette:
    async def upload(request: Request) -> JSONResponse:
        form = await request.form(max_part_size=max_part_size)
        output: dict[str, Any] = {}
        for key, value in form.items():
            if isinstance(value, UploadFile):
                output[key] = {
                    "filename": value.filename,
                    "size": value.size,
                    "content": (await value.read()).decode(),
                    "content_type": value.content_type,
                }
            else:
                output[key] = value
        await request.close()
        return JSONResponse(output)

    async def json_endpoint(request: Request) -> JSONResponse:
        return JSONResponse(await request.json())

    return Starlette(
        routes=[
            Route("/upload", upload, methods=["POST"]),
            Route("/json", json_endpoint, methods=["POST"]),
        ]
    )


# ---------------------------------------------------------------------------
# Parser-level lifecycle guarantees
# ---------------------------------------------------------------------------


@pytest.mark.anyio
async def test_complete_multipart_is_accepted_and_marked_completed() -> None:
    parser = MultiPartParser(Headers({"Content-Type": CONTENT_TYPE}), byte_stream(complete_upload()))
    form = await parser.parse()

    assert parser._completed is True
    assert isinstance(form, FormData)
    assert form["note"] == "hello"
    uploaded = form["big"]
    assert isinstance(uploaded, UploadFile)
    assert uploaded.filename == "big.bin"
    assert await uploaded.read() == b"file-contents"
    await form.close()


@pytest.mark.anyio
async def test_truncated_multipart_raises_protocol_error_and_closes_tempfiles() -> None:
    parser = MultiPartParser(Headers({"Content-Type": CONTENT_TYPE}), byte_stream(truncated_upload()))

    with pytest.raises(MultiPartException, match="Invalid multipart data: incomplete message"):
        await parser.parse()

    assert parser._completed is False
    assert all(tempfile.closed for tempfile in parser._files_to_close_on_error)


@pytest.mark.anyio
async def test_empty_multipart_body_remains_an_empty_form() -> None:
    parser = MultiPartParser(Headers({"Content-Type": CONTENT_TYPE}), byte_stream(b""))
    form = await parser.parse()
    assert form == FormData()
    assert parser._completed is False


@pytest.mark.anyio
async def test_limit_failure_releases_tempfiles_of_earlier_file_parts() -> None:
    body = (
        file_part("first", "first.bin", b"first-file")
        + field_part("too_big", b"y" * (10 * 1024 + 1))
        + closing_boundary()
    )
    stream = byte_stream(body)
    parser = MultiPartParser(
        Headers({"Content-Type": CONTENT_TYPE}),
        stream,
        max_part_size=10 * 1024,
    )

    with pytest.raises(MultiPartException, match="Part exceeded maximum size of 10KB"):
        await parser.parse()
    await stream.aclose()

    assert parser._files_to_close_on_error
    assert all(tempfile.closed for tempfile in parser._files_to_close_on_error)


@pytest.mark.anyio
async def test_truncation_after_completed_file_part_still_releases_tempfile() -> None:
    # The file part is fully framed (its trailing CRLF is present) but the
    # terminal boundary never arrives.
    body = field_part("note", b"hello") + file_part("big", "big.bin", b"file-contents")
    parser = MultiPartParser(Headers({"Content-Type": CONTENT_TYPE}), byte_stream(body))

    with pytest.raises(MultiPartException, match="Invalid multipart data: incomplete message"):
        await parser.parse()

    assert all(tempfile.closed for tempfile in parser._files_to_close_on_error)


# ---------------------------------------------------------------------------
# Request-level lifecycle: terminal error caching and read stopping
# ---------------------------------------------------------------------------


@pytest.mark.anyio
async def test_request_truncation_maps_to_400_and_repeat_does_not_reread() -> None:
    receive = ScriptedReceive([{"type": "http.request", "body": truncated_upload(), "more_body": False}])
    request = Request(http_scope(), receive, RecordingSend())

    with pytest.raises(HTTPException) as exc_info:
        await request.form()
    assert exc_info.value.status_code == 400
    assert "Invalid multipart data" in exc_info.value.detail
    assert "final boundary" in exc_info.value.detail
    assert request._form is None
    assert isinstance(request._form_error, HTTPException)
    assert receive.calls == 1

    # A repeated operation on the same request re-raises the terminal error
    # without touching the finished receive channel again.
    with pytest.raises(HTTPException) as repeat_info:
        await request.form()
    assert repeat_info.value is request._form_error
    assert receive.calls == 1


@pytest.mark.anyio
async def test_request_truncation_without_app_keeps_raw_exception_category() -> None:
    # A Request whose scope has no "app" (a bare ASGI app / direct use) keeps
    # the raw MultiPartException category instead of mapping it to HTTPException.
    receive = ScriptedReceive([{"type": "http.request", "body": truncated_upload(), "more_body": False}])
    request = Request(http_scope(with_app=False), receive, RecordingSend())

    with pytest.raises(MultiPartException, match="Invalid multipart data"):
        await request.form()
    assert isinstance(request._form_error, MultiPartException)
    assert receive.calls == 1


@pytest.mark.anyio
async def test_successful_form_is_cached_and_repeated_calls_share_it() -> None:
    receive = ScriptedReceive([{"type": "http.request", "body": complete_upload(), "more_body": False}])
    request = Request(http_scope(), receive, RecordingSend())

    form1 = await request.form()
    form2 = await request.form()
    assert form1 is form2
    assert form1["note"] == "hello"
    assert isinstance(form1["big"], UploadFile)
    assert receive.calls == 1  # the cached result never re-reads the stream
    await request.close()


@pytest.mark.anyio
async def test_request_disconnect_stops_reading_and_releases_tempfiles() -> None:
    from tempfile import SpooledTemporaryFile

    created: list[SpooledTemporaryFile[bytes]] = []

    class TrackedFile(SpooledTemporaryFile[bytes]):
        def __init__(self, *args: Any, **kwargs: Any) -> None:
            super().__init__(*args, **kwargs)
            created.append(self)

    chunk1 = file_part("file", "big.bin", b"a" * 4096)
    chunk2 = b"b" * 4096
    receive = ScriptedReceive(
        [
            {"type": "http.request", "body": chunk1, "more_body": True},
            {"type": "http.request", "body": chunk2, "more_body": True},
            {"type": "http.disconnect"},
        ]
    )
    request = Request(http_scope(), receive, RecordingSend())

    with mock.patch("starlette.formparsers.SpooledTemporaryFile", TrackedFile):
        with pytest.raises(ClientDisconnect):
            await request.form()

    assert receive.calls == 3  # chunks + disconnect, nothing after
    assert request._is_disconnected is True
    assert request._form is None
    assert isinstance(request._form_error, ClientDisconnect)
    assert created, "a spooled temporary file should have been created"
    assert all(tempfile.closed for tempfile in created)

    # Repeating the parse uses the terminal state and performs no extra reads.
    with pytest.raises(ClientDisconnect):
        await request.form()
    assert receive.calls == 3


@pytest.mark.anyio
async def test_cancelled_parse_releases_tempfiles() -> None:
    from tempfile import SpooledTemporaryFile

    created: list[SpooledTemporaryFile[bytes]] = []

    class TrackedFile(SpooledTemporaryFile[bytes]):
        def __init__(self, *args: Any, **kwargs: Any) -> None:
            super().__init__(*args, **kwargs)
            created.append(self)

    head = file_part("file", "big.bin", b"head-data")
    parked = anyio.Event()

    class ParkingReceive:
        def __init__(self) -> None:
            self.calls = 0

        async def __call__(self) -> Message:
            self.calls += 1
            if self.calls == 1:
                return {"type": "http.request", "body": head, "more_body": True}
            parked.set()
            await anyio.sleep_forever()
            raise AssertionError("parked receive should have been cancelled")  # pragma: no cover

    request = Request(http_scope(), ParkingReceive(), RecordingSend())
    errors: list[BaseException] = []

    async def parse() -> None:
        try:
            await request.form()
        except BaseException as exc:
            errors.append(exc)
            raise

    with mock.patch("starlette.formparsers.SpooledTemporaryFile", TrackedFile):
        async with anyio.create_task_group() as task_group:
            task_group.start_soon(parse)
            await parked.wait()
            task_group.cancel_scope.cancel()

    assert errors and isinstance(errors[0], anyio.get_cancelled_exc_class())
    assert created
    assert all(tempfile.closed for tempfile in created)


# ---------------------------------------------------------------------------
# Full ASGI / TestClient lifecycle and compatibility
# ---------------------------------------------------------------------------


@pytest.mark.anyio
async def test_starlette_truncation_sends_exactly_one_400_response() -> None:
    app = make_app()
    send = RecordingSend()
    receive = ScriptedReceive([{"type": "http.request", "body": truncated_upload(), "more_body": False}])

    await app(http_scope("/upload"), receive, send)

    starts = [message for message in send.messages if message["type"] == "http.response.start"]
    assert len(starts) == 1
    assert starts[0]["status"] == 400
    assert receive.calls == 1
    bodies = b"".join(message.get("body", b"") for message in send.messages if message["type"] == "http.response.body")
    assert b"Invalid multipart data" in bodies


def test_truncated_upload_via_test_client_returns_400(
    test_client_factory: TestClientFactory,
) -> None:
    client = test_client_factory(make_app())
    response = client.post(
        "/upload",
        content=truncated_upload(),
        headers={"Content-Type": CONTENT_TYPE},
    )
    assert response.status_code == 400
    assert "Invalid multipart data" in response.text


def test_limit_message_and_category_are_unchanged(test_client_factory: TestClientFactory) -> None:
    client = test_client_factory(make_app(max_part_size=10 * 1024))
    body = field_part("large", b"x" * (10 * 1024 + 1)) + closing_boundary()
    response = client.post(
        "/upload",
        content=body,
        headers={"Content-Type": CONTENT_TYPE},
    )
    assert response.status_code == 400
    assert response.text == "Part exceeded maximum size of 10KB."


def test_success_paths_and_followup_requests_after_failures(
    test_client_factory: TestClientFactory,
) -> None:
    client = test_client_factory(make_app())

    # Failure: truncated upload -> explicit protocol error.
    bad = client.post(
        "/upload",
        content=truncated_upload(),
        headers={"Content-Type": CONTENT_TYPE},
    )
    assert bad.status_code == 400
    assert "Invalid multipart data" in bad.text

    # Failure: over-limit field -> established protocol error.
    too_big = field_part("large", b"x" * (1024 * 1024 + 1)) + closing_boundary()
    bad_limit = client.post(
        "/upload",
        content=too_big,
        headers={"Content-Type": CONTENT_TYPE},
    )
    assert bad_limit.status_code == 400
    assert bad_limit.text == "Part exceeded maximum size of 1024KB."

    # Recovery: small multipart with a file still works.
    good = client.post(
        "/upload",
        data={"note": "hello"},
        files={"big": ("big.txt", b"file contents", "text/plain")},
    )
    assert good.status_code == 200
    assert good.json() == {
        "note": "hello",
        "big": {"filename": "big.txt", "size": 13, "content": "file contents", "content_type": "text/plain"},
    }

    # urlencoded compatibility.
    urlencoded = client.post("/upload", data={"abc": "123"})
    assert urlencoded.status_code == 200
    assert urlencoded.json() == {"abc": "123"}

    # JSON compatibility on a separate route.
    json_response = client.post("/json", json={"hello": "world"})
    assert json_response.status_code == 200
    assert json_response.json() == {"hello": "world"}

    # Empty body compatibility (no content type -> empty form).
    empty = client.post("/upload")
    assert empty.status_code == 200
    assert empty.json() == {}

    # The server keeps serving after all the failures.
    again = client.post(
        "/upload",
        data={"note": "again"},
        files={"big": ("again.txt", b"second", "text/plain")},
    )
    assert again.status_code == 200
    assert again.json()["note"] == "again"
    assert again.json()["big"]["content"] == "second"


def test_direct_raw_app_failure_still_raises_original_category(
    test_client_factory: TestClientFactory,
) -> None:
    """Without ``scope["app"]`` the parser exception keeps its raw category."""

    async def raw_app(scope: Scope, receive: Receive, send: Send) -> None:
        request = Request(scope, receive)
        await request.form()

    client = test_client_factory(raw_app)
    with pytest.raises(MultiPartException, match="Invalid multipart data: incomplete message"):
        client.post(
            "/",
            content=truncated_upload(),
            headers={"Content-Type": CONTENT_TYPE},
        )
