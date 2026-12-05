"""Regression coverage for coherent static-file representation serving.

The scenarios here exercise the guarantees behind the StaticFiles hardening:

* paths are normalized and confined to the configured publish root, including
  swaps that happen between the lookup/authorization phase and the file open;
* every response representation (304 / 400 / 416 / 200 / 206 single / 206
  multipart) is chosen from one metadata snapshot taken from the opened
  descriptor, and every byte is read from that same descriptor;
* conditional and Range validation completes before the first response byte;
* a file replaced while a response is streaming cannot mix two versions;
* a range read failure closes the descriptor and never appends an error body;
* cancellation and repeated/concurrent requests leave no shared half-updated
  state, and later requests are still served;
* HEAD, cache validators, ordinary downloads and the HTML fallback keep their
  existing behavior.
"""

from __future__ import annotations

import functools
import os
import stat
from pathlib import Path
from typing import Any

import anyio
import pytest

from starlette.applications import Starlette
from starlette.middleware import Middleware
from starlette.middleware.gzip import GZipMiddleware
from starlette.responses import FileResponse
from starlette.routing import Mount
from starlette.staticfiles import StaticFiles
from starlette.testclient import TestClient
from starlette.types import Message, Receive, Scope, Send
from tests.types import TestClientFactory

# ---------------------------------------------------------------------------
# Raw ASGI driving helpers (used for wire-level assertions and races that the
# TestClient's decompression/portal would hide).
# ---------------------------------------------------------------------------


async def _drive_raw(
    app: Any,
    *,
    headers: dict[str, str] | None = None,
    method: str = "GET",
    path: str = "/file.txt",
    spec_version: str = "2.4",
    receive: Receive | None = None,
    on_send: Send | None = None,
) -> tuple[list[Message], BaseException | None]:
    raw_headers = [(key.lower().encode("latin-1"), value.encode("latin-1")) for key, value in (headers or {}).items()]
    scope: Scope = {
        "type": "http",
        "asgi": {"version": "3.0", "spec_version": spec_version},
        "http_version": "1.1",
        "method": method,
        "scheme": "http",
        "path": path,
        "raw_path": path.encode("utf-8"),
        "query_string": b"",
        "headers": raw_headers,
        "client": ("127.0.0.1", 1234),
        "server": ("testserver", 80),
    }
    events: list[Message] = []

    async def default_receive() -> Message:
        return {"type": "http.request", "body": b"", "more_body": False}

    async def recording_send(message: Message) -> None:
        events.append(message)
        if on_send is not None:
            await on_send(message)

    error: BaseException | None = None
    try:
        await app(scope, receive or default_receive, recording_send)
    except BaseException as exc:
        error = exc
    return events, error


def _start_headers(events: list[Message]) -> dict[str, str]:
    start = next(event for event in events if event["type"] == "http.response.start")
    return {key.decode("latin-1"): value.decode("latin-1") for key, value in start["headers"]}


def _wire_body(events: list[Message]) -> bytes:
    return b"".join(event.get("body", b"") for event in events if event["type"] == "http.response.body")


# ---------------------------------------------------------------------------
# The headline combination: Range + If-None-Match + GZip on a stable file.
# ---------------------------------------------------------------------------


def test_range_if_none_match_gzip_combo_over_testclient(tmp_path: Path, test_client_factory: TestClientFactory) -> None:
    payload = b"static-content-that-compresses-well-0123456789-ABCDEF\n" * 400
    (tmp_path / "app.txt").write_bytes(payload)

    app = Starlette(
        routes=[Mount("/", app=StaticFiles(directory=tmp_path))],
        middleware=[Middleware(GZipMiddleware)],
    )

    client = test_client_factory(app)

    first = client.get("/app.txt", headers={"Accept-Encoding": "gzip"})
    assert first.status_code == 200
    etag = first.headers["etag"]
    assert first.content == payload  # TestClient decompresses the gzip body

    # Range + stale validator + gzip: the partial representation is identity.
    response = client.get(
        "/app.txt",
        headers={
            "Accept-Encoding": "gzip",
            "Range": "bytes=100-199",
            "If-None-Match": '"stale-etag"',
        },
    )
    assert response.status_code == 206
    assert "Content-Encoding" not in response.headers
    assert response.headers["Content-Range"] == f"bytes 100-199/{len(payload)}"
    assert int(response.headers["Content-Length"]) == 100
    assert response.content == payload[100:200]

    # Range + matching validator + gzip: a 304 wins and carries the validator.
    response = client.get(
        "/app.txt",
        headers={"Accept-Encoding": "gzip", "Range": "bytes=0-99", "If-None-Match": etag},
    )
    assert response.status_code == 304
    assert response.content == b""
    assert response.headers["etag"] == etag
    assert "Content-Length" not in response.headers

    # Full download + stale validator + gzip: compressed representation is
    # internally consistent and decodes to the exact file.
    response = client.get(
        "/app.txt",
        headers={"Accept-Encoding": "gzip", "If-None-Match": '"stale-etag"'},
    )
    assert response.status_code == 200
    assert response.headers["Content-Encoding"] == "gzip"
    assert response.headers["Vary"] == "Accept-Encoding"
    assert response.content == payload

    # HEAD keeps the representation headers but no body, for both 304 and 206.
    head_304 = client.head(
        "/app.txt",
        headers={"Accept-Encoding": "gzip", "Range": "bytes=0-99", "If-None-Match": etag},
    )
    assert head_304.status_code == 304
    assert head_304.content == b""

    head_range = client.head(
        "/app.txt",
        headers={"Accept-Encoding": "gzip", "Range": "bytes=0-99", "If-None-Match": '"stale-etag"'},
    )
    assert head_range.status_code == 206
    assert head_range.content == b""
    assert head_range.headers["Content-Length"] == "100"
    assert "Content-Encoding" not in head_range.headers


def test_range_if_none_match_gzip_combo_wire_lengths(tmp_path: Path) -> None:
    import zlib

    payload = b"wire-consistency-" * 2000  # ~36 KiB, single chunk below 64 KiB
    (tmp_path / "app.txt").write_bytes(payload)
    app = GZipMiddleware(StaticFiles(directory=tmp_path))

    # Identity range: declared length must equal the bytes actually on the wire.
    events, error = anyio.run(
        functools.partial(
            _drive_raw,
            app,
            path="/app.txt",
            headers={"Accept-Encoding": "gzip", "Range": "bytes=50-149", "If-None-Match": '"nope"'},
        )
    )
    assert error is None
    headers = _start_headers(events)
    assert events[0]["status"] == 206
    assert "content-encoding" not in headers
    assert headers["content-range"] == f"bytes 50-149/{len(payload)}"
    assert int(headers["content-length"]) == 100
    assert _wire_body(events) == payload[50:150]

    # Full gzip response: Content-Length describes the compressed wire body and
    # the decompressed stream is exactly the file.
    events, error = anyio.run(
        functools.partial(
            _drive_raw, app, path="/app.txt", headers={"Accept-Encoding": "gzip", "If-None-Match": '"nope"'}
        )
    )
    assert error is None
    headers = _start_headers(events)
    assert events[0]["status"] == 200
    assert headers["content-encoding"] == "gzip"
    wire = _wire_body(events)
    assert int(headers["content-length"]) == len(wire)
    assert zlib.decompress(wire, 16 + zlib.MAX_WBITS) == payload

    # Matching conditional yields 304 with no body and no length.
    first_events, _ = anyio.run(
        functools.partial(_drive_raw, app, path="/app.txt", headers={"Accept-Encoding": "gzip"})
    )
    etag = _start_headers(first_events)["etag"]
    events, error = anyio.run(
        functools.partial(
            _drive_raw,
            app,
            path="/app.txt",
            headers={"Accept-Encoding": "gzip", "Range": "bytes=0-9", "If-None-Match": etag},
        )
    )
    assert error is None
    assert events[0]["status"] == 304
    assert _wire_body(events) == b""


# ---------------------------------------------------------------------------
# The original reproduction path (discussion #3593): the tree is swapped
# between lookup authorization and the later open/stream.
# ---------------------------------------------------------------------------


def test_original_poc_sequence_serves_authorized_file(tmp_path: Path) -> None:
    """Exact ordering of the #3593 PoC, made deterministic via spec 2.4."""
    static_root = tmp_path / "static"
    assets = static_root / "assets"
    outside = tmp_path / "outside"
    assets.mkdir(parents=True)
    outside.mkdir()
    (assets / "file.txt").write_bytes(b"SAFE")
    (outside / "file.txt").write_bytes(b"TOP-SECRET")

    app = StaticFiles(directory=static_root)
    scope: Scope = {
        "type": "http",
        "asgi": {"version": "3.0", "spec_version": "2.4"},
        "http_version": "1.1",
        "method": "GET",
        "path": "/assets/file.txt",
        "raw_path": b"/assets/file.txt",
        "query_string": b"",
        "headers": [],
        "extensions": {},
    }

    response = anyio.run(app.get_response, "assets/file.txt", scope)
    assert isinstance(response, FileResponse)

    # Swap the authorized component for a symlink to an outside directory.
    assets.rename(static_root / "assets-old")
    os.symlink(outside, assets, target_is_directory=True)

    events: list[Message] = []

    async def receive() -> Message:
        return {"type": "http.request", "body": b"", "more_body": False}

    async def send(message: Message) -> None:
        events.append(message)

    async def invoke() -> None:
        await response(scope, receive, send)

    anyio.run(invoke)

    headers = _start_headers(events)
    body = _wire_body(events)
    assert events[0]["status"] == 200
    assert headers["content-length"] == "4"
    assert body == b"SAFE"
    assert b"TOP-SECRET" not in body
    # The pinned descriptor was released.
    assert response._file is not None and response._file.closed


def test_lookup_time_symlink_swap_is_404_and_service_continues(
    tmp_path: Path, test_client_factory: TestClientFactory
) -> None:
    static_root = tmp_path / "static"
    assets = static_root / "assets"
    outside = tmp_path / "outside"
    assets.mkdir(parents=True)
    outside.mkdir()
    (assets / "file.txt").write_text("safe-content", encoding="utf-8")
    (outside / "file.txt").write_text("TOP-SECRET-DATA", encoding="utf-8")
    (static_root / "other.txt").write_text("other-content", encoding="utf-8")

    class SwappingStaticFiles(StaticFiles):
        swapped = False

        def lookup_path(self, path: str) -> tuple[str, os.stat_result | None]:
            result = super().lookup_path(path)
            if not self.swapped and result[1] is not None and stat.S_ISREG(result[1].st_mode):
                assets.rename(static_root / "assets-old")
                assets.symlink_to(outside, target_is_directory=True)
                self.swapped = True
            return result

    app = Starlette(
        routes=[Mount("/", app=SwappingStaticFiles(directory=static_root))],
        middleware=[Middleware(GZipMiddleware)],
    )
    client = test_client_factory(app)

    # The racing request carrying the full header combination must not escape.
    response = client.get(
        "/assets/file.txt",
        headers={
            "Accept-Encoding": "gzip",
            "Range": "bytes=0-99",
            "If-None-Match": '"whatever"',
        },
    )
    assert response.status_code == 404
    assert b"TOP-SECRET-DATA" not in response.content

    # Repeating the same path stays a clean failure (no crash, no half state).
    repeated = client.get("/assets/file.txt", headers={"Accept-Encoding": "gzip"})
    assert repeated.status_code == 404
    assert b"TOP-SECRET-DATA" not in repeated.content

    # Unrelated requests keep being handled after the failure.
    following = client.get("/other.txt", headers={"Accept-Encoding": "gzip"})
    assert following.status_code == 200
    assert following.text == "other-content"


def test_root_directory_swap_to_symlink_is_rejected(tmp_path: Path) -> None:
    static_root = tmp_path / "static"
    outside = tmp_path / "outside"
    static_root.mkdir()
    outside.mkdir()
    (static_root / "file.txt").write_text("safe", encoding="utf-8")
    (outside / "file.txt").write_text("secret", encoding="utf-8")

    class RootSwappingStaticFiles(StaticFiles):
        swapped = False

        def lookup_path(self, path: str) -> tuple[str, os.stat_result | None]:
            result = super().lookup_path(path)
            if not self.swapped and result[1] is not None:
                static_root.rename(tmp_path / "static-old")
                static_root.symlink_to(outside, target_is_directory=True)
                self.swapped = True
            return result

    app = Starlette(routes=[Mount("/", app=RootSwappingStaticFiles(directory=static_root))])
    with TestClient(app) as client:
        response = client.get("/file.txt")
    assert response.status_code == 404
    assert response.content != b"secret"


# ---------------------------------------------------------------------------
# Same metadata for the unique representation, and a stable pinned version.
# ---------------------------------------------------------------------------


def test_replacement_before_open_uses_opened_metadata_and_bytes(
    tmp_path: Path, test_client_factory: TestClientFactory
) -> None:
    root = tmp_path / "static"
    root.mkdir()
    target = root / "file.txt"
    replacement = root / "replacement.txt"
    old_payload = b"old-version-" * 400
    new_payload = b"new-version-" * 400
    target.write_bytes(old_payload)
    replacement.write_bytes(new_payload)

    class ReplacingStaticFiles(StaticFiles):
        replaced = False

        def lookup_path(self, path: str) -> tuple[str, os.stat_result | None]:
            result = super().lookup_path(path)
            if not self.replaced and result[1] is not None and stat.S_ISREG(result[1].st_mode):
                replacement.replace(target)
                self.replaced = True
            return result

    app = Starlette(
        routes=[Mount("/", app=ReplacingStaticFiles(directory=root))],
        middleware=[Middleware(GZipMiddleware)],
    )
    client = test_client_factory(app)

    # Range boundaries come from the same fstat as the streamed replacement.
    response = client.get(
        "/file.txt",
        headers={"Accept-Encoding": "gzip", "Range": "bytes=0-199"},
    )
    assert response.status_code == 206
    assert response.content == new_payload[:200]
    assert response.headers["Content-Range"] == f"bytes 0-199/{len(new_payload)}"
    assert int(response.headers["Content-Length"]) == 200

    full = client.get("/file.txt", headers={"Accept-Encoding": "gzip"})
    assert full.status_code == 200
    assert full.content == new_payload
    # The validator is derived from the opened replacement's metadata.
    assert full.headers["ETag"] == FileResponse(target, stat_result=target.stat()).headers["etag"]


def test_streaming_pins_version_when_file_is_atomically_replaced(tmp_path: Path) -> None:
    target = tmp_path / "big.txt"
    old_payload = b"OLD-" + b"O" * 300_000
    new_payload = b"NEW-" + b"N" * 300_000
    target.write_bytes(old_payload)

    app = StaticFiles(directory=tmp_path)
    state = {"replaced": False}

    def replace_file() -> None:
        staging = tmp_path / "big.txt.new"
        staging.write_bytes(new_payload)
        os.replace(staging, target)

    async def on_send(message: Message) -> None:
        if message["type"] == "http.response.body" and message.get("more_body") and not state["replaced"]:
            # Perform the publish swap off the event loop (and away from
            # BlockBuster's loop-thread blocking-call guard).
            await anyio.to_thread.run_sync(replace_file)
            state["replaced"] = True

    events, error = anyio.run(functools.partial(_drive_raw, app, path="/big.txt", on_send=on_send))
    assert error is None
    headers = _start_headers(events)
    assert events[0]["status"] == 200
    # The header metadata describes the pinned (old) inode and the body is the
    # complete old version -- never a mix of the two.
    assert int(headers["content-length"]) == len(old_payload)
    assert _wire_body(events) == old_payload


# ---------------------------------------------------------------------------
# Read failures and cancellation: cleanup, no error body, service continues.
# ---------------------------------------------------------------------------


def test_range_read_failure_closes_descriptor_without_error_body(tmp_path: Path) -> None:
    path = tmp_path / "f.txt"
    path.write_bytes(b"0123456789")
    stat_result = path.stat()
    handle = open(path, "rb")

    response = FileResponse(path, stat_result=stat_result)
    response._file = handle

    # Truncate the same inode after the metadata snapshot was taken.
    path.write_bytes(b"012")

    events: list[Message] = []

    async def receive() -> Message:
        return {"type": "http.request", "body": b"", "more_body": False}

    async def send(message: Message) -> None:
        events.append(message)

    scope: Scope = {
        "type": "http",
        "asgi": {"version": "3.0", "spec_version": "2.4"},
        "method": "GET",
        "path": "/f.txt",
        "headers": [(b"range", b"bytes=0-2,5-7")],
    }

    async def invoke() -> None:
        with pytest.raises(RuntimeError, match="is shorter than expected"):
            await response(scope, receive, send)

    anyio.run(invoke)

    assert handle.closed
    # The failure happens after the 206 headers and partial multipart stream;
    # nothing resembling an error body is appended.
    for event in events:
        if event["type"] == "http.response.body":
            assert b"Internal Server Error" not in event.get("body", b"")
            assert b"RuntimeError" not in event.get("body", b"")


def test_disconnect_cancels_stream_and_closes_pinned_descriptor(tmp_path: Path) -> None:
    path = tmp_path / "big.txt"
    path.write_bytes(b"x" * 500_000)
    app = StaticFiles(directory=tmp_path)

    setup_scope: Scope = {"type": "http", "method": "GET", "path": "/big.txt", "headers": []}
    response = anyio.run(app.get_response, "big.txt", setup_scope)
    assert isinstance(response, FileResponse)
    handle = response._file
    assert handle is not None and not handle.closed

    events: list[Message] = []

    async def receive() -> Message:
        return {"type": "http.disconnect"}

    async def send(message: Message) -> None:
        events.append(message)

    scope: Scope = {
        "type": "http",
        "asgi": {"version": "3.0", "spec_version": "2.3"},
        "http_version": "1.1",
        "method": "GET",
        "path": "/big.txt",
        "raw_path": b"/big.txt",
        "query_string": b"",
        "headers": [],
    }

    async def invoke() -> None:
        await response(scope, receive, send)

    anyio.run(invoke)
    assert handle.closed


def test_concurrent_and_repeated_requests_remain_consistent(tmp_path: Path) -> None:
    payload = b"concurrent-static-payload-" + b"z" * 20_000
    (tmp_path / "f.txt").write_bytes(payload)
    app = StaticFiles(directory=tmp_path)

    async def one(index: int) -> None:
        start = (index * 137) % (len(payload) - 1000)
        end = start + 299
        events, error = await _drive_raw(
            app,
            path="/f.txt",
            headers={"Range": f"bytes={start}-{end}", "Accept-Encoding": "gzip"},
        )
        assert error is None, error
        headers = _start_headers(events)
        assert events[0]["status"] == 206
        assert headers["content-range"] == f"bytes {start}-{end}/{len(payload)}"
        assert _wire_body(events) == payload[start : end + 1]

    async def main() -> None:
        async with anyio.create_task_group() as task_group:
            for index in range(24):
                task_group.start_soon(one, index)
        # Repeat the whole batch against the same instance afterwards.
        async with anyio.create_task_group() as task_group:
            for index in range(24):
                task_group.start_soon(one, index)

    anyio.run(main)


# ---------------------------------------------------------------------------
# Compatibility: HTML fallback, HEAD and cache validators.
# ---------------------------------------------------------------------------


def test_html_fallback_and_index_remain_compatible(tmp_path: Path, test_client_factory: TestClientFactory) -> None:
    (tmp_path / "index.html").write_text("<h1>index</h1>", encoding="utf-8")
    (tmp_path / "404.html").write_text("<h1>missing</h1>", encoding="utf-8")
    app = Starlette(routes=[Mount("/", app=StaticFiles(directory=tmp_path, html=True))])
    client = test_client_factory(app)

    response = client.get("/")
    assert response.status_code == 200
    assert "<h1>index</h1>" in response.text

    missing = client.get("/does-not-exist")
    assert missing.status_code == 404
    assert "<h1>missing</h1>" in missing.text

    directory = tmp_path / "dir"
    directory.mkdir()
    no_index = client.get("/dir/")
    assert no_index.status_code == 404
    assert "<h1>missing</h1>" in no_index.text


def test_cache_validators_and_head_headers_unchanged(tmp_path: Path, test_client_factory: TestClientFactory) -> None:
    path = tmp_path / "example.txt"
    path.write_text("<file content>", encoding="utf-8")
    app = StaticFiles(directory=tmp_path)
    client = test_client_factory(app)

    first = client.get("/example.txt")
    assert first.status_code == 200
    etag = first.headers["etag"]
    last_modified = first.headers["last-modified"]
    assert "accept-ranges" in first.headers

    not_modified = client.get("/example.txt", headers={"If-None-Match": etag})
    assert not_modified.status_code == 304
    assert not_modified.headers["etag"] == etag
    assert "content-length" not in not_modified.headers

    head = client.head("/example.txt")
    assert head.status_code == 200
    assert head.content == b""
    assert head.headers["content-length"] == str(path.stat().st_size)
    assert head.headers["etag"] == etag
    assert head.headers["last-modified"] == last_modified
