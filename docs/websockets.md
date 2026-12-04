
Starlette includes a `WebSocket` class that fulfils a similar role
to the HTTP request, but that allows sending and receiving data on a websocket.

### WebSocket

Signature: `WebSocket(scope, receive, send)`

```python
from starlette.websockets import WebSocket


async def app(scope, receive, send):
    websocket = WebSocket(scope=scope, receive=receive, send=send)
    await websocket.accept()
    await websocket.send_text('Hello, world!')
    await websocket.close()
```

WebSockets present a mapping interface, so you can use them in the same
way as a `scope`.

For instance: `websocket['path']` will return the ASGI path.

#### URL

The websocket URL is accessed as `websocket.url`.

The property is actually a subclass of `str`, and also exposes all the
components that can be parsed out of the URL.

For example: `websocket.url.path`, `websocket.url.port`, `websocket.url.scheme`.

#### Headers

Headers are exposed as an immutable, case-insensitive, multi-dict.

For example: `websocket.headers['sec-websocket-version']`

#### Query Parameters

Query parameters are exposed as an immutable multi-dict.

For example: `websocket.query_params['search']`

#### Path Parameters

Router path parameters are exposed as a dictionary interface.

For example: `websocket.path_params['username']`

### Accepting the connection

* `await websocket.accept(subprotocol=None, headers=None)`

### Sending data

* `await websocket.send_text(data)`
* `await websocket.send_bytes(data)`
* `await websocket.send_json(data)`

JSON messages default to being sent over text data frames, from version 0.10.0 onwards.
Use `websocket.send_json(data, mode="binary")` to send JSON over binary data frames.

### Receiving data

* `await websocket.receive_text()`
* `await websocket.receive_bytes()`
* `await websocket.receive_json()`

May raise `starlette.websockets.WebSocketDisconnect()`.

JSON messages default to being received over text data frames, from version 0.10.0 onwards.
Use `websocket.receive_json(mode="binary")` to receive JSON over binary data frames.

### Iterating data

* `websocket.iter_text()`
* `websocket.iter_bytes()`
* `websocket.iter_json()`

Similar to `receive_text`, `receive_bytes`, and `receive_json` but returns an
async iterator.

```python hl_lines="7-8"
from starlette.websockets import WebSocket


async def app(scope, receive, send):
    websocket = WebSocket(scope=scope, receive=receive, send=send)
    await websocket.accept()
    async for message in websocket.iter_text():
        await websocket.send_text(f"Message text was: {message}")
    await websocket.close()
```

When `starlette.websockets.WebSocketDisconnect` is raised, the iterator will exit.

### Closing the connection

* `await websocket.close(code=1000, reason=None)`

`close()` sends the ASGI `websocket.close` message and keeps the historical
state-machine semantics: calling it after the close has already been sent
raises `WebSocketDisconnected`.

#### Connection lifecycle

A `WebSocket` exposes a four-phase lifecycle through
`websocket.lifecycle_state`, which is one of
`WebSocketPhase.HANDSHAKE`, `WebSocketPhase.OPEN`,
`WebSocketPhase.CLOSING` or `WebSocketPhase.CLOSED` (with the string values
`"handshake"`, `"open"`, `"closing"` and `"closed"`). The ASGI server owns the
actual handshake, frame fragmentation/reassembly and ping/pong exchange; this
state machine makes the application-facing delivery and shutdown deterministic
when those events overlap. Concurrent calls to `receive()` are serialized, so
each message and the terminal `websocket.disconnect` are delivered to exactly
one consumer, and cancelling a waiting receive releases the read lock.

The first close reason observed for a session is preserved and exposed via
`websocket.close_code` and `websocket.close_reason`; a later competing close
with a different code or reason does not overwrite it. A transport error while
sending is still reported to the caller as `WebSocketDisconnect` with code
`1006`, and is recorded as the abnormal closure when no close reason was
received first.

For a confirmable, idempotent shutdown use `await websocket.aclose(code=1000,
reason=None)`. Unlike `close()`, repeated calls do not raise and do not send
another close message. `aclose()` returns a `LifecycleReport` whose `outcome` is
one of `LifecycleOutcome.SUCCEEDED`, `FAILED` or `CANCELLED`, whose `close` is
the preserved first `CloseReason`, and whose `releases` lists the result of
every resource cleanup. `report.confirmed` is `True` only when the phase
reached `closed` and every registered resource was released.

Background resources owned by the session (reader tasks, streams, listeners,
permits or caches) can be registered with `websocket.resources.register(name,
release)`. The callback may be synchronous or asynchronous, and `aclose()`
runs all registered callbacks in reverse registration order exactly once; a
failure in one cleanup is captured in its `ResourceReleaseResult` and does not
prevent the remaining resources from being released. `await
websocket.wait_closed()` waits until the lifecycle reaches the `closed` phase.

```python
from starlette.websockets import WebSocket, WebSocketPhase


async def app(scope, receive, send):
    websocket = WebSocket(scope, receive, send)
    await websocket.accept()

    listeners = []

    def remove_listener() -> None:
        listeners.clear()

    # Cleanups run in reverse registration order when aclose() is called.
    websocket.resources.register("listeners", remove_listener)

    report = await websocket.aclose(code=1000, reason="done")
    assert report.phase is WebSocketPhase.CLOSED
    assert report.confirmed
    assert report.outcome is not None
```

`WebSocket` also supports the async context manager protocol, which calls
`aclose()` on exit while always propagating the body exception:

```python
async with WebSocket(scope, receive, send) as websocket:
    await websocket.accept()
    await websocket.send_text("Hello, world!")
```

### Sending and receiving messages

If you need to send or receive raw ASGI messages then you should use
`websocket.send()` and `websocket.receive()` rather than using the raw `send` and
`receive` callables. This will ensure that the websocket's state is kept
correctly updated.

* `await websocket.send(message)`
* `await websocket.receive()`

### Send Denial Response

If you call `websocket.close()` before calling `websocket.accept()` then
the server will automatically send a HTTP 403 error to the client.

If you want to send a different error response, you can use the
`websocket.send_denial_response()` method. This will send the response
and then close the connection.

* `await websocket.send_denial_response(response)`

This requires the ASGI server to support the WebSocket Denial Response
extension. If it is not supported a `RuntimeError` will be raised.

In the context of `Starlette`, you can also use the `HTTPException` to achieve the same result.

```python
from starlette.applications import Starlette
from starlette.exceptions import HTTPException
from starlette.routing import WebSocketRoute
from starlette.websockets import WebSocket


def is_authorized(subprotocols: list[str]):
    if len(subprotocols) != 2:
        return False
    if subprotocols[0] != "Authorization":
        return False
    # Here we are hard coding the token, in a real application you would validate the token
    # against a database or an external service.
    if subprotocols[1] != "token":
        return False
    return True


async def websocket_endpoint(websocket: WebSocket):
    subprotocols = websocket.scope["subprotocols"]
    if not is_authorized(subprotocols):
        raise HTTPException(status_code=401, detail="Unauthorized")
    await websocket.accept("Authorization")
    await websocket.send_text("Hello, world!")
    await websocket.close()


app = Starlette(debug=True, routes=[WebSocketRoute("/ws", websocket_endpoint)])
```

<!-- Test the above with `npx wscat -c ws://localhost:8000/ws -s Authorization -s token` -->
