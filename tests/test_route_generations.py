from __future__ import annotations

import dataclasses
from collections.abc import AsyncGenerator
from typing import cast

import pytest

from starlette.requests import Request
from starlette.responses import PlainTextResponse, Response
from starlette.routing import (
    Match,
    Mount,
    NoMatchFound,
    ReloadStatus,
    Route,
    RouteConflictError,
    RouteGeneration,
    Router,
    WebSocketRoute,
)
from starlette.testclient import TestClient
from tests.types import TestClientFactory


def v1(request: Request) -> Response:
    return PlainTextResponse("v1")


def v2(request: Request) -> Response:
    return PlainTextResponse("v2")


def other(request: Request) -> Response:
    return PlainTextResponse("other")


def make_router() -> Router:
    return Router([Route("/items", endpoint=v1, methods=["GET"], name="items")])


# ---------------------------------------------------------------------------
# Immutable generations
# ---------------------------------------------------------------------------


def test_generations_are_immutable_and_monotonic() -> None:
    router = make_router()
    first = router.current_generation
    assert isinstance(first, RouteGeneration)
    assert router.generation == first.generation

    # The exposed tuple cannot be mutated.
    with pytest.raises(AttributeError):
        first.routes = ()  # type: ignore[misc]
    with pytest.raises(AttributeError):
        first.routes.append(Route("/new", other))  # type: ignore[attr-defined]
    with pytest.raises(dataclasses.FrozenInstanceError):
        first.generation = 99  # type: ignore[misc]
    result = router.reload_routes_sync([Route("/items", endpoint=v2, methods=["GET"], name="items")])
    assert result.status is ReloadStatus.REPLACED
    assert router.generation == first.generation + 1

    # The old generation object is untouched and still describes the old table.
    assert cast(Route, first.routes[0]).endpoint is v1
    assert cast(Route, router.current_generation.routes[0]).endpoint is v2


def test_request_pins_the_generation_it_entered_with(test_client_factory: TestClientFactory) -> None:
    async def slow_endpoint(request: Request) -> Response:
        # Reload while the request is in flight.
        await router.reload_routes([Route("/items", endpoint=v2, methods=["GET"], name="items")])
        assert request.scope["route_generation"] == entry_generation
        # The request's matched route still points at the old endpoint.
        assert request.scope["route"].endpoint is slow_endpoint
        return PlainTextResponse("done")

    router = Router([Route("/items", endpoint=slow_endpoint, methods=["GET"], name="items")])
    entry_generation = router.generation
    client = test_client_factory(router)

    response = client.get("/items")
    assert response.status_code == 200
    assert response.text == "done"
    # New requests observe the new table.
    assert client.get("/items").text == "v2"


def test_completed_request_cannot_affect_new_table(test_client_factory: TestClientFactory) -> None:
    captured: dict[str, object] = {}

    async def capturing_endpoint(request: Request) -> Response:
        captured["generation"] = request.scope["route_generation"]
        captured["route"] = request.scope["route"]
        return PlainTextResponse("ok")

    router = Router([Route("/items", endpoint=capturing_endpoint, methods=["GET"], name="items")])
    client = test_client_factory(router)
    assert client.get("/items").status_code == 200

    router.reload_routes_sync([Route("/items", endpoint=v2, methods=["GET"], name="items")])

    # The stale route object from the completed request must not serve new ones.
    response = client.get("/items")
    assert response.text == "v2"
    assert captured["route"] is not router.current_generation.routes[0]


# ---------------------------------------------------------------------------
# Atomic validation: failure keeps the old generation
# ---------------------------------------------------------------------------


def test_invalid_path_keeps_old_generation() -> None:
    router = make_router()
    before = router.generation

    with pytest.raises(ValueError, match="Duplicated param name id"):
        router.reload_routes_sync([Route("/{id}/{id}", v1)])

    assert router.generation == before
    assert cast(Route, router.current_generation.routes[0]).path == "/items"


def test_unknown_convertor_keeps_old_generation() -> None:
    router = make_router()
    before = router.generation

    with pytest.raises(AssertionError, match="Unknown path convertor"):
        router.reload_routes_sync([Route("/{x:not_a_convertor}", v1)])

    assert router.generation == before


def test_method_conflict_fails_and_reports_endpoints() -> None:
    router = make_router()
    before = router.generation
    first = Route("/items", endpoint=v1, methods=["GET"], name="a")
    second = Route("/items", endpoint=v2, methods=["GET"], name="b")

    with pytest.raises(RouteConflictError) as exc_info:
        router.reload_routes_sync([first, second])

    error = exc_info.value
    assert router.generation == before
    # GET routes implicitly also handle HEAD, so both methods are reported.
    assert {conflict.method for conflict in error.conflicts} == {"GET", "HEAD"}
    conflict = error.conflicts[0]
    assert conflict.kind == "method"
    assert conflict.path == "/items"
    assert conflict.existing is first
    assert conflict.conflicting is second
    assert "/items" in str(conflict)


def test_same_path_different_methods_is_not_a_conflict() -> None:
    router = make_router()
    result = router.reload_routes_sync(
        [
            Route("/func", endpoint=v1, methods=["GET"]),
            Route("/func", endpoint=v2, methods=["POST"]),
        ]
    )
    assert result.status is ReloadStatus.REPLACED
    assert router.current_generation.hard_conflicts == ()


def test_websocket_path_conflict_is_reported() -> None:
    async def ws(session: object) -> None: ...

    router = Router()
    with pytest.raises(RouteConflictError) as exc_info:
        router.reload_routes_sync(
            [
                WebSocketRoute("/ws", endpoint=ws, name="a"),
                WebSocketRoute("/ws", endpoint=ws, name="b"),
            ]
        )
    conflict = exc_info.value.conflicts[0]
    assert conflict.kind == "websocket"
    assert conflict.path == "/ws"


def test_duplicate_names_are_soft_conflicts_and_do_not_block() -> None:
    router = Router()
    result = router.reload_routes_sync(
        [
            Route("/a", endpoint=v1, name="dup"),
            Route("/b", endpoint=v2, name="dup"),
        ]
    )
    assert result.status is ReloadStatus.REPLACED
    generation = router.current_generation
    assert generation.hard_conflicts == ()
    assert len(generation.soft_conflicts) == 1
    assert generation.soft_conflicts[0].kind == "name"
    # Historical semantics: first registered route wins for url_path_for.
    assert router.url_path_for("dup") == "/a"


def test_failed_reload_continues_serving_traffic(test_client_factory: TestClientFactory) -> None:
    router = make_router()
    client = test_client_factory(router)

    with pytest.raises(RouteConflictError):
        router.reload_routes_sync(
            [
                Route("/items", v1, methods=["GET"]),
                Route("/items", v2, methods=["GET"]),
            ]
        )

    assert client.get("/items").status_code == 200
    assert client.get("/items").text == "v1"


# ---------------------------------------------------------------------------
# Distinguishable, recoverable reload outcomes
# ---------------------------------------------------------------------------


@pytest.mark.anyio
async def test_async_reload_replaces_and_is_idempotent() -> None:
    router = make_router()
    new_routes = [Route("/items", endpoint=v2, methods=["GET"], name="items")]

    first = await router.reload_routes(new_routes)
    assert first.status is ReloadStatus.REPLACED
    assert first.generation == router.generation

    duplicate = await router.reload_routes([Route("/items", endpoint=v2, methods=["GET"], name="items")])
    assert duplicate.status is ReloadStatus.UNCHANGED
    assert duplicate.generation == first.generation
    assert router.generation == first.generation


@pytest.mark.anyio
async def test_sync_and_async_reload_share_generation_counter() -> None:
    router = make_router()
    baseline = router.generation

    result = router.reload_routes_sync([Route("/other", endpoint=other, methods=["GET"], name="other")])
    assert result.status is ReloadStatus.REPLACED
    assert router.generation == baseline + 1

    result = await router.reload_routes([Route("/other", endpoint=other, methods=["GET"], name="other")])
    assert result.status is ReloadStatus.UNCHANGED
    assert router.generation == baseline + 1


@pytest.mark.anyio
async def test_cancelled_reload_does_not_pollute_confirmed_state() -> None:
    import anyio

    router = make_router()
    before = router.generation
    new_routes = [Route("/items", endpoint=v2, methods=["GET"], name="items")]

    async def scenario(cancel_scope: anyio.CancelScope) -> None:
        async with anyio.create_task_group() as task_group:

            async def holder() -> None:
                # Hold the reload lock, forcing the other task to wait.
                async with router._reload_lock:
                    await anyio.sleep_forever()

            async def cancelled_reload() -> None:
                try:
                    # The deadline fires while the submission is queued on the
                    # lock; the shielded commit section turns it into a result.
                    with anyio.fail_after(0.1):
                        result = await router.reload_routes(new_routes)
                        assert result.status is ReloadStatus.CANCELLED
                        assert result.generation == before
                finally:
                    # Tear the group (and the still-sleeping holder) down.
                    cancel_scope.cancel()

            task_group.start_soon(holder)
            await anyio.sleep(0.02)
            task_group.start_soon(cancelled_reload)

    with anyio.CancelScope() as cancel_scope:
        with pytest.raises(anyio.get_cancelled_exc_class()):
            await scenario(cancel_scope)

    assert router.generation == before
    assert cast(Route, router.current_generation.routes[0]).endpoint is v1

    # The router remains usable: a later, uncancelled submission still works.
    result = await router.reload_routes(new_routes)
    assert result.status is ReloadStatus.REPLACED
    assert router.generation == before + 1


# ---------------------------------------------------------------------------
# Backwards compatibility: legacy mutation API and routing behavior
# ---------------------------------------------------------------------------


def test_legacy_routes_list_mutation_still_works() -> None:
    router = make_router()
    baseline = router.generation
    router.routes.append(Route("/new", endpoint=other, methods=["GET"], name="new"))

    assert router.generation == baseline + 1
    assert [getattr(route, "path") for route in router.routes] == ["/items", "/new"]

    router.routes[0] = Route("/renamed", endpoint=v1, methods=["GET"], name="items")
    assert cast(Route, router.routes[0]).path == "/renamed"

    del router.routes[1]
    assert [getattr(route, "path") for route in router.routes] == ["/renamed"]

    router.routes.clear()
    assert list(router.routes) == []


def test_legacy_mutation_failure_keeps_committed_generation() -> None:
    router = make_router()
    with pytest.raises(ValueError, match="Duplicated param name id"):
        router.routes.append(Route("/{id}/{id}", v1))
    # The bad route never enters the active generation.
    assert [getattr(route, "path") for route in router.routes] == ["/items"]


def test_legacy_paths_tolerate_hard_conflicts_but_reload_rejects_them() -> None:
    # Historical semantics: the constructor accepted shadowing routes and
    # resolved them by first match.
    router = Router(
        [
            Route("/shadow", endpoint=v1, methods=["GET"], name="first"),
            Route("/shadow", endpoint=v2, methods=["GET"], name="second"),
        ]
    )
    assert router.current_generation.hard_conflicts
    client = TestClient(router)
    assert client.get("/shadow").text == "v1"

    # The legacy mutating list keeps the same permissive behavior.
    router.routes.append(Route("/shadow", endpoint=other, methods=["GET"], name="third"))
    assert client.get("/shadow").text == "v1"

    # Only the explicit atomic reload enforces conflict validation and keeps
    # the old generation in place on failure.
    with pytest.raises(RouteConflictError):
        router.reload_routes_sync(
            [
                Route("/shadow", endpoint=v1, methods=["GET"], name="first"),
                Route("/shadow", endpoint=v2, methods=["GET"], name="second"),
            ]
        )
    assert client.get("/shadow").text == "v1"


def test_405_behavior_preserved(test_client_factory: TestClientFactory) -> None:
    router = Router([Route("/search", endpoint=v1, methods=["QUERY"])])
    client = test_client_factory(router)

    response = client.get("/search")
    assert response.status_code == 405
    assert response.headers["allow"] == "QUERY"


def test_mount_and_url_path_for_preserved(test_client_factory: TestClientFactory) -> None:
    router = Router(
        [
            Route("/", endpoint=v1, name="home"),
            Mount("/users", routes=[Route("/{username}", endpoint=v2, name="user")], name="users"),
        ]
    )
    assert router.url_path_for("home") == "/"
    assert router.url_path_for("users:user", username="tom") == "/users/tom"

    client = test_client_factory(router)
    assert client.get("/users/tom").status_code == 200


def test_slash_redirect_uses_pinned_generation(test_client_factory: TestClientFactory) -> None:
    router = Router([Route("/items/", endpoint=v1, methods=["GET"])])
    client = test_client_factory(router)
    response = client.get("/items", follow_redirects=False)
    assert response.status_code == 307
    assert response.headers["location"] == "http://testserver/items/"


def test_lifespan_behavior_preserved() -> None:
    from starlette.applications import Starlette

    startup = shutdown = False

    import contextlib

    @contextlib.asynccontextmanager
    async def lifespan(app: object) -> AsyncGenerator[dict[str, bool], None]:
        nonlocal startup, shutdown
        startup = True
        yield {"ready": True}
        shutdown = True

    app = Starlette(routes=[Route("/", v1)], lifespan=lifespan)
    with TestClient(app) as client:
        assert startup is True
        assert client.get("/").status_code == 200
    assert shutdown is True


def test_router_equality_preserved() -> None:
    left = Router([Route("/a", v1, name="a")])
    right = Router([Route("/a", v1, name="a")])
    assert left == right
    right.reload_routes_sync([Route("/b", v1, name="b")])
    assert left != right


def test_url_path_for_rebuilds_from_active_generation() -> None:
    router = make_router()
    assert router.url_path_for("items") == "/items"

    router.reload_routes_sync([Route("/things/{thing_id:int}", v1, name="things")])
    assert router.url_path_for("things", thing_id=7) == "/things/7"

    with pytest.raises(NoMatchFound):
        router.url_path_for("items")


def test_route_generation_match_semantics_unchanged() -> None:
    route = Route("/items/{item_id:int}", v1, methods=["GET"])
    generation = RouteGeneration(1, (route,))
    match, child_scope = generation.routes[0].matches(
        {"type": "http", "method": "GET", "path": "/items/42", "headers": []}
    )
    assert match is Match.FULL
    assert child_scope["path_params"] == {"item_id": 42}


def test_reload_result_routes_are_immutable_tuples() -> None:
    router = make_router()
    result = router.reload_routes_sync([Route("/items", v2, methods=["GET"], name="items")])
    assert isinstance(result.routes, tuple)
    with pytest.raises(AttributeError):
        result.routes.append(...)  # type: ignore[attr-defined]
