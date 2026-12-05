from __future__ import annotations

import contextlib
import enum
import functools
import inspect
import re
import threading
import traceback
import types
import warnings
from collections.abc import Awaitable, Callable, Collection, Generator, Iterable, Sequence
from contextlib import AbstractAsyncContextManager, AbstractContextManager, asynccontextmanager
from dataclasses import dataclass, field
from enum import Enum
from re import Pattern
from typing import Any, SupportsIndex, TypeVar, overload

import anyio

from starlette._exception_handler import wrap_app_handling_exceptions
from starlette._utils import get_route_path, is_async_callable, parse_host_header
from starlette.concurrency import run_in_threadpool
from starlette.convertors import CONVERTOR_TYPES, Convertor
from starlette.datastructures import URL, Headers, URLPath
from starlette.exceptions import HTTPException, StarletteDeprecationWarning
from starlette.middleware import Middleware
from starlette.middleware.body_limit import RequestBodyLimitMiddleware
from starlette.requests import Request
from starlette.responses import PlainTextResponse, RedirectResponse, Response
from starlette.types import ASGIApp, Lifespan, Receive, Scope, Send
from starlette.websockets import WebSocket, WebSocketClose


class NoMatchFound(Exception):
    """
    Raised by `.url_for(name, **path_params)` and `.url_path_for(name, **path_params)`
    if no matching route exists.
    """

    def __init__(self, name: str, path_params: dict[str, Any]) -> None:
        params = ", ".join(list(path_params.keys()))
        super().__init__(f'No route exists for name "{name}" and params "{params}".')


class RouteValidationError(ValueError):
    """
    Raised when a route set cannot be installed as a generation because one of
    its routes is invalid (bad path, unknown convertor, duplicated parameter,
    or hard endpoint conflicts during an atomic reload).

    The router keeps serving the previous generation unchanged.
    """


class RouteConflictError(RouteValidationError):
    """
    Raised by an atomic route reload when the new route set contains hard
    conflicts: endpoints shadowing each other on the same path and method (or
    two WebSocket routes on the same path). The conflicting endpoints are
    available on ``conflicts`` and the previously active generation is left
    untouched.
    """

    def __init__(self, conflicts: Sequence[RouteConflict]) -> None:
        self.conflicts = list(conflicts)
        details = "; ".join(str(conflict) for conflict in self.conflicts)
        super().__init__(f"Conflicting endpoints in the new route set: {details}")


class ReloadStatus(enum.Enum):
    """Outcome of an atomic route-set reload."""

    REPLACED = "replaced"
    UNCHANGED = "unchanged"
    CANCELLED = "cancelled"


@dataclass(frozen=True)
class RouteConflict:
    """
    Describes two routes of a candidate generation that cannot coexist.

    ``kind`` is ``"method"`` for two HTTP routes that match the same path and
    method, ``"websocket"`` for two WebSocket routes on the same path and
    ``"name"`` for two routes registered under the same name.
    """

    kind: str
    name: str | None
    path: str
    method: str | None
    existing: BaseRoute
    conflicting: BaseRoute

    def __str__(self) -> str:
        target = self.method + " " if self.method else ""
        target += self.path
        if self.name is not None:
            target += f" (name={self.name!r})"
        return f"{self.kind} conflict on {target}"


@dataclass(frozen=True)
class ReloadResult:
    """
    Result of an atomic route-set reload.

    ``status`` distinguishes a successful replacement (``REPLACED``), a
    duplicate submission that described the same route set (``UNCHANGED``) and
    a submission that was cancelled before it could take effect
    (``CANCELLED``). ``generation`` is the generation that is active (or that
    remained active) after the operation, ``requested`` is the generation the
    submission was trying to install.
    """

    status: ReloadStatus
    generation: int
    requested: int
    routes: tuple[BaseRoute, ...]


class Match(Enum):
    NONE = 0
    PARTIAL = 1
    FULL = 2


def request_response(
    func: Callable[[Request], Awaitable[Response] | Response],
) -> ASGIApp:
    """
    Takes a function or coroutine `func(request) -> response`,
    and returns an ASGI application.
    """
    f: Callable[[Request], Awaitable[Response]] = (
        func if is_async_callable(func) else functools.partial(run_in_threadpool, func)  # type: ignore[assignment, call-arg]
    )

    async def app(scope: Scope, receive: Receive, send: Send) -> None:
        request = Request(scope, receive, send)

        async def app(scope: Scope, receive: Receive, send: Send) -> None:
            response = await f(request)
            await response(scope, receive, send)

        await wrap_app_handling_exceptions(app, request)(scope, receive, send)

    return app


def websocket_session(
    func: Callable[[WebSocket], Awaitable[None]],
) -> ASGIApp:
    """
    Takes a coroutine `func(session)`, and returns an ASGI application.
    """
    # assert asyncio.iscoroutinefunction(func), "WebSocket endpoints must be async"

    async def app(scope: Scope, receive: Receive, send: Send) -> None:
        session = WebSocket(scope, receive=receive, send=send)

        async def app(scope: Scope, receive: Receive, send: Send) -> None:
            await func(session)

        await wrap_app_handling_exceptions(app, session)(scope, receive, send)

    return app


def get_name(endpoint: Callable[..., Any]) -> str:
    return getattr(endpoint, "__name__", endpoint.__class__.__name__)


def replace_params(
    path: str,
    param_convertors: dict[str, Convertor[Any]],
    path_params: dict[str, str],
) -> tuple[str, dict[str, str]]:
    if not path_params:
        return path, path_params
    parts = PARAM_FORMAT_REGEX.split(path)
    for i in range(1, len(parts), 2):
        key = parts[i]
        if key in path_params:
            parts[i] = param_convertors[key].to_string(path_params.pop(key))
        else:
            parts[i] = "{" + key + "}"
    return "".join(parts), path_params


# Match parameters in URL paths, eg. '{param}', and '{param:int}'
PARAM_REGEX = re.compile("{([a-zA-Z_][a-zA-Z0-9_]*)(:[a-zA-Z_][a-zA-Z0-9_]*)?}")
# Match parameters in path formats, eg. '{param}'
PARAM_FORMAT_REGEX = re.compile("{([a-zA-Z_][a-zA-Z0-9_]*)}")


def compile_path(
    path: str,
) -> tuple[Pattern[str], str, dict[str, Convertor[Any]]]:
    """
    Given a path string, like: "/{username:str}",
    or a host string, like: "{subdomain}.mydomain.org", return a three-tuple
    of (regex, format, {param_name:convertor}).

    regex:      "/(?P<username>[^/]+)"
    format:     "/{username}"
    convertors: {"username": StringConvertor()}
    """
    is_host = not path.startswith("/")

    path_regex = "^"
    path_format = ""
    duplicated_params: set[str] = set()

    idx = 0
    param_convertors = {}
    for match in PARAM_REGEX.finditer(path):
        param_name, convertor_type = match.groups("str")
        convertor_type = convertor_type.lstrip(":")
        assert convertor_type in CONVERTOR_TYPES, f"Unknown path convertor '{convertor_type}'"
        convertor = CONVERTOR_TYPES[convertor_type]

        path_regex += re.escape(path[idx : match.start()])
        path_regex += f"(?P<{param_name}>{convertor.regex})"

        path_format += path[idx : match.start()]
        path_format += "{%s}" % param_name

        if param_name in param_convertors:
            duplicated_params.add(param_name)

        param_convertors[param_name] = convertor

        idx = match.end()

    if duplicated_params:
        names = ", ".join(sorted(duplicated_params))
        ending = "s" if len(duplicated_params) > 1 else ""
        raise ValueError(f"Duplicated param name{ending} {names} at path {path}")

    if is_host:
        # Align with `Host.matches()` behavior, which ignores port.
        hostname = path[idx:]
        if not hostname.endswith("]"):
            hostname = hostname.rsplit(":", 1)[0]
        path_regex += re.escape(hostname) + "$"
    else:
        path_regex += re.escape(path[idx:]) + "$"

    path_format += path[idx:]

    # Host names are case-insensitive (RFC 9110, section 4.2.3).
    flags = re.IGNORECASE if is_host else 0
    return re.compile(path_regex, flags), path_format, param_convertors


def _route_identity(route: BaseRoute) -> tuple[Any, ...]:
    """
    Structural identity of a route for change detection.

    ``Route.__eq__`` deliberately ignores the route name, but a reload must
    distinguish two routes that differ only in name (or, on Mounts/Hosts, in
    the wrapped app), so every user-visible attribute is included here.
    """
    identity: list[Any] = [type(route), getattr(route, "path", None), getattr(route, "name", None)]
    if isinstance(route, Route):
        identity.append(route.methods)
        identity.append(route.endpoint)
    elif isinstance(route, WebSocketRoute):
        identity.append(route.endpoint)
    elif isinstance(route, Mount):
        identity.append(route.app)
    elif isinstance(route, Host):
        identity.append(route.host)
        identity.append(route.app)
    else:
        # Custom BaseRoute subclass: fall back to identity.
        identity.append(id(route))
    return tuple(identity)


def _routes_equal(left: Iterable[BaseRoute], right: Iterable[BaseRoute]) -> bool:
    """
    Compare two route sequences by their structural identity. Order matters,
    matching the semantics of an ordered routing table.
    """
    left_routes = list(left)
    right_routes = list(right)
    if len(left_routes) != len(right_routes):
        return False
    return all(
        _route_identity(left_route) == _route_identity(right_route)
        for left_route, right_route in zip(left_routes, right_routes, strict=True)
    )


@dataclass(frozen=True)
class RouteGeneration:
    """
    An immutable, fully validated generation of a router's route set.

    A generation never changes once built: requests pin the generation that
    was active when they entered the router, so in-flight requests keep using
    the old table while later requests are served by a newer one. All path
    compilation, name indexing and conflict detection happens at build time,
    meaning a failed reload can never partially replace the active table.

    Two kinds of conflicts are distinguished:

    * hard conflicts (``"method"`` / ``"websocket"``) shadow an endpoint with
      another one matching the same path and method, making routing ambiguous;
      a candidate generation carrying them is rejected.
    * soft conflicts (``"name"``) reuse a route name, which Starlette has always
      allowed (``url_path_for`` resolves the first registered route); they are
      recorded and reported but never block a reload.
    """

    generation: int
    routes: tuple[BaseRoute, ...]
    hard_conflicts: tuple[RouteConflict, ...] = field(init=False, repr=False)
    soft_conflicts: tuple[RouteConflict, ...] = field(init=False, repr=False)

    def __post_init__(self) -> None:
        # Dataclasses do not coerce constructor arguments, so normalize the
        # accepted route sequence into a tuple to guarantee immutability.
        object.__setattr__(self, "routes", tuple(self.routes))

        # Maps an HTTP endpoint key ``(regex, format, method)`` to its route.
        # The format is part of the key because two distinct textual paths can
        # compile to the same regex (e.g. different convertor types).
        http_endpoints: dict[tuple[Pattern[str], str, str], BaseRoute] = {}
        websocket_endpoints: dict[tuple[Pattern[str], str], BaseRoute] = {}
        name_index: dict[str, BaseRoute] = {}
        hard_conflicts: list[RouteConflict] = []
        soft_conflicts: list[RouteConflict] = []

        for route in self.routes:
            name = getattr(route, "name", None)
            if name is not None:
                existing = name_index.get(name)
                if existing is not None:
                    # Soft conflict: duplicate names are historical, supported
                    # behavior, first-registered wins for ``url_path_for``.
                    soft_conflicts.append(
                        RouteConflict(
                            kind="name",
                            name=name,
                            path=getattr(route, "path", ""),
                            method=None,
                            existing=existing,
                            conflicting=route,
                        )
                    )
                else:
                    name_index[name] = route

            if isinstance(route, Route):
                methods = route.methods or {"*"}
                for method in methods:
                    key = (route.path_regex, route.path_format, method)
                    existing = http_endpoints.get(key)
                    if existing is not None:
                        hard_conflicts.append(
                            RouteConflict(
                                kind="method",
                                name=name,
                                path=route.path,
                                method=None if route.methods is None else method,
                                existing=existing,
                                conflicting=route,
                            )
                        )
                    else:
                        http_endpoints[key] = route
            elif isinstance(route, WebSocketRoute):
                ws_key: tuple[Pattern[str], str] = (route.path_regex, route.path_format)
                existing = websocket_endpoints.get(ws_key)
                if existing is not None:
                    hard_conflicts.append(
                        RouteConflict(
                            kind="websocket",
                            name=name,
                            path=route.path,
                            method=None,
                            existing=existing,
                            conflicting=route,
                        )
                    )
                else:
                    websocket_endpoints[ws_key] = route

        object.__setattr__(self, "hard_conflicts", tuple(hard_conflicts))
        object.__setattr__(self, "soft_conflicts", tuple(soft_conflicts))

    @property
    def conflicts(self) -> tuple[RouteConflict, ...]:
        """All detected conflicts, hard (reload-blocking) ones first."""
        return self.hard_conflicts + self.soft_conflicts

    def url_path_for(self, name: str, /, **path_params: Any) -> URLPath:
        for route in self.routes:
            try:
                return route.url_path_for(name, **path_params)
            except NoMatchFound:
                pass
        raise NoMatchFound(name, path_params)

    def __repr__(self) -> str:
        return f"RouteGeneration(generation={self.generation!r}, routes={len(self.routes)})"


class BaseRoute:
    def matches(self, scope: Scope) -> tuple[Match, Scope]:
        raise NotImplementedError()  # pragma: no cover

    def url_path_for(self, name: str, /, **path_params: Any) -> URLPath:
        raise NotImplementedError()  # pragma: no cover

    async def handle(self, scope: Scope, receive: Receive, send: Send) -> None:
        raise NotImplementedError()  # pragma: no cover

    async def __call__(self, scope: Scope, receive: Receive, send: Send) -> None:
        """
        A route may be used in isolation as a stand-alone ASGI app.
        This is a somewhat contrived case, as they'll almost always be used
        within a Router, but could be useful for some tooling and minimal apps.
        """
        match, child_scope = self.matches(scope)
        if match is Match.NONE:
            if scope["type"] == "http":
                response = PlainTextResponse("Not Found", status_code=404)
                await response(scope, receive, send)
            elif scope["type"] == "websocket":  # pragma: no branch
                websocket_close = WebSocketClose()
                await websocket_close(scope, receive, send)
            return

        scope.update(child_scope)
        await self.handle(scope, receive, send)


class Route(BaseRoute):
    def __init__(
        self,
        path: str,
        endpoint: Callable[..., Any],
        *,
        methods: Collection[str] | None = None,
        name: str | None = None,
        include_in_schema: bool = True,
        middleware: Sequence[Middleware] | None = None,
        max_body_size: int | None = None,
    ) -> None:
        assert path.startswith("/"), "Routed paths must start with '/'"
        self.path = path
        self.endpoint = endpoint
        self.name = get_name(endpoint) if name is None else name
        self.include_in_schema = include_in_schema

        endpoint_handler = endpoint
        while isinstance(endpoint_handler, functools.partial):
            endpoint_handler = endpoint_handler.func
        if inspect.isfunction(endpoint_handler) or inspect.ismethod(endpoint_handler):
            # Endpoint is function or method. Treat it as `func(request) -> response`.
            self.app = request_response(endpoint)
            if methods is None:
                methods = ["GET"]
        else:
            # Endpoint is a class. Treat it as ASGI.
            self.app = endpoint

        if middleware is not None:
            for cls, args, kwargs in reversed(middleware):
                self.app = cls(self.app, *args, **kwargs)
        if max_body_size is not None:
            self.app = RequestBodyLimitMiddleware(self.app, max_body_size=max_body_size)

        if methods is None:
            self.methods = None
        else:
            self.methods = {method.upper() for method in methods}
            if "GET" in self.methods:
                self.methods.add("HEAD")

        self.path_regex, self.path_format, self.param_convertors = compile_path(path)

    def matches(self, scope: Scope) -> tuple[Match, Scope]:
        path_params: dict[str, Any]
        if scope["type"] == "http":
            route_path = get_route_path(scope)
            match = self.path_regex.match(route_path)
            if match:
                matched_params = match.groupdict()
                for key, value in matched_params.items():
                    matched_params[key] = self.param_convertors[key].convert(value)
                path_params = dict(scope.get("path_params", {}))
                path_params.update(matched_params)
                child_scope = {"endpoint": self.endpoint, "path_params": path_params}
                if self.methods and scope["method"] not in self.methods:
                    return Match.PARTIAL, child_scope
                else:
                    return Match.FULL, child_scope
        return Match.NONE, {}

    def url_path_for(self, name: str, /, **path_params: Any) -> URLPath:
        seen_params = set(path_params.keys())
        expected_params = set(self.param_convertors.keys())

        if name != self.name or seen_params != expected_params:
            raise NoMatchFound(name, path_params)

        path, remaining_params = replace_params(self.path_format, self.param_convertors, path_params)
        assert not remaining_params
        return URLPath(path=path, protocol="http")

    async def handle(self, scope: Scope, receive: Receive, send: Send) -> None:
        if self.methods and scope["method"] not in self.methods:
            headers = {"Allow": ", ".join(self.methods)}
            if "app" in scope:
                raise HTTPException(status_code=405, headers=headers)
            else:
                response = PlainTextResponse("Method Not Allowed", status_code=405, headers=headers)
            await response(scope, receive, send)
        else:
            await self.app(scope, receive, send)

    def __eq__(self, other: Any) -> bool:
        return (
            isinstance(other, Route)
            and self.path == other.path
            and self.endpoint == other.endpoint
            and self.methods == other.methods
        )

    def __repr__(self) -> str:
        class_name = self.__class__.__name__
        methods = sorted(self.methods or [])
        path, name = self.path, self.name
        return f"{class_name}(path={path!r}, name={name!r}, methods={methods!r})"


class WebSocketRoute(BaseRoute):
    def __init__(
        self,
        path: str,
        endpoint: Callable[..., Any],
        *,
        name: str | None = None,
        middleware: Sequence[Middleware] | None = None,
    ) -> None:
        assert path.startswith("/"), "Routed paths must start with '/'"
        self.path = path
        self.endpoint = endpoint
        self.name = get_name(endpoint) if name is None else name

        endpoint_handler = endpoint
        while isinstance(endpoint_handler, functools.partial):
            endpoint_handler = endpoint_handler.func
        if inspect.isfunction(endpoint_handler) or inspect.ismethod(endpoint_handler):
            # Endpoint is function or method. Treat it as `func(websocket)`.
            self.app = websocket_session(endpoint)
        else:
            # Endpoint is a class. Treat it as ASGI.
            self.app = endpoint

        if middleware is not None:
            for cls, args, kwargs in reversed(middleware):
                self.app = cls(self.app, *args, **kwargs)

        self.path_regex, self.path_format, self.param_convertors = compile_path(path)

    def matches(self, scope: Scope) -> tuple[Match, Scope]:
        path_params: dict[str, Any]
        if scope["type"] == "websocket":
            route_path = get_route_path(scope)
            match = self.path_regex.match(route_path)
            if match:
                matched_params = match.groupdict()
                for key, value in matched_params.items():
                    matched_params[key] = self.param_convertors[key].convert(value)
                path_params = dict(scope.get("path_params", {}))
                path_params.update(matched_params)
                child_scope = {"endpoint": self.endpoint, "path_params": path_params}
                return Match.FULL, child_scope
        return Match.NONE, {}

    def url_path_for(self, name: str, /, **path_params: Any) -> URLPath:
        seen_params = set(path_params.keys())
        expected_params = set(self.param_convertors.keys())

        if name != self.name or seen_params != expected_params:
            raise NoMatchFound(name, path_params)

        path, remaining_params = replace_params(self.path_format, self.param_convertors, path_params)
        assert not remaining_params
        return URLPath(path=path, protocol="websocket")

    async def handle(self, scope: Scope, receive: Receive, send: Send) -> None:
        await self.app(scope, receive, send)

    def __eq__(self, other: Any) -> bool:
        return isinstance(other, WebSocketRoute) and self.path == other.path and self.endpoint == other.endpoint

    def __repr__(self) -> str:
        return f"{self.__class__.__name__}(path={self.path!r}, name={self.name!r})"


class Mount(BaseRoute):
    def __init__(
        self,
        path: str,
        app: ASGIApp | None = None,
        routes: Sequence[BaseRoute] | None = None,
        name: str | None = None,
        *,
        middleware: Sequence[Middleware] | None = None,
        max_body_size: int | None = None,
    ) -> None:
        assert path == "" or path.startswith("/"), "Routed paths must start with '/'"
        assert app is not None or routes is not None, "Either 'app=...', or 'routes=' must be specified"
        self.path = path.rstrip("/")
        if app is not None:
            self._base_app: ASGIApp = app
        else:
            self._base_app = Router(routes=routes)
        self.app = self._base_app
        if middleware is not None:
            for cls, args, kwargs in reversed(middleware):
                self.app = cls(self.app, *args, **kwargs)
        if max_body_size is not None:
            self.app = RequestBodyLimitMiddleware(self.app, max_body_size=max_body_size)
        self.name = name
        self.path_regex, self.path_format, self.param_convertors = compile_path(self.path + "/{path:path}")

    @property
    def routes(self) -> list[BaseRoute]:
        return getattr(self._base_app, "routes", [])

    def matches(self, scope: Scope) -> tuple[Match, Scope]:
        path_params: dict[str, Any]
        if scope["type"] in ("http", "websocket"):  # pragma: no branch
            root_path = scope.get("root_path", "")
            route_path = get_route_path(scope)
            match = self.path_regex.match(route_path)
            if match:
                matched_params = match.groupdict()
                for key, value in matched_params.items():
                    matched_params[key] = self.param_convertors[key].convert(value)
                remaining_path = "/" + matched_params.pop("path")
                matched_path = route_path[: -len(remaining_path)]
                path_params = dict(scope.get("path_params", {}))
                path_params.update(matched_params)
                child_scope = {
                    "path_params": path_params,
                    # app_root_path will only be set at the top level scope,
                    # initialized with the (optional) value of a root_path
                    # set above/before Starlette. And even though any
                    # mount will have its own child scope with its own respective
                    # root_path, the app_root_path will always be available in all
                    # the child scopes with the same top level value because it's
                    # set only once here with a default, any other child scope will
                    # just inherit that app_root_path default value stored in the
                    # scope. All this is needed to support Request.url_for(), as it
                    # uses the app_root_path to build the URL path.
                    "app_root_path": scope.get("app_root_path", root_path),
                    "root_path": root_path + matched_path,
                    "endpoint": self.app,
                }
                return Match.FULL, child_scope
        return Match.NONE, {}

    def url_path_for(self, name: str, /, **path_params: Any) -> URLPath:
        if self.name is not None and name == self.name and "path" in path_params:
            # 'name' matches "<mount_name>".
            path_params["path"] = path_params["path"].lstrip("/")
            path, remaining_params = replace_params(self.path_format, self.param_convertors, path_params)
            if not remaining_params:
                return URLPath(path=path)
        elif self.name is None or name.startswith(self.name + ":"):
            if self.name is None:
                # No mount name.
                remaining_name = name
            else:
                # 'name' matches "<mount_name>:<child_name>".
                remaining_name = name[len(self.name) + 1 :]
            path_kwarg = path_params.get("path")
            path_params["path"] = ""
            path_prefix, remaining_params = replace_params(self.path_format, self.param_convertors, path_params)
            if path_kwarg is not None:
                remaining_params["path"] = path_kwarg
            for route in self.routes or []:
                try:
                    url = route.url_path_for(remaining_name, **remaining_params)
                    return URLPath(path=path_prefix.rstrip("/") + str(url), protocol=url.protocol)
                except NoMatchFound:
                    pass
        raise NoMatchFound(name, path_params)

    async def handle(self, scope: Scope, receive: Receive, send: Send) -> None:
        await self.app(scope, receive, send)

    def __eq__(self, other: Any) -> bool:
        return isinstance(other, Mount) and self.path == other.path and self.app == other.app

    def __repr__(self) -> str:
        class_name = self.__class__.__name__
        name = self.name or ""
        return f"{class_name}(path={self.path!r}, name={name!r}, app={self.app!r})"


class Host(BaseRoute):
    def __init__(self, host: str, app: ASGIApp, name: str | None = None) -> None:
        assert not host.startswith("/"), "Host must not start with '/'"
        self.host = host
        self.app = app
        self.name = name
        self.host_regex, self.host_format, self.param_convertors = compile_path(host)

    @property
    def routes(self) -> list[BaseRoute]:
        return getattr(self.app, "routes", [])

    def matches(self, scope: Scope) -> tuple[Match, Scope]:
        if scope["type"] in ("http", "websocket"):  # pragma:no branch
            headers = Headers(scope=scope)
            parsed_host = parse_host_header(headers.get("host"))
            if parsed_host is None:
                return Match.NONE, {}
            host = parsed_host.host.lower()

            match = self.host_regex.match(host)
            if match:
                matched_params = match.groupdict()
                for key, value in matched_params.items():
                    matched_params[key] = self.param_convertors[key].convert(value)
                path_params = dict(scope.get("path_params", {}))
                path_params.update(matched_params)
                child_scope = {"path_params": path_params, "endpoint": self.app}
                return Match.FULL, child_scope
        return Match.NONE, {}

    def url_path_for(self, name: str, /, **path_params: Any) -> URLPath:
        if self.name is not None and name == self.name and "path" in path_params:
            # 'name' matches "<mount_name>".
            path = path_params.pop("path")
            host, remaining_params = replace_params(self.host_format, self.param_convertors, path_params)
            if not remaining_params:
                return URLPath(path=path, host=host)
        elif self.name is None or name.startswith(self.name + ":"):
            if self.name is None:
                # No mount name.
                remaining_name = name
            else:
                # 'name' matches "<mount_name>:<child_name>".
                remaining_name = name[len(self.name) + 1 :]
            host, remaining_params = replace_params(self.host_format, self.param_convertors, path_params)
            for route in self.routes or []:
                try:
                    url = route.url_path_for(remaining_name, **remaining_params)
                    return URLPath(path=str(url), protocol=url.protocol, host=host)
                except NoMatchFound:
                    pass
        raise NoMatchFound(name, path_params)

    async def handle(self, scope: Scope, receive: Receive, send: Send) -> None:
        await self.app(scope, receive, send)

    def __eq__(self, other: Any) -> bool:
        return isinstance(other, Host) and self.host == other.host and self.app == other.app

    def __repr__(self) -> str:
        class_name = self.__class__.__name__
        name = self.name or ""
        return f"{class_name}(host={self.host!r}, name={name!r}, app={self.app!r})"


_T = TypeVar("_T")


class _AsyncLiftContextManager(AbstractAsyncContextManager[_T]):
    def __init__(self, cm: AbstractContextManager[_T]):
        self._cm = cm

    async def __aenter__(self) -> _T:
        return self._cm.__enter__()

    async def __aexit__(
        self,
        exc_type: type[BaseException] | None,
        exc_value: BaseException | None,
        traceback: types.TracebackType | None,
    ) -> bool | None:
        return self._cm.__exit__(exc_type, exc_value, traceback)


def _wrap_gen_lifespan_context(
    lifespan_context: Callable[[Any], Generator[Any, Any, Any]],
) -> Callable[[Any], AbstractAsyncContextManager[Any]]:
    cmgr = contextlib.contextmanager(lifespan_context)

    @functools.wraps(cmgr)
    def wrapper(app: Any) -> _AsyncLiftContextManager[Any]:
        return _AsyncLiftContextManager(cmgr(app))

    return wrapper


class _DefaultLifespan:
    def __init__(self, router: Router):
        self._router = router

    async def __aenter__(self) -> None:
        pass

    async def __aexit__(self, *exc_info: object) -> None:
        pass

    def __call__(self: _T, app: object) -> _T:
        return self


class _RouteList(list[BaseRoute]):
    """
    Mutable view over a router's current generation.

    The list behaves exactly like the plain list the router used to expose, so
    code that appends, inserts or deletes routes keeps working. Every mutation,
    however, goes through the router to build a brand-new, fully validated
    generation: there is no window in which the active route table is only
    partially updated.
    """

    def __init__(self, router: Router, routes: Iterable[BaseRoute] = ()) -> None:
        super().__init__(routes)
        self._router = router

    def _commit(self) -> None:
        snapshot = list(self)
        # No-op commits (e.g. popping and re-adding the same route) must not
        # bump the generation: callers rely on the monotonic counter moving
        # only when the observable table actually changes.
        if not _routes_equal(self._router._generation.routes, snapshot):
            self._router._replace_generation(snapshot)
        else:
            # Keep the view's contents canonical regardless.
            super().clear()
            super().extend(self._router._generation.routes)

    def append(self, route: BaseRoute) -> None:
        super().append(route)
        self._commit()

    def extend(self, routes: Iterable[BaseRoute]) -> None:
        super().extend(routes)
        self._commit()

    def insert(self, index: SupportsIndex, route: BaseRoute) -> None:
        super().insert(index, route)
        self._commit()

    def remove(self, route: BaseRoute) -> None:
        super().remove(route)
        self._commit()

    def pop(self, index: SupportsIndex = -1) -> BaseRoute:
        route = super().pop(index)
        self._commit()
        return route

    def clear(self) -> None:
        super().clear()
        self._commit()

    @overload
    def __setitem__(self, index: SupportsIndex, value: BaseRoute, /) -> None: ...

    @overload
    def __setitem__(
        self,
        index: slice,
        value: Iterable[BaseRoute],
        /,
    ) -> None: ...

    def __setitem__(self, index: SupportsIndex | slice, value: BaseRoute | Iterable[BaseRoute], /) -> None:
        super().__setitem__(index, value)  # type: ignore[assignment, index]
        self._commit()

    def __delitem__(self, index: SupportsIndex | slice) -> None:
        super().__delitem__(index)
        self._commit()

    def sort(self, *args: Any, **kwargs: Any) -> None:
        super().sort(*args, **kwargs)
        self._commit()

    def reverse(self) -> None:
        super().reverse()
        self._commit()


class Router:
    def __init__(
        self,
        routes: Sequence[BaseRoute] | None = None,
        redirect_slashes: bool = True,
        default: ASGIApp | None = None,
        # the generic to Lifespan[AppType] is the type of the top level application
        # which the router cannot know statically, so we use Any
        lifespan: Lifespan[Any] | None = None,
        *,
        middleware: Sequence[Middleware] | None = None,
        max_body_size: int | None = None,
    ) -> None:
        self.redirect_slashes = redirect_slashes
        self.default = self.not_found if default is None else default

        if lifespan is None:
            self.lifespan_context: Lifespan[Any] = _DefaultLifespan(self)

        elif inspect.isasyncgenfunction(lifespan):
            warnings.warn(
                "async generator function lifespans are deprecated, "
                "use an @contextlib.asynccontextmanager function instead",
                StarletteDeprecationWarning,
            )
            self.lifespan_context = asynccontextmanager(lifespan)
        elif inspect.isgeneratorfunction(lifespan):
            warnings.warn(
                "generator function lifespans are deprecated, use an @contextlib.asynccontextmanager function instead",
                StarletteDeprecationWarning,
            )
            self.lifespan_context = _wrap_gen_lifespan_context(lifespan)
        else:
            self.lifespan_context = lifespan

        self.middleware_stack = self.app
        if middleware:
            for cls, args, kwargs in reversed(middleware):
                self.middleware_stack = cls(self.middleware_stack, *args, **kwargs)
        if max_body_size is not None:
            self.middleware_stack = RequestBodyLimitMiddleware(self.middleware_stack, max_body_size=max_body_size)

        # Two locks guard the active generation:
        # - ``_reload_lock`` serializes asynchronous ``reload_routes``
        #   submissions (including their validation) within an event loop.
        # - ``_state_lock`` makes the actual pointer swap atomic across threads,
        #   including the legacy mutating list helpers.
        # Neither is ever held while awaiting an endpoint or another task.
        self._reload_lock = anyio.Lock()
        self._state_lock = threading.RLock()
        # Generation 0 is the table handed in at construction; every successful
        # replacement gets the next strictly increasing number.
        # Construction stays permissive: historically a router accepted routes
        # that shadow each other and resolved them by first match, so raising on
        # conflicts here would break existing apps. Hard conflicts only block
        # the explicit atomic ``reload_routes`` API.
        self._next_generation = 1
        self._generation: RouteGeneration = RouteGeneration(0, () if routes is None else tuple(routes))

    def _build_generation(self, routes: Sequence[BaseRoute], *, raise_on_conflict: bool) -> RouteGeneration:
        """
        Compile and validate a candidate route set.

        Route construction itself (``Route``/``Mount``/... compile their paths
        and convertors in ``__init__``) raises directly for malformed paths,
        unknown convertors or duplicated parameter names; anything raised here
        therefore surfaces as the original, specific error. Index-level
        problems (shadowing endpoints, duplicated names) are collected on the
        generation; when ``raise_on_conflict`` is set, hard conflicts make the
        build fail so an atomic reload cannot install an ambiguous table,
        while the legacy constructor and mutating list helpers remain
        permissive (first match wins, as before).
        """
        generation = RouteGeneration(self._next_generation, tuple(routes))
        if raise_on_conflict and generation.hard_conflicts:
            raise RouteConflictError(generation.hard_conflicts)
        return generation

    def _install_generation(self, generation: RouteGeneration) -> None:
        # Callers must already hold ``_state_lock``; the RLock makes nested
        # calls from the legacy list helpers safe.
        self._next_generation = generation.generation + 1
        self._generation = generation

    def _replace_generation(self, routes: Sequence[BaseRoute]) -> RouteGeneration:
        """Build a generation and switch to it, keeping the old one on failure."""
        with self._state_lock:
            # Legacy mutation path: permissive, matching historical semantics.
            generation = self._build_generation(routes, raise_on_conflict=False)
            self._install_generation(generation)
            return generation

    @property
    def generation(self) -> int:
        """Monotonic id of the generation currently serving new requests."""
        return self._generation.generation

    @property
    def current_generation(self) -> RouteGeneration:
        """The immutable generation currently serving new requests."""
        return self._generation

    @property
    def routes(self) -> _RouteList:
        # Recreate the view on every access so it always mirrors the active
        # generation, including generations installed by ``reload_routes``.
        return _RouteList(self, self._generation.routes)

    @routes.setter
    def routes(self, routes: Sequence[BaseRoute]) -> None:
        self._replace_generation(list(routes))

    def reload_routes_sync(self, routes: Sequence[BaseRoute]) -> ReloadResult:
        """
        Synchronous counterpart of :meth:`reload_routes`.

        Validates ``routes`` in full and only then switches the active
        generation. Submitting the route set that is already active is a
        no-op reported as ``ReloadStatus.UNCHANGED``; validation failures keep
        the previous generation active and raise.
        """
        with self._state_lock:
            active = self._generation
            candidate = list(routes)
            if _routes_equal(active.routes, candidate):
                return ReloadResult(
                    status=ReloadStatus.UNCHANGED,
                    generation=active.generation,
                    requested=active.generation,
                    routes=active.routes,
                )
            generation = self._build_generation(candidate, raise_on_conflict=True)
            self._install_generation(generation)
            return ReloadResult(
                status=ReloadStatus.REPLACED,
                generation=generation.generation,
                requested=generation.generation,
                routes=generation.routes,
            )

    async def reload_routes(self, routes: Sequence[BaseRoute]) -> ReloadResult:
        """
        Atomically replace the whole route set.

        The candidate routes are compiled and validated (paths, names, methods
        and convertors, including endpoint conflicts) before the active
        generation is swapped, so a failed reload leaves the old table fully in
        place and raises :class:`RouteValidationError`.

        Each request keeps using the generation that was active when it entered
        the router, so requests already in flight are unaffected by the swap.

        Submitting the route set already in force is idempotent (including a
        duplicate submission racing the first one) and returns
        ``ReloadStatus.UNCHANGED``. A submission cancelled before its commit
        point changes nothing and yields ``ReloadStatus.CANCELLED``; once the
        swap is committed the result is durable and cancellation cannot undo
        it, so an unconfirmed operation never pollutes confirmed state.
        """
        candidate = list(routes)

        # Lock acquisition is intentionally *not* shielded: a submission
        # cancelled while queued behind another one has not validated or
        # installed anything, so it is cleanly recoverable.
        active_generation = self._generation.generation
        try:
            await self._reload_lock.acquire()
        except anyio.get_cancelled_exc_class():
            return ReloadResult(
                status=ReloadStatus.CANCELLED,
                generation=self._generation.generation,
                requested=active_generation,
                routes=self._generation.routes,
            )

        try:
            # Once the lock is held, validation and the pointer swap run inside
            # a shielded scope: they are synchronous and fast, and shielding
            # them guarantees a cancellation cannot land in between and leave
            # the submission in an unknown state.
            with anyio.CancelScope(shield=True) as scope:
                active = self._generation
                if _routes_equal(active.routes, candidate):
                    return ReloadResult(
                        status=ReloadStatus.UNCHANGED,
                        generation=active.generation,
                        requested=active.generation,
                        routes=active.routes,
                    )

                # A cancellation delivered while queued on the lock is recorded
                # on this scope but deferred by the shield. It means the caller
                # no longer wants the submission, so do not commit anything.
                if scope.cancel_called:
                    return ReloadResult(
                        status=ReloadStatus.CANCELLED,
                        generation=active.generation,
                        requested=active_generation,
                        routes=active.routes,
                    )

                # Build first, install second: an exception here leaves the
                # active generation completely untouched.
                generation = self._build_generation(candidate, raise_on_conflict=True)
                self._install_generation(generation)
        except anyio.get_cancelled_exc_class():
            # The shielded scope redelivers a pending cancellation on exit.
            # State was either untouched (cancel_called branch above) or fully
            # committed, so translate it into a recoverable result.
            return ReloadResult(
                status=ReloadStatus.CANCELLED,
                generation=self._generation.generation,
                requested=active_generation,
                routes=self._generation.routes,
            )
        finally:
            self._reload_lock.release()

        return ReloadResult(
            status=ReloadStatus.REPLACED,
            generation=generation.generation,
            requested=generation.generation,
            routes=generation.routes,
        )

    async def not_found(self, scope: Scope, receive: Receive, send: Send) -> None:
        if scope["type"] == "websocket":
            websocket_close = WebSocketClose()
            await websocket_close(scope, receive, send)
            return

        # If we're running inside a starlette application then raise an
        # exception, so that the configurable exception handler can deal with
        # returning the response. For plain ASGI apps, just return the response.
        if "app" in scope:
            raise HTTPException(status_code=404)
        else:
            response = PlainTextResponse("Not Found", status_code=404)
        await response(scope, receive, send)

    def url_path_for(self, name: str, /, **path_params: Any) -> URLPath:
        return self._generation.url_path_for(name, **path_params)

    async def lifespan(self, scope: Scope, receive: Receive, send: Send) -> None:
        """
        Handle ASGI lifespan messages, which allows us to manage application
        startup and shutdown events.
        """
        started = False
        app: Any = scope.get("app")
        await receive()
        try:
            async with self.lifespan_context(app) as maybe_state:
                if maybe_state is not None:
                    if "state" not in scope:
                        raise RuntimeError('The server does not support "state" in the lifespan scope.')
                    scope["state"].update(maybe_state)
                await send({"type": "lifespan.startup.complete"})
                started = True
                await receive()
        except BaseException:
            exc_text = traceback.format_exc()
            if started:
                await send({"type": "lifespan.shutdown.failed", "message": exc_text})
            else:
                await send({"type": "lifespan.startup.failed", "message": exc_text})
            raise
        else:
            await send({"type": "lifespan.shutdown.complete"})

    async def __call__(self, scope: Scope, receive: Receive, send: Send) -> None:
        """
        The main entry point to the Router class.
        """
        await self.middleware_stack(scope, receive, send)

    async def app(self, scope: Scope, receive: Receive, send: Send) -> None:
        assert scope["type"] in ("http", "websocket", "lifespan")

        if "router" not in scope:
            scope["router"] = self

        if scope["type"] == "lifespan":
            await self.lifespan(scope, receive, send)
            return

        # Pin the generation that was active on entry. Every matching decision,
        # including slash-redirect lookups and 405 handling, uses this same
        # immutable tuple, so a reload happening while the request is in flight
        # (or while its endpoint runs) can never change the table it observes.
        generation = self._generation
        scope["route_generation"] = generation.generation
        routes = generation.routes

        partial = None

        for route in routes:
            # Determine if any route matches the incoming scope,
            # and hand over to the matching route if found.
            match, child_scope = route.matches(scope)
            if match is Match.FULL:
                scope["route"] = route
                scope.update(child_scope)
                await route.handle(scope, receive, send)
                return
            elif match is Match.PARTIAL and partial is None:
                partial = route
                partial_scope = child_scope

        if partial is not None:
            #  Handle partial matches. These are cases where an endpoint is
            # able to handle the request, but is not a preferred option.
            # We use this in particular to deal with "405 Method Not Allowed".
            scope["route"] = partial
            scope.update(partial_scope)
            await partial.handle(scope, receive, send)
            return

        route_path = get_route_path(scope)
        if scope["type"] == "http" and self.redirect_slashes and route_path != "/":
            redirect_scope = dict(scope)
            if route_path.endswith("/"):
                redirect_scope["path"] = redirect_scope["path"].rstrip("/")
            else:
                redirect_scope["path"] = redirect_scope["path"] + "/"

            for route in routes:
                match, child_scope = route.matches(redirect_scope)
                if match is not Match.NONE:
                    redirect_url = URL(scope=redirect_scope)
                    response = RedirectResponse(url=str(redirect_url))
                    await response(scope, receive, send)
                    return

        await self.default(scope, receive, send)

    def __eq__(self, other: Any) -> bool:
        return isinstance(other, Router) and _routes_equal(self._generation.routes, other._generation.routes)

    def mount(self, path: str, app: ASGIApp, name: str | None = None) -> None:  # pragma: no cover
        route = Mount(path, app=app, name=name)
        self.routes.append(route)

    def host(self, host: str, app: ASGIApp, name: str | None = None) -> None:  # pragma: no cover
        route = Host(host, app=app, name=name)
        self.routes.append(route)

    def add_route(
        self,
        path: str,
        endpoint: Callable[[Request], Awaitable[Response] | Response],
        methods: Collection[str] | None = None,
        name: str | None = None,
        include_in_schema: bool = True,
    ) -> None:  # pragma: no cover
        route = Route(
            path,
            endpoint=endpoint,
            methods=methods,
            name=name,
            include_in_schema=include_in_schema,
        )
        self.routes.append(route)

    def add_websocket_route(
        self,
        path: str,
        endpoint: Callable[[WebSocket], Awaitable[None]],
        name: str | None = None,
    ) -> None:  # pragma: no cover
        route = WebSocketRoute(path, endpoint=endpoint, name=name)
        self.routes.append(route)
