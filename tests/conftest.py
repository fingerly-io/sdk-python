"""Shared helpers: httpx transports that answer without a network."""

from __future__ import annotations

import asyncio
import copy
import json
from collections.abc import Coroutine, Iterable
from pathlib import Path
from typing import Any, Callable, Optional, TypeVar, cast

import httpx

SECRET_KEY = "fly_sk_development_test"

T = TypeVar("T")


class Recorder:
    """Answers requests from a queue of responses and records what it saw.

    Attributes:
        requests: Every request the client made, in order.
    """

    def __init__(self, *responses: httpx.Response) -> None:
        self._responses: list[httpx.Response] = list(responses)
        self._handler: Optional[Callable[[httpx.Request], httpx.Response]] = None
        self.requests: list[httpx.Request] = []

    @classmethod
    def of(cls, handler: Callable[[httpx.Request], httpx.Response]) -> Recorder:
        """Builds a recorder that computes each response from the request."""
        recorder = cls()
        recorder._handler = handler
        return recorder

    def __call__(self, request: httpx.Request) -> httpx.Response:
        self.requests.append(request)
        if self._handler is not None:
            return self._handler(request)
        index = min(len(self.requests) - 1, len(self._responses) - 1)
        return _fresh(self._responses[index])

    @property
    def calls(self) -> int:
        """How many requests reached the transport."""
        return len(self.requests)

    @property
    def url(self) -> str:
        """The URL of the first request."""
        return str(self.requests[0].url)

    def transport(self) -> httpx.MockTransport:
        """A synchronous-and-async transport backed by this recorder."""
        return httpx.MockTransport(self)


def _fresh(response: httpx.Response) -> httpx.Response:
    """Rebuilds a response so each request gets its own unconsumed stream.

    httpx binds a stream to the client that reads it, so handing the same
    object to two requests, or to both a sync and an async client, fails.

    The bytes are taken from the stream rather than ``.content``, which would
    apply the response's own content-encoding and leave the clone carrying a
    header that no longer describes it.
    """
    raw = b"".join(cast(Iterable[bytes], response.stream))
    headers = [
        (name, value)
        for name, value in response.headers.multi_items()
        if name.lower() != "content-length"
    ]
    return httpx.Response(response.status_code, content=raw, headers=headers)


def json_response(body: Any, status: int = 200) -> httpx.Response:
    """Builds a JSON response, as the API would send it."""
    return httpx.Response(
        status,
        content=json.dumps(body).encode(),
        headers={"content-type": "application/json"},
    )


def error_response(code: str, status: int, request_id: str = "trace") -> httpx.Response:
    """Builds the API's structured error envelope."""
    return json_response(
        {
            "error": {"code": code, "message": "Synthetic", "status": status},
            "request_id": request_id,
        },
        status,
    )


CONTRACT = Path(__file__).resolve().parent.parent / "contract"
FIXTURES: dict[str, Any] = json.loads((CONTRACT / "fixtures.json").read_text())


def fixture_body(name: str) -> Any:
    """A fresh copy of the body of one server response fixture."""
    row = next(row for row in FIXTURES["responses"] if row["name"] == name)
    return copy.deepcopy(row["body"])


def event_object(**overrides: Any) -> dict[str, Any]:
    """A complete web event object, as the server sends it, with overrides."""
    body: dict[str, Any] = fixture_body("event_web")
    body.update(overrides)
    return body


def event_body(**overrides: Any) -> dict[str, Any]:
    """An event read answer whose event is :func:`event_object` with overrides."""
    return {
        "event": event_object(**overrides),
        "has_document": False,
        "consumed_at": None,
        "document": None,
    }


def run(coroutine: Coroutine[Any, Any, T]) -> T:
    """Runs a coroutine on a fresh event loop.

    Keeps the async tests free of a pytest-asyncio dependency.
    """
    return asyncio.run(coroutine)
