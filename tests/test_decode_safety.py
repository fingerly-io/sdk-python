"""An API body of any shape surfaces as FingerlyError, never as another exception.

Found by reading events from a hostile API: a list value of the wrong type
escaped as ``AttributeError`` into the request handler, and a wrong-typed
field was handed over under a type it lied about. The event object sends
every key, so a missing key or a value of the wrong type is an unreadable
answer, never a fabricated value.
"""

from __future__ import annotations

from typing import Any

import pytest
from conftest import (
    SECRET_KEY,
    Recorder,
    event_body,
    event_object,
    json_response,
    run,
)

from fingerly import AsyncFingerly, Fingerly, FingerlyError, parse_webhook
from fingerly._models import parse_document


def client_answering(body: Any) -> Fingerly:
    return Fingerly(
        secret_key=SECRET_KEY, transport=Recorder(json_response(body)).transport()
    )


def nested(path: str, value: Any) -> dict[str, Any]:
    """An event read whose event has ``value`` at the dotted ``path``."""
    answer = event_body()
    target = answer["event"]
    *parents, last = path.split(".")
    for name in parents:
        target = target[name]
    target[last] = value
    return answer


def missing(path: str) -> dict[str, Any]:
    """An event read whose event lacks the key at the dotted ``path``."""
    answer = event_body()
    target = answer["event"]
    *parents, last = path.split(".")
    for name in parents:
        target = target[name]
    del target[last]
    return answer


@pytest.mark.parametrize(
    "body",
    [
        [],
        "event",
        {"event": None, "has_document": False, "consumed_at": None, "document": None},
        {"event": event_object()},
        {**event_body(), "has_document": "no"},
        {**event_body(), "consumed_at": 5},
        {**event_body(), "document": "x"},
        nested("occurred_at", "2026-13-45T00:00:00Z"),
        nested("visitor", "visitor"),
        nested("visitor.id", 5),
        nested("visitor.identifiable", None),
        nested("visitor.confidence", "96"),
        nested("visitor.first_seen_at", "yesterday"),
        nested("visitor.ai", {"id": 3}),
        nested("risk", {"score": "high", "level": "high", "threshold": 40}),
        nested("risk.score", True),
        nested("signals", ["tor"]),
        nested("signals.tor.fired", "tor"),
        nested("device.platform", None),
        nested("device.agent", {"name": None, "version": None}),
        nested("sdk", None),
        nested("network.asn", {"number": "AS64502", "name": None}),
        nested("velocity.minutes_5", None),
        nested("velocity.hours_1.events", 1.5),
        nested("tag", 5),
        nested("page", {"host": "shop.example.com"}),
        missing("tag"),
        missing("state_reason"),
        missing("visitor.ai"),
        missing("risk.threshold"),
        missing("network.anonymity"),
        missing("velocity.hours_24.distinct_countries"),
    ],
)
def test_an_event_read_raises_only_fingerly_error(body: Any) -> None:
    with pytest.raises(FingerlyError):
        client_answering(body).events.get("req")


@pytest.mark.parametrize(
    "body",
    [
        {"rows": {"a": 1}, "page": 1, "page_size": 10},
        {"rows": "abc", "page": 1, "page_size": 10},
        {"rows": [1, 2], "page": 1, "page_size": 10},
        {"rows": [{"request_id": "r"}], "page": 1, "page_size": 10},
        {"rows": [], "page": None, "page_size": 10},
        {"rows": [], "page": 1, "page_size": "10"},
        {"rows": [], "page": 1},
    ],
)
def test_a_listing_raises_only_fingerly_error(body: Any) -> None:
    with pytest.raises(FingerlyError):
        client_answering(body).events.list()


def test_verify_raises_only_fingerly_error() -> None:
    client = AsyncFingerly(
        secret_key=SECRET_KEY,
        transport=Recorder(json_response(nested("visitor", "x"))).transport(),
    )
    with pytest.raises(FingerlyError):
        run(client.events.verify("req", consume=False))


@pytest.mark.parametrize(
    "payload",
    [
        b"not json",
        b"[1, 2]",
        "[" * 100_000,
        b"\xff\xfe",
        {"id": "e", "type": "identification.completed"},
        {
            "id": "e",
            "type": "identification.completed",
            "version": 1,
            "organization_id": "o",
            "environment": "live",
            "created_at": "2026-09-17T12:00:00Z",
            "data": {"request_id": "r"},
        },
        {
            "id": "e",
            "type": "identification.refused",
            "version": 1,
            "organization_id": "o",
            "environment": "live",
            "created_at": "2026-09-17T12:00:00Z",
            "data": {"request_id": "r", "reason": "no_credit"},
        },
        {
            "id": "e",
            "type": "billing.status_changed",
            "version": "1",
            "organization_id": "o",
            "environment": "live",
            "created_at": "2026-09-17T12:00:00Z",
            "data": {},
        },
    ],
)
def test_parse_webhook_raises_only_fingerly_error(payload: Any) -> None:
    with pytest.raises(FingerlyError):
        parse_webhook(payload)


def test_an_unreadable_document_raises_only_fingerly_error() -> None:
    with pytest.raises(FingerlyError):
        parse_document({"request_id": "r", "occurred_at": "2026-02-30T00:00:00Z"})
    document = parse_document(
        {"schema": None, "request_id": "r", "occurred_at": "2026-02-03T00:00:00Z"}
    )
    assert document.schema == 1
