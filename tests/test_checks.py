"""Checks, visitor times and velocity read exactly what the server sends.

The ``event_checks`` fixture and the ``groups`` list come from the vendored
server contract, so a group the server adds fails here until ``Checks`` has a
field for it.
"""

from __future__ import annotations

import copy
import json
from dataclasses import fields
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

import pytest
from conftest import Recorder, event_body, json_response

from fingerly import (
    Check,
    CheckReason,
    CheckResult,
    Checks,
    Confidence,
    Event,
    Fingerly,
    Signal,
    Velocity,
    VelocityWindow,
    VisitorTimes,
)
from fingerly._models import parse_event

CONTRACT = Path(__file__).resolve().parent.parent / "contract"
FIXTURES: dict[str, Any] = json.loads((CONTRACT / "fixtures.json").read_text())
GROUPS: list[str] = FIXTURES["groups"]
EVENT_CHECKS: dict[str, Any] = next(
    row["body"] for row in FIXTURES["responses"] if row["name"] == "event_checks"
)
SECRET_KEY = "fly_sk_development_contract"


def read(body: dict[str, Any]) -> Event:
    """Reads one event body through the client, as a backend would."""
    with Fingerly(
        secret_key=SECRET_KEY, transport=Recorder(json_response(body)).transport()
    ) as client:
        return client.events.get(body["request_id"])


class TestEventChecksFixture:
    def test_reads_every_check(self) -> None:
        checks = read(EVENT_CHECKS).checks

        assert isinstance(checks, Checks)
        assert checks.vpn == Check(result=CheckResult.FOUND, confidence=Confidence.HIGH)
        assert checks.tor == Check(result=CheckResult.NOT_FOUND)
        assert checks.residential_proxy == Check(
            result=CheckResult.NOT_FOUND, partial=True
        )
        assert checks.device_farm == Check(
            result=CheckResult.NOT_CHECKED, reason=CheckReason.NO_HISTORY
        )
        assert checks.browser_tampering == Check(
            result=CheckResult.NOT_CHECKED, reason=CheckReason.NOT_IN_REPORT
        )
        assert checks.developer_tools == Check(
            result=CheckResult.NOT_CHECKED, reason=CheckReason.NOT_SUPPORTED
        )
        assert checks.high_activity == Check(
            result=CheckResult.NOT_CHECKED, reason=CheckReason.LEARNING
        )
        assert checks.others == {}

    def test_groups_the_event_has_no_answer_for_are_none(self) -> None:
        checks = read(EVENT_CHECKS).checks
        assert checks is not None
        answered = set(EVENT_CHECKS["checks"])
        for group in GROUPS:
            if group not in answered:
                assert getattr(checks, group) is None
                assert checks.get(group) is None
        assert [key for key, _ in checks.items()] == [
            group for group in GROUPS if group in answered
        ]

    def test_get_reads_a_group_by_its_constant(self) -> None:
        checks = read(EVENT_CHECKS).checks
        assert checks is not None
        assert checks.get(Signal.VPN) is checks.vpn
        assert checks.get("tor") is checks.tor

    def test_reads_visitor_times(self) -> None:
        visitor = read(EVENT_CHECKS).visitor
        assert visitor == VisitorTimes(
            first_seen_at=datetime(2026, 9, 15, 8, 30, 0, 123000, tzinfo=timezone.utc),
            last_seen_at=datetime(2026, 9, 17, 11, 0, 0, tzinfo=timezone.utc),
        )

    def test_reads_every_velocity_window(self) -> None:
        velocity = read(EVENT_CHECKS).velocity
        assert velocity == Velocity(
            events=VelocityWindow(minutes_5=1, hours_1=3, hours_24=12),
            ip_events=VelocityWindow(minutes_5=2, hours_1=7, hours_24=40),
            distinct_networks=VelocityWindow(minutes_5=1, hours_1=2, hours_24=3),
            distinct_countries=VelocityWindow(minutes_5=1, hours_1=1, hours_24=2),
        )

    def test_reads_velocity_without_the_distinct_windows(self) -> None:
        body = copy.deepcopy(EVENT_CHECKS)
        del body["velocity"]["distinct_networks"]
        del body["velocity"]["distinct_countries"]
        velocity = read(body).velocity
        assert velocity is not None
        assert velocity.distinct_networks is None
        assert velocity.distinct_countries is None
        assert velocity.events == VelocityWindow(minutes_5=1, hours_1=3, hours_24=12)
        assert velocity.ip_events == VelocityWindow(minutes_5=2, hours_1=7, hours_24=40)

    def test_reads_one_trigger_per_signal_with_its_group(self) -> None:
        triggers = read(EVENT_CHECKS).triggers
        assert [(t.signal, t.group, t.weight, t.confidence) for t in triggers] == [
            (Signal.VPN_PUBLIC, Signal.VPN, 20, Confidence.HIGH),
            (Signal.VPN_MOBILE, Signal.VPN, 10, Confidence.MEDIUM),
        ]


class TestGroupFields:
    def test_fields_are_the_server_groups(self) -> None:
        names = [item.name for item in fields(Checks) if item.name != "others"]
        assert len(names) == len(set(names))
        assert set(names) == set(GROUPS)

    def test_fields_keep_catalogue_order(self) -> None:
        names = [item.name for item in fields(Checks) if item.name != "others"]
        assert names == GROUPS

    def test_every_group_is_a_signal(self) -> None:
        values = {member.value for member in Signal}
        assert set(GROUPS) <= values


class TestOpenValues:
    def test_an_unknown_group_and_reason_survive(self) -> None:
        body = copy.deepcopy(EVENT_CHECKS)
        body["checks"]["a_future_group"] = {
            "result": "not_checked",
            "reason": "a_future_reason",
        }
        body["checks"]["vpn"] = {"result": "not_checked", "reason": "another_reason"}

        checks = read(body).checks

        assert checks is not None
        future = Check(result=CheckResult.NOT_CHECKED, reason="a_future_reason")
        assert checks.others == {"a_future_group": future}
        assert checks.get("a_future_group") == future
        assert ("a_future_group", future) in checks.items()
        assert checks.vpn is not None
        assert checks.vpn.reason == "another_reason"
        assert type(checks.vpn.reason) is str

    def test_an_unknown_result_survives(self) -> None:
        body = event_body(checks={"vpn": {"result": "a_future_result"}})
        checks = parse_event(body).checks
        assert checks is not None
        assert checks.vpn == Check(result="a_future_result")


class TestAbsentAndUnreadable:
    def test_an_event_without_them_reads_none(self) -> None:
        event = parse_event(event_body())
        assert event.checks is None
        assert event.visitor is None
        assert event.velocity is None
        assert event.triggers == []

    def test_a_trigger_without_a_group_reads_none(self) -> None:
        body = event_body(triggers=[{"signal": "tor", "weight": 30}])
        assert parse_event(body).triggers[0].group is None

    def test_a_new_visitor_has_no_last_seen(self) -> None:
        body = event_body(visitor={"first_seen_at": "2026-09-17T12:00:00.000Z"})
        visitor = parse_event(body).visitor
        assert visitor is not None
        assert visitor.last_seen_at is None

    @pytest.mark.parametrize(
        "visitor",
        [{}, {"first_seen_at": "yesterday"}, {"first_seen_at": 5}, "2026"],
    )
    def test_unreadable_visitor_times_read_none(self, visitor: Any) -> None:
        assert parse_event(event_body(visitor=visitor)).visitor is None

    def test_one_velocity_window_may_be_absent(self) -> None:
        body = event_body(
            velocity={"ip_events": {"minutes_5": 1, "hours_1": 2, "hours_24": 3}}
        )
        velocity = parse_event(body).velocity
        assert velocity == Velocity(
            ip_events=VelocityWindow(minutes_5=1, hours_1=2, hours_24=3)
        )

    def test_an_entry_without_a_result_is_left_out(self) -> None:
        body = event_body(
            checks={"vpn": {"confidence": "high"}, "tor": "found", "bot": None}
        )
        checks = parse_event(body).checks
        assert checks == Checks()

    def test_checks_that_are_not_an_object_read_none(self) -> None:
        assert parse_event(event_body(checks=["vpn"])).checks is None
