"""Reading ``EventObject.signals``: one field per group, open to new groups."""

from __future__ import annotations

from dataclasses import fields
from typing import Any

import pytest
from conftest import event_object

from fingerly import (
    CheckReason,
    CheckResult,
    Confidence,
    EventFiredSignal,
    EventSignalGroup,
    EventSignals,
    FingerlyError,
    Signal,
)
from fingerly._models import _GROUPS, parse_event


def entry(**overrides: Any) -> dict[str, Any]:
    """A group entry as the server sends it, with overrides."""
    body: dict[str, Any] = {
        "result": "not_found",
        "confidence": None,
        "partial": False,
        "reason": None,
        "fired": [],
    }
    body.update(overrides)
    return body


def with_group(name: str, value: Any) -> dict[str, Any]:
    """A web event whose signals carry ``value`` under ``name``."""
    event = event_object()
    event["signals"][name] = value
    return event


class TestGroupFields:
    def test_fields_are_every_signal_group_in_catalogue_order(self) -> None:
        names = [item.name for item in fields(EventSignals) if item.name != "others"]
        assert names == list(_GROUPS)
        assert len(names) == 36

    def test_every_group_is_a_signal(self) -> None:
        values = {member.value for member in Signal}
        assert set(_GROUPS) <= values

    def test_the_instrumentation_group_has_its_neutral_name(self) -> None:
        assert "instrumentation_detected" in _GROUPS
        assert Signal.INSTRUMENTATION_DETECTED.value == "instrumentation_detected"
        assert Signal.INSTRUMENTATION.value == "instrumentation"


class TestReading:
    def test_get_reads_a_group_by_its_constant(self) -> None:
        event = parse_event(event_object())
        assert event.signals is not None
        assert event.signals.get(Signal.VPN) is event.signals.vpn
        assert event.signals.get("a_group_nobody_sent") is None

    def test_a_found_group_carries_its_fired_signals(self) -> None:
        event = parse_event(
            with_group(
                "vpn",
                entry(
                    result="found",
                    confidence="medium",
                    fired=[
                        {"signal": "vpn_public", "weight": 10, "confidence": "medium"},
                        {"signal": "vpn_mobile", "weight": 6, "confidence": None},
                    ],
                ),
            )
        )
        assert event.signals is not None
        assert event.signals.vpn == EventSignalGroup(
            result=CheckResult.FOUND,
            confidence=Confidence.MEDIUM,
            partial=False,
            reason=None,
            fired=(
                EventFiredSignal(
                    signal=Signal.VPN_PUBLIC, weight=10, confidence=Confidence.MEDIUM
                ),
                EventFiredSignal(signal=Signal.VPN_MOBILE, weight=6, confidence=None),
            ),
        )
        assert ("vpn", event.signals.vpn) in event.signals.found()

    def test_a_partial_group(self) -> None:
        event = parse_event(with_group("bot", entry(partial=True)))
        assert event.signals is not None
        assert event.signals.bot is not None
        assert event.signals.bot.partial is True
        assert event.signals.bot.result == CheckResult.NOT_FOUND

    def test_a_null_group_is_none_and_left_out_of_items(self) -> None:
        event = parse_event(with_group("vpn", None))
        assert event.signals is not None
        assert event.signals.vpn is None
        assert "vpn" not in dict(event.signals.items())

    def test_unscored_signals_are_none(self) -> None:
        event = parse_event(event_object(signals=None, risk=None))
        assert event.signals is None


class TestOpenValues:
    def test_an_unknown_group_and_reason_survive(self) -> None:
        event = parse_event(
            with_group(
                "a_future_group",
                entry(result="not_checked", reason="a_future_reason"),
            )
        )
        assert event.signals is not None
        group = event.signals.get("a_future_group")
        assert group is not None
        assert group.reason == "a_future_reason"
        assert group.reason not in set(CheckReason)
        assert event.signals.others == {"a_future_group": group}
        assert event.signals.items()[-1] == ("a_future_group", group)

    def test_an_unknown_null_group_is_kept_as_none(self) -> None:
        event = parse_event(with_group("a_future_group", None))
        assert event.signals is not None
        assert "a_future_group" in event.signals.others
        assert event.signals.get("a_future_group") is None

    def test_an_unknown_result_and_signal_survive(self) -> None:
        event = parse_event(
            with_group(
                "tor",
                entry(
                    result="a_future_result",
                    fired=[
                        {"signal": "a_future_signal", "weight": 1, "confidence": None}
                    ],
                ),
            )
        )
        assert event.signals is not None
        assert event.signals.tor is not None
        assert event.signals.tor.result == "a_future_result"
        assert event.signals.tor.fired[0].signal == "a_future_signal"
        assert type(event.signals.tor.fired[0].signal) is str


class TestRequiredKeys:
    def test_a_missing_known_group_is_unreadable(self) -> None:
        event = event_object()
        del event["signals"]["vpn"]
        with pytest.raises(FingerlyError, match="vpn"):
            parse_event(event)

    @pytest.mark.parametrize(
        "key", ["result", "confidence", "partial", "reason", "fired"]
    )
    def test_a_missing_entry_key_is_unreadable(self, key: str) -> None:
        value = entry()
        del value[key]
        with pytest.raises(FingerlyError):
            parse_event(with_group("vpn", value))

    @pytest.mark.parametrize(
        "value",
        [
            "found",
            [],
            entry(result=None),
            entry(partial=None),
            entry(fired=None),
            entry(fired=[{"signal": "vpn_public", "weight": "9", "confidence": None}]),
            entry(fired=[{"signal": "vpn_public", "weight": True, "confidence": None}]),
            entry(fired=[{"signal": "vpn_public", "weight": 9}]),
            entry(fired=["vpn_public"]),
        ],
    )
    def test_a_wrong_typed_entry_is_unreadable(self, value: Any) -> None:
        with pytest.raises(FingerlyError):
            parse_event(with_group("vpn", value))
