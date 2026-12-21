"""Server-owned fixtures: the SDK must read exactly what the API sends.

The vendored snapshot keeps these tests independent of sibling repositories.
Refresh it with ``python scripts/sync_contract.py``. Every fixture in
``fixtures.json`` is read by at least one test here; a fixture of a shape this
file does not know fails :class:`TestEveryFixtureIsRead`.
"""

from __future__ import annotations

import copy
import json
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

import pytest
from conftest import Recorder, json_response
from jsonschema import Draft202012Validator
from referencing import Registry, Resource
from referencing.jsonschema import DRAFT202012

from fingerly import (
    AIAgentId,
    AIProvider,
    AIPurpose,
    AIRuntime,
    AIVerificationMethod,
    AIVerificationResult,
    Anonymity,
    Attestation,
    CheckReason,
    CheckResult,
    Confidence,
    DeviceKind,
    Environment,
    EventAI,
    EventAIVerification,
    EventDocument,
    EventObject,
    EventRead,
    EventState,
    Fingerly,
    FingerlyAPIError,
    OperatingSystem,
    Platform,
    RateLimitScope,
    Refusal,
    RefusalReason,
    SdkPlatform,
    Signal,
    StateReason,
    SuspectLevel,
    VisitorKind,
    WebhookEventType,
    parse_webhook,
    verify_webhook,
)
from fingerly._models import _GROUPS, parse_event

CONTRACT = Path(__file__).resolve().parent.parent / "contract"
SPEC: dict[str, Any] = json.loads((CONTRACT / "openapi.json").read_text())
FIXTURES: dict[str, Any] = json.loads((CONTRACT / "fixtures.json").read_text())
SCHEMAS: dict[str, Any] = SPEC["components"]["schemas"]
SECRET_KEY = "fly_sk_development_contract"


def _null_groups_allowed(spec: dict[str, Any]) -> dict[str, Any]:
    """The document with each signal group entry allowed to be ``null``.

    The server sends ``null`` for a group the event did not record, and this
    SDK reads it as None, but the published document writes each group as a
    plain reference to the entry schema, so a validator would refuse it.
    """
    spec = copy.deepcopy(spec)
    signals = spec["components"]["schemas"]["EventSignals"]
    signals["properties"] = {
        name: {"anyOf": [entry, {"type": "null"}]}
        for name, entry in signals["properties"].items()
    }
    return spec


# The OpenAPI document declares no $schema, so name the dialect explicitly.
_REGISTRY = Registry().with_resource(
    "fingerly",
    Resource.from_contents(
        _null_groups_allowed(SPEC), default_specification=DRAFT202012
    ),
)


def validator_for(schema: str) -> Draft202012Validator:
    """Compiles a validator for one named schema in the vendored OpenAPI."""
    return Draft202012Validator(
        {"$ref": f"fingerly#/components/schemas/{schema}"}, registry=_REGISTRY
    )


def responses(*schemas: str) -> list[dict[str, Any]]:
    """Selects the fixtures whose body matches one of the given schemas."""
    return [row for row in FIXTURES["responses"] if row["schema"] in schemas]


def ids(rows: list[dict[str, Any]]) -> list[str]:
    return [row["name"] for row in rows]


def response(name: str) -> dict[str, Any]:
    """The response fixture with the given name."""
    return next(row for row in FIXTURES["responses"] if row["name"] == name)


def body(name: str) -> Any:
    """A fresh copy of one fixture's body."""
    return copy.deepcopy(response(name)["body"])


def read(answer: Any) -> EventRead:
    """Reads one event read answer through the client."""
    with Fingerly(
        secret_key=SECRET_KEY,
        transport=Recorder(json_response(answer)).transport(),
    ) as fingerly:
        return fingerly.events.get("id")


def read_event(event: Any) -> EventObject:
    """Reads one event object through the client, wrapped as an event read."""
    answer = {
        "event": event,
        "has_document": False,
        "consumed_at": None,
        "document": None,
    }
    return read(answer).event


def assert_matches(event: EventObject, wire: dict[str, Any]) -> None:
    """Every key of the wire object is on the typed event, with its value."""
    assert event.raw == wire
    assert event.request_id == wire["request_id"]
    assert event.project_id == wire["project_id"]
    assert event.occurred_at.tzinfo is not None
    assert event.environment == wire["environment"]
    assert event.origin == wire["origin"]
    assert event.tag == wire["tag"]
    assert event.state == wire["state"]
    assert event.state_reason == wire["state_reason"]
    if wire["page"] is None:
        assert event.page is None
    else:
        assert event.page is not None
        assert (event.page.host, event.page.path) == (
            wire["page"]["host"],
            wire["page"]["path"],
        )
    visitor = wire["visitor"]
    assert event.visitor.id == visitor["id"]
    assert event.visitor.kind == visitor["kind"]
    assert event.visitor.identifiable is visitor["identifiable"]
    assert event.visitor.is_new is visitor["is_new"]
    assert event.visitor.confidence == visitor["confidence"]
    assert (event.visitor.first_seen_at is None) == (visitor["first_seen_at"] is None)
    assert (event.visitor.last_seen_at is None) == (visitor["last_seen_at"] is None)
    assert (event.visitor.ai is None) == (visitor["ai"] is None)
    if wire["risk"] is None:
        assert event.risk is None
    else:
        assert event.risk is not None
        assert (event.risk.score, event.risk.level, event.risk.threshold) == (
            wire["risk"]["score"],
            wire["risk"]["level"],
            wire["risk"]["threshold"],
        )
    if wire["signals"] is None:
        assert event.signals is None
    else:
        assert event.signals is not None
        for name, entry in wire["signals"].items():
            group = event.signals.get(name)
            if entry is None:
                assert group is None
                continue
            assert group is not None
            assert group.result == entry["result"]
            assert group.confidence == entry["confidence"]
            assert group.partial is entry["partial"]
            assert group.reason == entry["reason"]
            assert [
                (fired.signal, fired.weight, fired.confidence) for fired in group.fired
            ] == [
                (fired["signal"], fired["weight"], fired["confidence"])
                for fired in entry["fired"]
            ]
    device = wire["device"]
    assert (event.device.platform, event.device.kind, event.device.os) == (
        device["platform"],
        device["kind"],
        device["os"],
    )
    if device["agent"] is None:
        assert event.device.agent is None
    else:
        assert event.device.agent is not None
        assert event.device.agent.name == device["agent"]["name"]
        assert event.device.agent.version == device["agent"]["version"]
    sdk = wire["sdk"]
    assert (event.sdk.platform, event.sdk.version, event.sdk.key_id) == (
        sdk["platform"],
        sdk["version"],
        sdk["key_id"],
    )
    network = wire["network"]
    if network is None:
        assert event.network is None
    else:
        assert event.network is not None
        assert event.network.ip_network == network["ip_network"]
        assert event.network.anonymity == network["anonymity"]
        if network["asn"] is None:
            assert event.network.asn is None
        else:
            assert event.network.asn is not None
            assert event.network.asn.number == network["asn"]["number"]
            assert event.network.asn.name == network["asn"]["name"]
        if network["location"] is None:
            assert event.network.location is None
        else:
            assert event.network.location is not None
            assert (
                event.network.location.country_code
                == (network["location"]["country_code"])
            )
    velocity = wire["velocity"]
    if velocity is None:
        assert event.velocity is None
    else:
        assert event.velocity is not None
        for window in ("minutes_5", "hours_1", "hours_24"):
            counts = getattr(event.velocity, window)
            for count in (
                "events",
                "ip_events",
                "distinct_networks",
                "distinct_countries",
            ):
                assert getattr(counts, count) == velocity[window][count]


#: The schemas the published document has no component for; each is checked
#: by its own test instead.
_UNPUBLISHED = {"WebhookEnvelope", "IdentifyLegacyFlat"}


class TestEveryFixtureIsRead:
    def test_every_fixture_schema_has_a_reader_here(self) -> None:
        read_here = {
            "EventObject",
            "EventReadOut",
            "EventListOut",
            "WebhookEnvelope",
            "IdentifyBackendOut",
            "IdentifyOut",
            "IdentifyLegacyFlat",
            "AgentSightingsOut",
            "ErrorResponse",
        }
        assert {row["schema"] for row in FIXTURES["responses"]} <= read_here

    def test_the_fixture_file_is_the_grouped_schema(self) -> None:
        assert FIXTURES["schema"] == 2

    def test_the_groups_are_the_signals_fields_in_catalogue_order(self) -> None:
        assert list(_GROUPS) == FIXTURES["groups"]
        assert set(SCHEMAS["EventSignals"]["required"]) == set(_GROUPS)
        for group in _GROUPS:
            assert group in {member.value for member in Signal}


class TestResponseFixtures:
    @pytest.mark.parametrize(
        "fixture", FIXTURES["responses"], ids=ids(FIXTURES["responses"])
    )
    def test_fixture_matches_the_published_schema(
        self, fixture: dict[str, Any]
    ) -> None:
        if fixture["schema"] in _UNPUBLISHED:
            pytest.skip("checked by its own test below")
        if fixture["name"] == "forward_compat":
            pytest.skip("carries values outside the documented sets on purpose")
        errors = list(validator_for(fixture["schema"]).iter_errors(fixture["body"]))
        assert not errors, [error.message for error in errors]

    @pytest.mark.parametrize(
        "fixture", responses("EventObject"), ids=ids(responses("EventObject"))
    )
    def test_reads_every_event_object(self, fixture: dict[str, Any]) -> None:
        event = read_event(fixture["body"])
        assert_matches(event, fixture["body"])

    @pytest.mark.parametrize(
        "fixture", responses("EventReadOut"), ids=ids(responses("EventReadOut"))
    )
    def test_reads_every_event_read(self, fixture: dict[str, Any]) -> None:
        answer = fixture["body"]
        result = read(answer)

        assert_matches(result.event, answer["event"])
        assert result.has_document is answer["has_document"]
        assert result.consumed_at == answer["consumed_at"]
        assert result.document == answer["document"]
        assert result.raw == answer

    @pytest.mark.parametrize(
        "fixture", responses("EventListOut"), ids=ids(responses("EventListOut"))
    )
    def test_reads_every_event_list(self, fixture: dict[str, Any]) -> None:
        answer = fixture["body"]
        with Fingerly(
            secret_key=SECRET_KEY,
            transport=Recorder(json_response(answer)).transport(),
        ) as fingerly:
            page = fingerly.events.list()

        assert (page.page, page.page_size) == (answer["page"], answer["page_size"])
        assert len(page.rows) == len(answer["rows"])
        for event, wire in zip(page.rows, answer["rows"]):
            assert_matches(event, wire)

    @pytest.mark.parametrize(
        "fixture",
        responses("IdentifyBackendOut"),
        ids=ids(responses("IdentifyBackendOut")),
    )
    def test_the_backend_identify_answer_carries_the_event_object(
        self, fixture: dict[str, Any]
    ) -> None:
        answer = fixture["body"]
        if answer["event"] is None:
            assert answer["duplicate"] is True
            return
        assert_matches(parse_event(answer["event"]), answer["event"])

    @pytest.mark.parametrize(
        "fixture", responses("IdentifyOut"), ids=ids(responses("IdentifyOut"))
    )
    def test_the_client_identify_answer_uses_the_event_names(
        self, fixture: dict[str, Any]
    ) -> None:
        # The client contract is read by the browser and app SDKs, not here;
        # its keys are the event object's names, so check they line up.
        answer = fixture["body"]
        visitor = answer["visitor"]
        assert set(visitor) <= set(SCHEMAS["EventVisitor"]["properties"])
        assert (visitor["id"] is None) is (visitor["identifiable"] is False)
        if answer["risk"] is not None:
            assert set(answer["risk"]) <= set(SCHEMAS["EventRisk"]["properties"])
            assert answer["risk"]["level"] in set(SuspectLevel)

    def test_the_legacy_flat_answer_is_only_for_the_app_sdks(self) -> None:
        # Read by the browser and app SDKs' fallback; this SDK never reads an
        # identify answer, so only check it is the flat shape they key on.
        answer = body("identify_legacy_flat")
        assert response("identify_legacy_flat")["schema"] == "IdentifyLegacyFlat"
        assert isinstance(answer["visitor_id"], str)
        assert "event" not in answer

    @pytest.mark.parametrize(
        "fixture", responses("ErrorResponse"), ids=ids(responses("ErrorResponse"))
    )
    def test_maps_every_error_shape(self, fixture: dict[str, Any]) -> None:
        recorder = Recorder(json_response(fixture["body"], fixture["status"]))
        with (
            Fingerly(secret_key=SECRET_KEY, transport=recorder.transport()) as fingerly,
            pytest.raises(FingerlyAPIError) as caught,
        ):
            fingerly.events.get("id")

        assert caught.value.status == fixture["status"]
        assert caught.value.code == fixture["body"]["error"]["code"]
        assert caught.value.request_id == fixture["body"].get("request_id")


class TestGoldenEvents:
    def test_an_unscored_event_has_no_risk_and_no_signals(self) -> None:
        event = read_event(body("event_unscored"))
        assert event.risk is None
        assert event.signals is None

    def test_an_unavailable_event_names_why(self) -> None:
        event = read_event(body("event_unavailable"))
        assert event.state == EventState.UNAVAILABLE
        assert event.state_reason == StateReason.IP_DATABASE_NOT_LOADED
        assert event.network is not None
        assert event.network.anonymity is None
        assert event.network.asn is None

    def test_an_ordinary_address_has_anonymity_none(self) -> None:
        event = read_event(body("event_web"))
        assert event.state_reason is None
        assert event.network is not None
        assert event.network.anonymity == Anonymity.NONE

    def test_an_unidentifiable_event_names_no_visitor(self) -> None:
        event = read_event(body("event_unidentifiable"))
        assert event.visitor.identifiable is False
        assert event.visitor.id is None
        assert event.visitor.confidence == 0
        assert event.visitor.first_seen_at is None

    def test_a_new_visitor_has_no_last_seen(self) -> None:
        event = read_event(body("event_ios"))
        assert event.visitor.is_new is True
        assert event.visitor.last_seen_at is None
        assert event.visitor.first_seen_at == datetime(
            2026, 9, 2, 18, 7, 51, 204000, tzinfo=timezone.utc
        )
        assert event.device.platform == Platform.IOS
        assert event.device.os == OperatingSystem.IOS
        assert event.device.kind == DeviceKind.MOBILE
        assert event.device.agent is not None
        assert event.device.agent.version is None

    def test_groups_the_event_did_not_record_are_none(self) -> None:
        wire = body("event_outside_platform")
        event = read_event(wire)
        assert event.signals is not None
        missing = [name for name, entry in wire["signals"].items() if entry is None]
        assert missing
        for name in missing:
            assert event.signals.get(name) is None
            assert getattr(event.signals, name) is None
        assert {name for name, _ in event.signals.items()} == {
            name for name, entry in wire["signals"].items() if entry is not None
        }

    def test_an_event_before_checks_has_every_group_none(self) -> None:
        event = read_event(body("event_before_checks"))
        assert event.signals is not None
        assert event.signals.items() == []
        assert event.velocity is None

    def test_an_event_before_the_threshold_has_none(self) -> None:
        event = read_event(body("event_before_threshold"))
        assert event.risk is not None
        assert event.risk.threshold is None

    def test_found_groups_carry_their_fired_signals(self) -> None:
        event = read_event(body("event_android"))
        assert event.signals is not None
        found = dict(event.signals.found())
        assert set(found) == {
            Signal.TOR,
            Signal.INSTRUMENTATION_DETECTED,
            Signal.VPN,
        }
        vpn = found[Signal.VPN]
        assert vpn.result == CheckResult.FOUND
        assert vpn.confidence == Confidence.MEDIUM
        assert [fired.signal for fired in vpn.fired] == [
            Signal.VPN_PUBLIC,
            Signal.VPN_MOBILE,
        ]
        assert event.risk is not None
        assert event.risk.score == sum(
            fired.weight for group in found.values() for fired in group.fired
        )
        assert event.sdk.platform == SdkPlatform.REACT_NATIVE_ANDROID

    def test_stored_old_names_read_as_the_instrumentation_group(self) -> None:
        event = read_event(body("event_stored_old_names"))
        assert event.signals is not None
        group = event.signals.instrumentation_detected
        assert group is not None
        assert [fired.signal for fired in group.fired] == [Signal.INSTRUMENTATION]

    def test_a_group_not_checked_says_why(self) -> None:
        event = read_event(body("event_web"))
        assert event.signals is not None
        group = event.signals.rooted_device
        assert group is not None
        assert group.result == CheckResult.NOT_CHECKED
        assert group.reason == CheckReason.NOT_SUPPORTED
        assert group.fired == ()

    def test_a_request_without_an_address_has_no_network_counts(self) -> None:
        event = read_event(body("event_no_address"))
        assert event.network is None
        assert event.velocity is not None
        assert event.velocity.minutes_5.events == 3
        assert event.velocity.minutes_5.ip_events is None

    def test_a_report_without_a_page_has_none(self) -> None:
        event = read_event(body("event_no_page"))
        assert event.page is None
        assert event.environment == Environment.PRODUCTION


class TestForwardCompatibility:
    def test_an_extra_key_is_kept_in_raw(self) -> None:
        event = read_event(body("forward_compat"))
        assert event.raw["future_key"] == {"added": "later"}
        assert event.future_key == {"added": "later"}

    def test_an_extra_group_is_kept_in_others(self) -> None:
        wire = body("forward_compat")
        event = read_event(wire)
        assert event.signals is not None
        extra = [name for name in wire["signals"] if name not in _GROUPS]
        assert extra == ["future_group"]
        group = event.signals.get("future_group")
        assert group is not None
        assert group.result == wire["signals"]["future_group"]["result"]
        assert "future_group" in event.signals.others
        assert ("future_group", group) in event.signals.items()

    def test_an_extra_enum_value_is_kept_as_a_string(self) -> None:
        event = read_event(body("forward_compat"))
        assert event.visitor.kind == "future_kind"
        assert type(event.visitor.kind) is str
        assert event.visitor.kind not in set(VisitorKind)


class TestAIAgent:
    def test_reads_the_ai_agent(self) -> None:
        event = read_event(body("event_unidentifiable"))

        assert event.visitor.kind == VisitorKind.AI_BOT
        assert event.visitor.ai == EventAI(
            id=AIAgentId.CHATGPT_USER,
            name="ChatGPT-User",
            provider=AIProvider.OPENAI,
            provider_name="OpenAI",
            purpose=AIPurpose.USER_FETCH,
            runtime=AIRuntime.PROVIDER_CLOUD,
            declared=True,
            verification=EventAIVerification(
                method=AIVerificationMethod.IP_LIST,
                result=AIVerificationResult.PASS,
            ),
        )

    def test_ai_is_none_on_an_event_that_is_not_an_agent(self) -> None:
        event = read_event(body("event_web"))
        assert event.visitor.kind != VisitorKind.AI_BOT
        assert event.visitor.ai is None

    def test_reads_an_undeclared_agent_without_identifiers(self) -> None:
        wire = body("event_unidentifiable")
        wire["visitor"]["ai"].update(
            id=None, provider=None, declared=False, runtime="user_device"
        )
        validator_for("EventObject").validate(wire)
        event = read_event(wire)

        assert event.visitor.ai is not None
        assert event.visitor.ai.id is None
        assert event.visitor.ai.provider is None
        assert event.visitor.ai.name == "ChatGPT-User"
        assert event.visitor.ai.declared is False
        assert event.visitor.ai.runtime == AIRuntime.USER_DEVICE

    def test_values_a_newer_server_adds_still_parse(self) -> None:
        wire = body("event_unidentifiable")
        wire["visitor"]["ai"].update(
            id="a-future-agent",
            provider="a-future-provider",
            purpose="a_future_purpose",
            runtime="a_future_runtime",
            verification={"method": "a_future_method", "result": "a_future_result"},
        )
        event = read_event(wire)

        assert event.visitor.ai is not None
        assert event.visitor.ai.id == "a-future-agent"
        assert event.visitor.ai.provider == "a-future-provider"
        assert event.visitor.ai.verification == EventAIVerification(
            method="a_future_method", result="a_future_result"
        )


def _enum_of(schema: str, prop: str) -> list[Any]:
    """A property's documented values, without the null of a nullable one."""
    values = SCHEMAS[schema]["properties"][prop]["enum"]
    return [value for value in values if value is not None]


class TestNamedValuesMatchTheContract:
    """The constants are exactly the closed sets the public document declares."""

    @pytest.mark.parametrize(
        ("schema", "prop", "enum"),
        [
            ("AIAgentOut", "id", AIAgentId),
            ("AIAgentOut", "provider", AIProvider),
            ("EventAI", "id", AIAgentId),
            ("EventAI", "provider", AIProvider),
            ("EventAI", "purpose", AIPurpose),
            ("EventAI", "runtime", AIRuntime),
            ("EventAIVerification", "method", AIVerificationMethod),
            ("EventAIVerification", "result", AIVerificationResult),
            ("EventObject", "environment", Environment),
            ("EventObject", "state_reason", StateReason),
            ("EventRisk", "level", SuspectLevel),
            ("EventSignalGroup", "result", CheckResult),
            ("EventSignalGroup", "confidence", Confidence),
            ("EventSignalGroup", "reason", CheckReason),
            ("EventFiredSignal", "confidence", Confidence),
            ("EventDevice", "platform", Platform),
            ("EventDevice", "kind", DeviceKind),
            ("EventDevice", "os", OperatingSystem),
            ("EventSDK", "platform", SdkPlatform),
            ("EventNetwork", "anonymity", Anonymity),
        ],
        ids=lambda value: value if isinstance(value, str) else value.__name__,
    )
    def test_enum_is_the_documented_set(
        self, schema: str, prop: str, enum: Any
    ) -> None:
        assert {member.value for member in enum} == set(_enum_of(schema, prop))

    def test_visitor_kinds_cover_the_event(self) -> None:
        values = set(_enum_of("EventVisitor", "kind"))
        assert values <= {member.value for member in VisitorKind}

    def test_event_states_cover_the_event(self) -> None:
        values = set(_enum_of("EventObject", "state"))
        assert values <= {member.value for member in EventState}

    def test_fired_signals_are_signals(self) -> None:
        values = set(_enum_of("EventFiredSignal", "signal"))
        assert values <= {member.value for member in Signal}

    def test_refusal_reasons_cover_the_refusal(self) -> None:
        values = set(_enum_of("Refusal", "reason"))
        assert values <= {member.value for member in RefusalReason}

    def test_ai_identifiers_keep_catalogue_order(self) -> None:
        assert [member.value for member in AIAgentId] == _enum_of("AIAgentOut", "id")
        assert [member.value for member in AIProvider] == _enum_of(
            "AIAgentOut", "provider"
        )

    @pytest.mark.parametrize(
        ("name", "enum"),
        [("ai_agent", AIAgentId), ("ai_provider", AIProvider)],
        ids=["ai_agent", "ai_provider"],
    )
    def test_event_filters_take_the_same_sets(self, name: str, enum: Any) -> None:
        parameters = SPEC["paths"]["/api/v1/events"]["get"]["parameters"]
        parameter = next(row for row in parameters if row.get("name") == name)
        assert [member.value for member in enum] == parameter["schema"]["enum"]


class TestWebhookFixtures:
    @pytest.mark.parametrize(
        "fixture", FIXTURES["webhooks"], ids=ids(FIXTURES["webhooks"])
    )
    def test_verifies_server_signing_fixtures(self, fixture: dict[str, Any]) -> None:
        assert (
            verify_webhook(
                secret=fixture["secret"],
                payload=fixture["payload"],
                timestamp=fixture["timestamp"],
                signature=fixture["signature"],
                now=datetime.fromtimestamp(int(fixture["timestamp"]), tz=timezone.utc),
            )
            is fixture["valid"]
        )

    def test_rejects_a_stale_server_signing_fixture(self) -> None:
        fixture = FIXTURES["webhooks"][0]
        stale = datetime.fromtimestamp(int(fixture["timestamp"]) + 301, tz=timezone.utc)
        assert not verify_webhook(
            secret=fixture["secret"],
            payload=fixture["payload"],
            timestamp=fixture["timestamp"],
            signature=fixture["signature"],
            now=stale,
        )

    @pytest.mark.parametrize(
        "fixture",
        responses("WebhookEnvelope"),
        ids=ids(responses("WebhookEnvelope")),
    )
    def test_envelope_matches_the_published_webhook(
        self, fixture: dict[str, Any]
    ) -> None:
        envelope = fixture["body"]
        hook = SPEC["webhooks"][envelope["type"]]["post"]
        schema = hook["requestBody"]["content"]["application/json"]["schema"]
        name = schema["$ref"].rsplit("/", 1)[-1]
        errors = list(validator_for(name).iter_errors(envelope))
        assert not errors, [error.message for error in errors]

    @pytest.mark.parametrize(
        "fixture",
        responses("WebhookEnvelope"),
        ids=ids(responses("WebhookEnvelope")),
    )
    def test_parses_every_webhook_fixture(self, fixture: dict[str, Any]) -> None:
        envelope = fixture["body"]
        delivery = parse_webhook(json.dumps(envelope))

        assert delivery.id == envelope["id"]
        assert delivery.type == envelope["type"]
        assert delivery.version == envelope["version"]
        assert delivery.organization_id == envelope["organization_id"]
        assert delivery.environment == envelope["environment"]
        assert delivery.created_at.tzinfo is not None
        assert delivery.raw == envelope
        if envelope["type"] == WebhookEventType.IDENTIFICATION_REFUSED:
            assert isinstance(delivery.data, Refusal)
        else:
            assert isinstance(delivery.data, EventObject)
            assert_matches(delivery.data, envelope["data"])

    def test_the_refusal_is_typed(self) -> None:
        delivery = parse_webhook(json.dumps(body("webhook_refused")))
        assert delivery.data == Refusal(
            request_id="0199a963-e400-7000-8000-0000000000c1",
            sdk_key_id="01a0a7f3-2c18-7a40-9b2e-5d6f8a1c3e07",
            project_id="01a0a7f2-8b61-7d05-a3c9-1e4f7a2b6c80",
            reason=RefusalReason.RATE_LIMITED,
            status=429,
            retry_after_seconds=1,
            scope=RateLimitScope.KEY,
            suppressed=2,
            raw=body("webhook_refused")["data"],
        )

    def test_a_suspect_delivery_is_high(self) -> None:
        delivery = parse_webhook(json.dumps(body("webhook_suspect")))
        assert delivery.type == WebhookEventType.VISITOR_SUSPECT
        assert isinstance(delivery.data, EventObject)
        assert delivery.data.risk is not None
        assert delivery.data.risk.level == SuspectLevel.HIGH


class TestArchivedDocument:
    def test_reads_the_archived_document(self) -> None:
        result = read(body("event_read_archived"))
        assert result.has_document is True
        assert result.consumed_at is not None
        document = result.parse_document()
        assert isinstance(document, EventDocument)
        assert document.request_id == result.event.request_id

    def test_reads_attestation_from_the_document(self) -> None:
        answer = body("event_read_archived")
        answer["document"]["attestation"] = {
            "state": "not_attested",
            "platform": "ios",
            "status": "absent",
            "attest_skipped": "timeout",
            "downgrade": True,
        }
        validator_for("EventReadOut").validate(answer)
        document = read(answer).parse_document()

        assert isinstance(document, EventDocument)
        assert isinstance(document.attestation, Attestation)
        assert document.attestation.status == "absent"
        assert document.attestation.platform == "ios"
        assert document.attestation.attest_skipped == "timeout"
        assert document.attestation.downgrade is True

    def test_no_document_reads_none(self) -> None:
        result = read(body("event_read"))
        assert result.document is None
        assert result.parse_document() is None
