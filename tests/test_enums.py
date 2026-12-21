"""The exported enums match the server's closed string sets and stay strings.

The pinned lists below mirror the server sources named beside each one. When
the server checkout sits next to this SDK (the integration workspace) or
``FINGERLY_SERVER_DIR`` names it, the server tests read those sources too, so a
signal added or retired there fails here until the SDK follows.
"""

from __future__ import annotations

import json
import os
import re
from enum import Enum
from pathlib import Path
from typing import Optional

import pytest
from conftest import Recorder, event_object, json_response

import fingerly
from fingerly import (
    SIGNAL_NAMES,
    AIAgentId,
    AIProvider,
    AIPurpose,
    AIRuntime,
    AIVerificationMethod,
    AIVerificationResult,
    Anonymity,
    AttestationState,
    AttestationStatus,
    AttestSkippedReason,
    BillingStatus,
    Browser,
    CheckReason,
    CheckResult,
    Confidence,
    DeviceKind,
    Environment,
    EventState,
    Fingerly,
    OperatingSystem,
    Platform,
    RateLimitScope,
    RefusalReason,
    RiskSource,
    SdkPlatform,
    Signal,
    StateReason,
    SuspectLevel,
    VerifyReason,
    VisitorKind,
    WebhookEnvironment,
    WebhookEventType,
)
from fingerly._models import parse_document, parse_event

# server/domain/risk/signals.go (Signal) and groups.go (Group).
SERVER_SIGNALS = {
    "active_call",
    "ai_spoofed",
    "android_emulator",
    "antidetect_browser",
    "anycast_ip",
    "app_cloner",
    "attestation_downgrade",
    "attestation_failed",
    "attestation_missing",
    "automation",
    "bad_bot",
    "bogon_ip",
    "bootloader_unlocked",
    "bot",
    "browser_tampering",
    "cloned_app",
    "custom_root_ca",
    "datacenter_ip",
    "datacenter_proxy",
    "developer_tools",
    "device_activity_high",
    "device_activity_very_high",
    "device_farm",
    "device_inconsistent",
    "embedded_web_view",
    "emulator",
    "fetch_metadata_missing",
    "fingerprint_suppressed",
    "geo_mismatch",
    "high_activity",
    "identity_obfuscated",
    "incognito",
    "private_recurrence",
    "incognito_mode",
    "instrumentation",
    "instrumentation_detected",
    "ios_simulator",
    "ip_abuser",
    "ip_blocklist",
    "ip_blocklist_attack_source",
    "ip_blocklist_email_spam",
    "ip_reputation",
    "jailbreak",
    "jailbroken_device",
    "location_spoofing",
    "mitm_attack",
    "network_anomaly",
    "play_app_unrecognized",
    "play_device_integrity_failed",
    "privacy_settings",
    "probe_errors",
    "proxy",
    "remote_control",
    "repeated_reinstall",
    "report_incomplete",
    "residential_proxy",
    "residential_proxy_high_confidence",
    "residential_proxy_low_confidence",
    "residential_proxy_medium_confidence",
    "root_apps",
    "rooted_device",
    "secondary_user_profile",
    "private_profile",
    "simulator",
    "tampering",
    "tor",
    "virtual_machine",
    "vpn",
    "vpn_high_confidence",
    "vpn_low_confidence",
    "vpn_medium_confidence",
    "vpn_mobile",
    "vpn_os_mismatch",
    "vpn_public",
    "vpn_relay",
    "web_ticket_invalid",
    "web_ticket_missing",
}

# server/domain/agent/catalogue.go (agent and provider identifiers),
# in catalogue order. contract/openapi.json declares the same two sets.
AI_AGENT_IDS = [
    "gptbot",
    "oai-searchbot",
    "chatgpt-user",
    "chatgpt-agent",
    "claude-agent",
    "claude-user",
    "claude-searchbot",
    "claudebot",
    "claude-web",
    "anthropic-ai",
    "google-agent",
    "google-notebooklm",
    "gemini-deep-research",
    "google-cloudvertexbot",
    "perplexity-user",
    "perplexitybot",
    "meta-externalfetcher",
    "meta-externalagent",
    "meta-webindexer",
    "amzn-user",
    "amzn-searchbot",
    "amazonbot",
    "mistralai-user",
    "duckassistbot",
    "bytespider",
    "ccbot",
    "youbot",
    "diffbot",
    "cohere-ai",
    "timpibot",
    "omgili",
    "imagesiftbot",
    "ai2bot",
    "browserbase",
    "anchor-browser",
]
AI_PROVIDERS = [
    "openai",
    "anthropic",
    "google",
    "perplexity",
    "meta",
    "amazon",
    "mistral-ai",
    "duckduckgo",
    "bytedance",
    "common-crawl",
    "you-com",
    "diffbot",
    "cohere",
    "timpi",
    "webz-io",
    "imagesift",
    "allen-institute-for-ai",
    "browserbase",
    "anchor-browser",
]

PINNED: dict[type[Enum], set[str]] = {
    Signal: SERVER_SIGNALS,
    # server/models/enums.go (SuspectLevel).
    SuspectLevel: {"low", "medium", "high"},
    # server/domain/risk/signals.go (Confidence).
    Confidence: {"low", "medium", "high"},
    # server/domain/risk/checks.go (CheckResult and CheckReason).
    CheckResult: {"found", "not_found", "not_checked"},
    CheckReason: {"no_history", "learning", "not_in_report", "not_supported"},
    # server/models/event.go (EventState).
    EventState: {"enriched", "unavailable"},
    # server/models/enums.go (Environment).
    Environment: {"production", "staging", "development"},
    # server/domain/agent/agent.go (Kind) and server/schemas/agents.go
    # (SightingUnreadable, only in an agent sightings answer).
    Browser: {
        "Brave",
        "Chrome",
        "DuckDuckGo",
        "Edge",
        "Firefox",
        "Opera",
        "Safari",
        "Samsung Internet",
        "Tor Browser",
        "Vivaldi",
        "Yandex Browser",
    },
    OperatingSystem: {"Android", "ChromeOS", "iOS", "Linux", "macOS", "Windows"},
    SdkPlatform: {
        "web",
        "ios",
        "android",
        "react-native-ios",
        "react-native-android",
        "flutter-ios",
        "flutter-android",
        "lynx-ios",
        "lynx-android",
    },
    DeviceKind: {"desktop", "mobile", "tablet", "server"},
    Platform: {"web", "android", "ios"},
    Anonymity: {"tor", "relay", "vpn", "proxy", "hosting", "none"},
    # server/services/enrich.go (the state reasons).
    StateReason: {
        "no-ip-database",
        "client-address-unusable",
        "ip-database-not-loaded",
        "ip-database-record-unreadable",
        "no-enricher-configured",
        "unknown",
    },
    RiskSource: {"key", "organization", "default"},
    WebhookEnvironment: {"live", "test"},
    RefusalReason: {
        "expired_key",
        "revoked_key",
        "origin_not_allowed",
        "secret_key_in_app",
        "app_not_configured",
        "app_not_allowed",
        "organization_suspended",
        "billing_blocked",
        "no_credit",
        "rate_limited",
    },
    RateLimitScope: {
        "key",
        "organization",
        "organization_nonproduction",
        "organization_reserve",
        "project_share",
        "address",
        "daily",
    },
    BillingStatus: {"free", "active", "past_due", "blocked"},
    VisitorKind: {"human", "ai_bot", "automation", "search_crawler", "unknown"},
    # server/models/ai.go (AIPurpose, AIRuntime, AIVerificationMethod and
    # AIVerificationResult).
    AIAgentId: set(AI_AGENT_IDS),
    AIProvider: set(AI_PROVIDERS),
    AIPurpose: {"training", "search", "user_fetch", "agent"},
    AIRuntime: {"provider_cloud", "hosted_browser", "user_device"},
    AIVerificationMethod: {"signature", "ip_list", "reverse_dns", "none"},
    AIVerificationResult: {"pass", "fail", "not_attempted"},
    # server/services/android_trust.go (AttestationAttested and siblings).
    AttestationState: {"attested", "not_attested", "failed"},
    # server/services/android_trust.go (AttestationReport.Status).
    AttestationStatus: {
        "verified",
        "indeterminate",
        "invalid",
        "absent",
        "unconfigured",
    },
    # server/services/android_trust.go (AttestSkippedReasons).
    AttestSkippedReason: {
        "not_offered",
        "unsupported",
        "challenge_unavailable",
        "key_error",
        "timeout",
        "backoff",
        "install_unavailable",
    },
    # server/models/webhook.go (WebhookEventType).
    WebhookEventType: {
        "identification.completed",
        "identification.refused",
        "visitor.suspect",
        "billing.status_changed",
        "usage.daily_settled",
        "webhook.test",
    },
    # Produced by this SDK's own verify checks.
    VerifyReason: {
        "",
        "not_found",
        "too_old",
        "tag_mismatch",
        "unidentifiable",
        "unscored",
        "already_consumed",
    },
}

ENUMS = list(PINNED)


def _server_dir() -> Optional[Path]:
    """The server checkout: ``FINGERLY_SERVER_DIR``, or the workspace sibling."""
    configured = os.environ.get("FINGERLY_SERVER_DIR")
    parents = Path(__file__).resolve().parents
    if configured:
        path = Path(configured)
    elif len(parents) > 4:
        path = parents[4] / "server"
    else:
        return None
    return path if (path / "domain" / "risk" / "signals.go").is_file() else None


SERVER = _server_dir()
needs_server = pytest.mark.skipif(
    SERVER is None, reason="server checkout not found; set FINGERLY_SERVER_DIR"
)


def _go_constants(relative: str, go_type: str) -> set[str]:
    """Every ``Name go_type = "value"`` constant in one server source file."""
    assert SERVER is not None
    source = (SERVER / relative).read_text(encoding="utf-8")
    return set(re.findall(rf'\b{go_type}\s*=\s*"([^"]*)"', source))


def _go_block(relative: str, pattern: str) -> str:
    assert SERVER is not None
    source = (SERVER / relative).read_text(encoding="utf-8")
    match = re.search(pattern, source, re.DOTALL)
    assert match is not None, f"{pattern!r} not found in {relative}"
    return match.group(1)


class TestPinnedValues:
    @pytest.mark.parametrize("enum", ENUMS, ids=lambda enum: enum.__name__)
    def test_values_match_the_server(self, enum: type[Enum]) -> None:
        values = [member.value for member in enum]
        assert len(values) == len(set(values))
        assert set(values) == PINNED[enum]

    @pytest.mark.parametrize("enum", ENUMS, ids=lambda enum: enum.__name__)
    def test_names_are_the_upper_snake_value(self, enum: type[Enum]) -> None:
        for member in enum:
            if member.value == "":
                assert member.name == "OK"
                continue
            assert member.name == re.sub(r"[^A-Za-z0-9]", "_", member.value).upper()

    def test_signal_names_is_every_signal_in_order(self) -> None:
        assert [member.value for member in Signal] == list(SIGNAL_NAMES)

    @pytest.mark.parametrize(
        ("enum", "pinned"),
        [(AIAgentId, AI_AGENT_IDS), (AIProvider, AI_PROVIDERS)],
        ids=["AIAgentId", "AIProvider"],
    )
    def test_ai_identifiers_keep_catalogue_order(
        self, enum: type[Enum], pinned: list[str]
    ) -> None:
        assert [member.value for member in enum] == pinned

    def test_every_enum_is_exported(self) -> None:
        for enum in ENUMS:
            assert enum.__name__ in fingerly.__all__
            assert getattr(fingerly, enum.__name__) is enum


@needs_server
class TestServerSources:
    def test_signals(self) -> None:
        server = _go_constants("domain/risk/signals.go", "Signal") | _go_constants(
            "domain/risk/groups.go", "Group"
        )
        assert server == {member.value for member in Signal}

    def test_suspect_levels_and_environments(self) -> None:
        assert _go_constants("models/enums.go", "SuspectLevel") == {
            member.value for member in SuspectLevel
        }
        assert _go_constants("models/enums.go", "Environment") == {
            member.value for member in Environment
        }

    def test_confidence(self) -> None:
        assert _go_constants("domain/risk/signals.go", "Confidence") == {
            member.value for member in Confidence
        }

    def test_check_results_and_reasons(self) -> None:
        assert _go_constants("domain/risk/checks.go", "CheckResult") == {
            member.value for member in CheckResult
        }
        assert _go_constants("domain/risk/checks.go", "CheckReason") == {
            member.value for member in CheckReason
        }

    def test_event_states(self) -> None:
        # A pending record is never read as an event: the read answers
        # event_pending instead, so pending is no EventState.
        assert _go_constants("models/event.go", "EventState") - {"pending"} == {
            member.value for member in EventState
        }

    def test_state_reasons(self) -> None:
        reasons = _go_block(
            "services/enrich.go", r"EnrichmentReasons = \[\]string\{(.*?)\}"
        )
        assert set(re.findall(r'"([a-z-]+)"', reasons)) == {
            member.value for member in StateReason
        }

    def test_webhook_event_types(self) -> None:
        assert _go_constants("models/webhook.go", "WebhookEventType") == {
            member.value for member in WebhookEventType
        }

    def test_visitor_kinds(self) -> None:
        kinds = _go_constants("domain/agent/agent.go", "Kind")
        unreadable = _go_constants("schemas/agents.go", "SightingUnreadable")
        assert kinds | unreadable == {member.value for member in VisitorKind}

    @pytest.mark.parametrize(
        "enum",
        [AIPurpose, AIRuntime, AIVerificationMethod, AIVerificationResult],
        ids=lambda enum: enum.__name__,
    )
    def test_ai_agent_values(self, enum: type[Enum]) -> None:
        assert _go_constants("models/ai.go", enum.__name__) == {
            member.value for member in enum
        }

    def test_ai_agent_ids_and_providers(self) -> None:
        catalogue = "domain/agent/catalogue.go"
        agents = _go_block(catalogue, r"var agentRecords = \[\]agentRecord\{(.*?)\n\}")
        assert re.findall(r'\{"([a-z0-9-]+)", "[^"]*", "[a-z0-9-]+",', agents) == [
            member.value for member in AIAgentId
        ]
        providers = _go_block(
            catalogue, r"var providerRecords = \[\]providerRecord\{(.*?)\n\}"
        )
        assert re.findall(r'\{"([a-z0-9-]+)", "[^"]*"\}', providers) == [
            member.value for member in AIProvider
        ]

    def test_attestation(self) -> None:
        trust = "services/android_trust.go"
        states = _go_block(trust, r"(\n\tAttestationAttested\s.*?)\n\)")
        assert set(re.findall(r'"([a-z_]+)"', states)) == {
            member.value for member in AttestationState
        }
        status = _go_block(
            trust, r"// Status is the detail behind State:(.*?)\n\s*Status "
        )
        assert set(re.findall(r"[a-z_]+", status)) - {"or"} == {
            member.value for member in AttestationStatus
        }
        skipped = _go_block(trust, r"AttestSkippedReasons = \[\]string\{(.*?)\}")
        assert set(re.findall(r'"([a-z_]+)"', skipped)) == {
            member.value for member in AttestSkippedReason
        }


class TestStringBehaviour:
    def test_members_are_their_raw_strings(self) -> None:
        raw: str = "high"
        assert raw == SuspectLevel.HIGH
        assert isinstance(SuspectLevel.HIGH, str)
        assert str(Signal.FINGERPRINT_SUPPRESSED) == "fingerprint_suppressed"
        assert f"{WebhookEventType.VISITOR_SUSPECT}" == "visitor.suspect"
        assert f"{SuspectLevel.LOW:>5}" == "  low"
        assert json.dumps({"level": SuspectLevel.MEDIUM}) == '{"level": "medium"}'

    def test_members_hash_like_their_strings(self) -> None:
        assert Signal.TOR in {"tor", "vpn"}
        assert {"high": 1}[SuspectLevel.HIGH] == 1
        by_signal: dict[str, int] = {Signal.BOT: 1}
        assert by_signal["bot"] == 1

    def test_ok_is_falsy_and_every_refusal_truthy(self) -> None:
        assert not VerifyReason.OK
        assert all(member for member in VerifyReason if member is not VerifyReason.OK)

    def test_parsed_fields_compare_with_members(self) -> None:
        body = event_object(risk={"score": 45, "level": "high", "threshold": 40})
        body["signals"]["fingerprint_suppressed"] = {
            "result": "found",
            "confidence": "medium",
            "partial": False,
            "reason": None,
            "fired": [
                {
                    "signal": "fingerprint_suppressed",
                    "weight": 9,
                    "confidence": "medium",
                }
            ],
        }
        event = parse_event(body)
        assert event.risk is not None
        assert event.risk.level == SuspectLevel.HIGH
        assert event.state == EventState.ENRICHED
        assert event.environment == Environment.PRODUCTION
        assert event.network is not None
        assert event.network.anonymity == Anonymity.NONE
        assert event.device.agent is not None
        assert event.device.agent.name == Browser.CHROME
        assert event.signals is not None
        group = event.signals.get(Signal.FINGERPRINT_SUPPRESSED)
        assert group is not None
        assert group.result == CheckResult.FOUND
        assert group.fired[0].signal == Signal.FINGERPRINT_SUPPRESSED
        assert group.fired[0].confidence == Confidence.MEDIUM

    def test_unknown_values_still_parse(self) -> None:
        body = event_object(
            state="some_future_state",
            state_reason="a-future-reason",
            risk={"score": 1, "level": "extreme", "threshold": 40},
        )
        body["network"]["anonymity"] = "a_future_network"
        event = parse_event(body)
        assert event.risk is not None
        assert event.risk.level == "extreme"
        assert event.risk.level not in set(SuspectLevel)
        assert event.state_reason == "a-future-reason"
        assert event.network is not None
        assert event.network.anonymity == "a_future_network"
        assert type(event.network.anonymity) is str

    def test_attestation_compares_with_members(self) -> None:
        document = parse_document(
            {
                "schema": 3,
                "request_id": "request-1",
                "occurred_at": "2026-11-01T00:00:00Z",
                "sdk": {"platform": "android", "version": "0.3.0"},
                "attestation": {
                    "state": "not_attested",
                    "status": "absent",
                    "attest_skipped": "timeout",
                },
            }
        )
        assert document.attestation is not None
        assert document.attestation.state == AttestationState.NOT_ATTESTED
        assert document.attestation.status == AttestationStatus.ABSENT
        assert document.attestation.attest_skipped == AttestSkippedReason.TIMEOUT

    def test_a_level_member_is_sent_as_its_value(self) -> None:
        recorder = Recorder(json_response({"rows": [], "page": 1, "page_size": 10}))
        with Fingerly(
            secret_key="fly_sk_development_enums", transport=recorder.transport()
        ) as client:
            client.events.list(level=SuspectLevel.HIGH)
        assert dict(recorder.requests[0].url.params)["level"] == "high"

    def test_kind_and_ai_filters_are_sent_as_their_values(self) -> None:
        recorder = Recorder(json_response({"rows": [], "page": 1, "page_size": 10}))
        with Fingerly(
            secret_key="fly_sk_development_enums", transport=recorder.transport()
        ) as client:
            client.events.list(
                kind=VisitorKind.AI_BOT,
                ai_provider=AIProvider.OPENAI,
                ai_purpose=AIPurpose.USER_FETCH,
                ai_agent=AIAgentId.CHATGPT_AGENT,
            )
        params = dict(recorder.requests[0].url.params)
        assert params["kind"] == "ai_bot"
        assert params["ai_provider"] == "openai"
        assert params["ai_purpose"] == "user_fetch"
        assert params["ai_agent"] == "chatgpt-agent"
