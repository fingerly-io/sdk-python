"""Typed views over the payloads the events API and webhooks carry.

The event object is one shape on every surface: the event read, the event
list and the identification webhooks. Every key it documents is always sent,
``null`` where it has no value, so a missing key or a value of the wrong type
is an unreadable answer and raises :class:`FingerlyError`. A key the API adds
later is kept in ``raw`` and readable as an attribute, and a signal group added
later is kept in ``EventSignals.others``, so a newer server needs no upgrade.

Closed string sets (states, levels, kinds, platforms and so on) stay typed
``str`` and hold the value exactly as sent, so a value a newer server adds
still parses. Compare them with the enum members.
"""

from __future__ import annotations

import functools
import re
from collections.abc import Mapping, Sequence
from dataclasses import dataclass, field, fields, replace
from datetime import datetime, timezone
from typing import Any, Callable, Optional, TypeVar, Union

from ._enums import CheckResult, Signal, VerifyReason, WebhookEventType
from ._errors import FingerlyError

_Parsed = TypeVar("_Parsed")


def _decoding(
    parse: Callable[[Mapping[str, Any]], _Parsed],
) -> Callable[[Mapping[str, Any]], _Parsed]:
    """Makes a parser raise only :class:`FingerlyError` on an unusable body.

    The parsers check every field they read, so this is the backstop: a body
    shaped in a way nobody foresaw must still surface as the SDK's own error,
    never as a ``TypeError`` or ``AttributeError`` in the caller's handler.
    """

    @functools.wraps(parse)
    def parsing(payload: Mapping[str, Any]) -> _Parsed:
        if not isinstance(payload, Mapping):
            raise FingerlyError("The Fingerly API response is unreadable")
        try:
            return parse(payload)
        except FingerlyError:
            raise
        except (
            TypeError,
            ValueError,
            AttributeError,
            KeyError,
            IndexError,
            RecursionError,
        ) as error:
            raise FingerlyError("The Fingerly API response is unreadable") from error

    return parsing


_INSTANT = re.compile(
    r"\A(?P<date>\d{4}-\d{2}-\d{2})[Tt ](?P<clock>\d{2}:\d{2}:\d{2})"
    r"(?:\.(?P<fraction>\d+))?"
    r"(?:[Zz]|(?P<sign>[+-])(?P<hours>\d{2}):?(?P<minutes>\d{2}))\Z"
)

#: Every :class:`Signal` value, in declaration order. Kept for callers that
#: want plain strings; prefer the :class:`Signal` members.
SIGNAL_NAMES: tuple[str, ...] = tuple(signal.value for signal in Signal)


class _Extensible:
    """Reads a key the API added after this SDK was released from ``raw``."""

    raw: Mapping[str, Any]

    def __getattr__(self, name: str) -> Any:
        """Only reached when normal attribute lookup fails.

        Raises:
            AttributeError: If the answer has no such key.
        """
        # Guard `raw` itself: reaching here for it would recurse forever.
        if name.startswith("_") or name == "raw":
            raise AttributeError(name)
        try:
            return self.raw[name]
        except KeyError:
            raise AttributeError(name) from None


@dataclass(frozen=True)
class EventPage:
    """The page the report came from.

    Attributes:
        host: The page's host, such as ``shop.example.com``.
        path: The page's path; ``/`` when the report named only a host.
    """

    host: str
    path: str


@dataclass(frozen=True)
class EventAIVerification:
    """How an AI agent's claimed identity was checked, and what that found.

    Attributes:
        method: ``signature``, ``ip_list``, ``reverse_dns`` or ``none``, an
            :class:`AIVerificationMethod` value.
        result: ``pass``, ``fail`` or ``not_attempted``, an
            :class:`AIVerificationResult` value.
    """

    method: str
    result: str


@dataclass(frozen=True)
class EventAI:
    """The AI agent behind a visitor of kind ``ai_bot``.

    ``id`` and ``provider`` are what code compares; ``name`` and
    ``provider_name`` are display text. ``id`` names a claim, so a decision to
    let an agent in also checks that ``verification.result`` is
    ``AIVerificationResult.PASS``.

    Attributes:
        id: The agent's fixed identifier, an :class:`AIAgentId` value such as
            ``chatgpt-agent``. ``None`` when ``declared`` is false.
        name: The agent's name as its operator writes it.
        provider: The fixed identifier of the company behind the agent, an
            :class:`AIProvider` value such as ``openai``. ``None`` when
            ``declared`` is false.
        provider_name: The company's name as it writes it.
        purpose: What the traffic is for, an :class:`AIPurpose` value.
        runtime: Where the agent runs, an :class:`AIRuntime` value.
        declared: True when the agent named itself.
        verification: How the claim was checked, and what that found.
    """

    id: Optional[str]
    name: str
    provider: Optional[str]
    provider_name: str
    purpose: str
    runtime: str
    declared: bool
    verification: EventAIVerification


@dataclass(frozen=True)
class EventVisitor:
    """Who the visitor is.

    Attributes:
        id: Who this visitor is, stable across their visits. ``None`` when
            ``identifiable`` is false.
        kind: ``human``, ``ai_bot``, ``automation`` or ``search_crawler``, a
            :class:`VisitorKind` value.
        identifiable: False when the report carried too little to identify
            anyone.
        is_new: True the first time this visitor is seen; false when
            ``identifiable`` is false.
        confidence: How sure the identification is, 0 to 100; 0 when
            ``identifiable`` is false.
        first_seen_at: When this visitor was first seen. ``None`` when
            ``identifiable`` is false or the time was not recorded.
        last_seen_at: When this visitor was seen before this event. ``None``
            on a first visit, when ``identifiable`` is false, or when the time
            was not recorded.
        ai: The AI agent when ``kind`` is ``ai_bot``; ``None`` otherwise.
    """

    id: Optional[str]
    kind: str
    identifiable: bool
    is_new: bool
    confidence: int
    first_seen_at: Optional[datetime]
    last_seen_at: Optional[datetime]
    ai: Optional[EventAI]


@dataclass(frozen=True)
class EventRisk:
    """The score, its level and the threshold that banded it.

    Attributes:
        score: The weighted sum of the signals that counted, 0 to 65,535.
        level: ``low``, ``medium`` or ``high``, a :class:`SuspectLevel` value.
        threshold: The project's threshold the level was set against.
            ``None`` on an event recorded before it was kept.
    """

    score: int
    level: str
    threshold: Optional[int]


@dataclass(frozen=True)
class EventFiredSignal:
    """One signal that counted in a group.

    Attributes:
        signal: The signal, such as ``vpn_public``; compare with
            :class:`Signal` members.
        weight: What this signal added to the score.
        confidence: ``low``, ``medium`` or ``high``, a :class:`Confidence`
            value. ``None`` when the signal carries none.
    """

    signal: str
    weight: int
    confidence: Optional[str]


@dataclass(frozen=True)
class EventSignalGroup:
    """What one signal group found on the event.

    Attributes:
        result: ``found``, ``not_found`` or ``not_checked``, a
            :class:`CheckResult` value. ``not_found`` means checked and not
            found; it does not mean proven absent.
        confidence: With ``found``, the highest confidence in ``fired``, a
            :class:`Confidence` value. ``None`` otherwise.
        partial: True only with ``not_found``, when some of the group's
            signals could not be checked on this event.
        reason: With ``not_checked``, why, a :class:`CheckReason` value such
            as ``no_history``. ``None`` otherwise. The server may add
            reasons, so treat any value as not checked.
        fired: The signals that counted, each with its weight. Empty unless
            ``result`` is ``found``.
    """

    result: str
    confidence: Optional[str]
    partial: bool
    reason: Optional[str]
    fired: Sequence[EventFiredSignal]


@dataclass(frozen=True)
class EventSignals:
    """Every signal group and what it found on a scored event.

    One field per group, named by its key, such as ``vpn`` or ``tor``; compare
    the keys with :class:`Signal` members. A group is ``None`` when the event
    did not record it, such as an event recorded before the group existed. A
    group key this release does not know is kept in ``others``, so a group a
    newer server adds is not lost; :meth:`get` reads both.

    Attributes:
        others: Groups this release has no field for, by key.
    """

    tor: Optional[EventSignalGroup] = None
    ios_simulator: Optional[EventSignalGroup] = None
    mitm_attack: Optional[EventSignalGroup] = None
    instrumentation_detected: Optional[EventSignalGroup] = None
    virtual_machine: Optional[EventSignalGroup] = None
    remote_control: Optional[EventSignalGroup] = None
    datacenter_proxy: Optional[EventSignalGroup] = None
    ip_blocklist: Optional[EventSignalGroup] = None
    rooted_device: Optional[EventSignalGroup] = None
    bootloader_unlocked: Optional[EventSignalGroup] = None
    jailbroken_device: Optional[EventSignalGroup] = None
    android_emulator: Optional[EventSignalGroup] = None
    cloned_app: Optional[EventSignalGroup] = None
    browser_tampering: Optional[EventSignalGroup] = None
    fingerprint_suppressed: Optional[EventSignalGroup] = None
    identity_obfuscated: Optional[EventSignalGroup] = None
    developer_tools: Optional[EventSignalGroup] = None
    device_farm: Optional[EventSignalGroup] = None
    bot: Optional[EventSignalGroup] = None
    ip_reputation: Optional[EventSignalGroup] = None
    residential_proxy: Optional[EventSignalGroup] = None
    privacy_settings: Optional[EventSignalGroup] = None
    embedded_web_view: Optional[EventSignalGroup] = None
    high_activity: Optional[EventSignalGroup] = None
    location_spoofing: Optional[EventSignalGroup] = None
    vpn: Optional[EventSignalGroup] = None
    incognito_mode: Optional[EventSignalGroup] = None
    active_call: Optional[EventSignalGroup] = None
    attestation_missing: Optional[EventSignalGroup] = None
    attestation_failed: Optional[EventSignalGroup] = None
    device_inconsistent: Optional[EventSignalGroup] = None
    report_incomplete: Optional[EventSignalGroup] = None
    custom_root_ca: Optional[EventSignalGroup] = None
    secondary_user_profile: Optional[EventSignalGroup] = None
    private_profile: Optional[EventSignalGroup] = None
    network_anomaly: Optional[EventSignalGroup] = None
    others: Mapping[str, Optional[EventSignalGroup]] = field(default_factory=dict)

    def get(self, group: str) -> Optional[EventSignalGroup]:
        """One group's entry by key, known to this release or not.

        Args:
            group: A group key, such as ``Signal.VPN``.

        Returns:
            The group's entry, or None when the event did not record it.
        """
        if group in _GROUPS:
            value: Optional[EventSignalGroup] = getattr(self, group)
            return value
        return self.others.get(group)

    def items(self) -> list[tuple[str, EventSignalGroup]]:
        """Every group the event recorded, as ``(key, entry)``.

        Known groups come first in catalogue order, then ``others``.
        """
        known = [
            (name, entry)
            for name in _GROUPS
            if (entry := getattr(self, name)) is not None
        ]
        return known + [
            (name, entry) for name, entry in self.others.items() if entry is not None
        ]

    def found(self) -> list[tuple[str, EventSignalGroup]]:
        """The groups whose ``result`` is ``found``, as ``(key, entry)``."""
        return [
            (name, entry)
            for name, entry in self.items()
            if entry.result == CheckResult.FOUND
        ]


#: The group keys :class:`EventSignals` has a field for, in catalogue order.
_GROUPS: tuple[str, ...] = tuple(
    item.name for item in fields(EventSignals) if item.name != "others"
)
_GROUP_SET = frozenset(_GROUPS)


@dataclass(frozen=True)
class EventDeviceAgent:
    """The browser or app that sent the report.

    Attributes:
        name: The browser or app by name, such as ``Chrome``; compare with
            :class:`Browser` members and let any other value through.
        version: The browser's major version. ``None`` on an app.
    """

    name: str
    version: Optional[str]


@dataclass(frozen=True)
class EventDevice:
    """What the report came from.

    Attributes:
        platform: What the report was scored as: ``web``, ``android`` or
            ``ios``, a :class:`Platform` value.
        kind: ``desktop``, ``mobile``, ``tablet`` or ``server``, a
            :class:`DeviceKind` value. ``None`` when unknown.
        os: The operating system without a release, an
            :class:`OperatingSystem` value. ``None`` when unknown.
        agent: The browser or app. ``None`` when unknown.
    """

    platform: str
    kind: Optional[str]
    os: Optional[str]
    agent: Optional[EventDeviceAgent]


@dataclass(frozen=True)
class EventSDK:
    """The SDK that sent the report and the key it used.

    Attributes:
        platform: The SDK, an :class:`SdkPlatform` value; it can name a
            bridge such as ``react-native-ios``.
        version: The SDK's version.
        key_id: The SDK key the report was sent with.
    """

    platform: str
    version: str
    key_id: str


@dataclass(frozen=True)
class EventASN:
    """The autonomous system announcing the address.

    Attributes:
        number: The AS number, such as 3320.
        name: The network's name. ``None`` when unknown.
    """

    number: int
    name: Optional[str]


@dataclass(frozen=True)
class EventLocation:
    """The country the address is in.

    Attributes:
        country_code: The ISO 3166 two letter country code.
        country_name: The country's English name.
    """

    country_code: str
    country_name: str


@dataclass(frozen=True)
class EventNetwork:
    """What is known about the request's address.

    ``anonymity`` is what the address is; ``EventObject.signals`` is what
    counted for this project, so the two can differ.

    Attributes:
        ip_network: The network the request came from, an IPv4 /24 or an
            IPv6 /40 such as ``203.0.113.0/24``; never the address.
        asn: The autonomous system. ``None`` when unknown.
        location: The country. ``None`` when unknown.
        anonymity: ``tor``, ``relay``, ``vpn``, ``proxy``, ``hosting`` or
            ``none``, an :class:`Anonymity` value. ``None`` when the address
            could not be classified.
    """

    ip_network: str
    asn: Optional[EventASN]
    location: Optional[EventLocation]
    anonymity: Optional[str]


@dataclass(frozen=True)
class EventVelocityWindow:
    """The four counts of one window, each including this event.

    Attributes:
        events: Identifications of this visitor. ``None`` when not counted.
        ip_events: Identifications from this address, by anyone. ``None``
            when not counted.
        distinct_networks: Networks this visitor was seen from. ``None`` when
            not counted.
        distinct_countries: Countries this visitor was seen from. ``None``
            when not counted.
    """

    events: Optional[int]
    ip_events: Optional[int]
    distinct_networks: Optional[int]
    distinct_countries: Optional[int]


@dataclass(frozen=True)
class EventVelocity:
    """How often this visitor and this address were identified, over three
    windows ending at the event.

    Attributes:
        minutes_5: The 5 minutes up to and including this event.
        hours_1: The hour up to and including this event.
        hours_24: The 24 hours up to and including this event.
    """

    minutes_5: EventVelocityWindow
    hours_1: EventVelocityWindow
    hours_24: EventVelocityWindow


@dataclass(frozen=True)
class EventObject(_Extensible):
    """One identification, as the event read, the event list and the
    identification webhooks carry it.

    Compare ``state`` with :class:`EventState`, ``state_reason`` with
    :class:`StateReason` and ``environment`` with :class:`Environment`.

    Attributes:
        request_id: Identifies this identification.
        project_id: The project of the key that sent the report.
        occurred_at: When the identification happened, timezone-aware UTC.
        environment: The environment of the key that sent the report.
        origin: The page origin a browser sent. ``None`` when there was none,
            as from an app.
        tag: The tag the SDK was given. ``None`` when none was set.
        state: ``enriched``, or ``unavailable`` when the address could not be
            looked up.
        state_reason: Why the event is unavailable. ``None`` when ``state`` is
            ``enriched``.
        page: The page the report came from. ``None`` when it named none.
        visitor: Who the visitor is.
        risk: The score and its level. ``None`` when the event was not scored,
            which must not be read as a score of zero.
        signals: Every signal group and what it found. ``None`` when the event
            was not scored.
        device: What the report came from.
        sdk: The SDK that sent the report and the key it used.
        network: What is known about the address. ``None`` when the request
            had no usable address.
        velocity: The counts over three windows. ``None`` when nothing was
            counted.
        raw: The decoded object. Keys this SDK does not declare are readable
            as attributes through it.
    """

    request_id: str
    project_id: str
    occurred_at: datetime
    environment: str
    origin: Optional[str]
    tag: Optional[str]
    state: str
    state_reason: Optional[str]
    page: Optional[EventPage]
    visitor: EventVisitor
    risk: Optional[EventRisk]
    signals: Optional[EventSignals]
    device: EventDevice
    sdk: EventSDK
    network: Optional[EventNetwork]
    velocity: Optional[EventVelocity]
    raw: Mapping[str, Any] = field(default_factory=dict, repr=False)


@dataclass(frozen=True)
class Attestation:
    """Platform-neutral hardware attestation verdict from an archived document.

    Attributes:
        state: ``attested``, ``not_attested`` or ``failed``, an
            :class:`AttestationState` value.
        status: ``verified``, ``indeterminate``, ``invalid``, ``absent`` or
            ``unconfigured``, an :class:`AttestationStatus` value.
        attest_skipped: Native only: the app's own reason for sending no
            attestation, an :class:`AttestSkippedReason` value such as
            ``not_offered``, ``unsupported`` or ``timeout``. Diagnostic only;
            it never lowers the score.
        downgrade: Native only: an unproven or rejected report named an
            install an attested device owns, so it was answered
            unidentifiable.
    """

    state: str
    status: str
    platform: Optional[str] = None
    reason: Optional[str] = None
    chain_length: Optional[int] = None
    attestation_security_level: Optional[str] = None
    keymint_security_level: Optional[str] = None
    device_locked: Optional[bool] = None
    verified_boot_state: Optional[str] = None
    nonce: Optional[str] = None
    revocation_checked: bool = False
    package_bound: bool = False
    signer_bound: bool = False
    attest_skipped: Optional[str] = None
    downgrade: bool = False
    mode: Optional[str] = None
    app_id: Optional[str] = None
    environment: Optional[str] = None
    receipt: Optional[str] = None
    risk_metric: Optional[int] = None
    risk_metric_age_h: Optional[int] = None
    device_check: Optional[str] = None
    play_integrity: Optional[Mapping[str, Any]] = None
    raw: Mapping[str, Any] = field(default_factory=dict, repr=False)


@dataclass(frozen=True)
class EventDocument:
    """Allow-listed view of an archived identification submission."""

    schema: int
    request_id: str
    occurred_at: datetime
    sdk_platform: str
    sdk_version: str
    ip_network: Optional[str] = None
    ip: Optional[Mapping[str, Any]] = None
    ip_error: Optional[str] = None
    risk: Optional[Mapping[str, Any]] = None
    attestation: Optional[Attestation] = None
    velocity: Optional[Mapping[str, Any]] = None
    raw: Mapping[str, Any] = field(default_factory=dict, repr=False)


@dataclass(frozen=True)
class EventRead(_Extensible):
    """The answer to :meth:`Events.get`: the event and what sits beside it.

    Attributes:
        event: The identification.
        has_document: Whether the archived submission can be read now: false
            until it has been archived, a few seconds after identification.
        consumed_at: When the event was first consumed, as the RFC 3339 string
            the API sent. ``None`` while it has not been.
        document: What Fingerly keeps of the submission, with no raw signals,
            user agent or address. ``None`` while ``has_document`` is false.
            :meth:`parse_document` gives a typed view.
        raw: The decoded response body.
    """

    event: EventObject
    has_document: bool
    consumed_at: Optional[str]
    document: Optional[Mapping[str, Any]]
    raw: Mapping[str, Any] = field(default_factory=dict, repr=False)

    def parse_document(self) -> Optional[EventDocument]:
        """Parses ``document`` into a typed :class:`EventDocument`, if present."""
        if self.document is None:
            return None
        return parse_document(self.document)


@dataclass(frozen=True)
class EventList:
    """One page of events, newest first: the answer to :meth:`Events.list`.

    Attributes:
        rows: The events on this page.
        page: The 1-based page number returned.
        page_size: Rows per page the server applied.
    """

    rows: list[EventObject]
    page: int
    page_size: int


@dataclass(frozen=True)
class Refusal(_Extensible):
    """The ``data`` of an ``identification.refused`` webhook.

    Attributes:
        request_id: Identifies the refused request.
        sdk_key_id: The SDK key the request was sent with.
        project_id: The key's project. ``None`` when the request named no key
            that exists.
        reason: Why the request was refused, a :class:`RefusalReason` value.
        status: The HTTP status the request was answered with.
        retry_after_seconds: When a rate refusal can be retried. ``None`` for
            any other reason.
        scope: Which limit refused the request, a :class:`RateLimitScope`
            value. ``None`` when none applies.
        suppressed: How many refusals of the same reason were folded into this
            one since the last one sent.
        raw: The decoded object.
    """

    request_id: str
    sdk_key_id: str
    project_id: Optional[str]
    reason: str
    status: int
    retry_after_seconds: Optional[int]
    scope: Optional[str]
    suppressed: int
    raw: Mapping[str, Any] = field(default_factory=dict, repr=False)


@dataclass(frozen=True)
class WebhookEvent(_Extensible):
    """One webhook delivery, read by :func:`parse_webhook`.

    ``data`` is an :class:`EventObject` for ``identification.completed`` and
    ``visitor.suspect``, a :class:`Refusal` for ``identification.refused``,
    and the decoded object as sent for any other type.

    Attributes:
        id: Identifies this webhook event; the same on every retry of it.
        type: What happened, a :class:`WebhookEventType` value.
        version: The envelope version.
        organization_id: The organization the event belongs to.
        environment: ``live`` or ``test``, a :class:`WebhookEnvironment`
            value.
        created_at: When the event happened, timezone-aware UTC.
        data: The payload, typed by ``type`` as above.
        raw: The decoded body.
    """

    id: str
    type: str
    version: int
    organization_id: str
    environment: str
    created_at: datetime
    data: Union[EventObject, Refusal, Mapping[str, Any]]
    raw: Mapping[str, Any] = field(default_factory=dict, repr=False)


@dataclass(frozen=True)
class DeviceCheckBits:
    """What Apple holds for the device behind an iOS event.

    The bits mean what you decided they mean; Fingerly never reads them.

    Attributes:
        found: False when Apple holds no bits for the device yet. Both bits
            are then False.
        bit0: The first bit.
        bit1: The second bit.
        last_update: When the bits last changed, as ``YYYY-MM``, or None when
            Apple holds no bits.
    """

    found: bool
    bit0: bool
    bit1: bool
    last_update: Optional[str] = None


@dataclass(frozen=True)
class DeviceCheckWriteResult:
    """The bits Apple accepted on a write.

    Attributes:
        bit0: The value set for the first bit, or None when it was left out.
        bit1: The value set for the second bit, or None when it was left out.
    """

    bit0: Optional[bool] = None
    bit1: Optional[bool] = None


@dataclass(frozen=True)
class ConsumeResult:
    """The answer to consuming an event.

    Attributes:
        request_id: The consumed event's request id.
        consumed_at: When it was consumed, as the RFC 3339 string the API sent.
        first: True when this call consumed it.
    """

    request_id: str
    consumed_at: str
    first: bool


@dataclass(frozen=True)
class VerifyResult:
    """The outcome of :meth:`Events.verify`.

    Attributes:
        ok: True when every check passed, and the event was consumed unless
            ``consume=False``.
        reason: A :class:`VerifyReason` member: ``VerifyReason.OK`` (``""``)
            when ``ok``; otherwise the first check that failed: ``not_found``,
            ``too_old``, ``tag_mismatch``, ``unidentifiable``, ``unscored`` or
            ``already_consumed``. It compares equal to those strings.
        event: The event read, or None only for ``not_found``. When its
            ``occurred_at`` was unreadable (reason ``too_old``),
            ``event.occurred_at`` is the earliest UTC ``datetime`` and
            ``event.raw`` holds what the API sent.
    """

    ok: bool
    reason: VerifyReason
    event: Optional[EventObject] = None


@dataclass(frozen=True)
class AIVerification:
    """Whether an AI agent's claimed identity was confirmed, and by which check.

    Attributes:
        method: ``signature``, ``ip_list``, ``reverse_dns`` or ``none``, an
            :class:`AIVerificationMethod` value.
        result: ``pass``, ``fail`` or ``not_attempted``, an
            :class:`AIVerificationResult` value.
    """

    method: str
    result: str


@dataclass(frozen=True)
class AIAgent:
    """The AI agent behind an agent sightings answer of kind ``ai_bot``.

    ``verification.result`` is ``AIVerificationResult.PASS`` (confirmed to
    come from the operator it names), ``AIVerificationResult.FAIL`` (the name
    is borrowed: the request did not come from that operator) or
    ``AIVerificationResult.NOT_ATTEMPTED`` with method
    ``AIVerificationMethod.NONE`` (it could not be confirmed; the name is only
    the client's claim). ``verification.method`` names which check confirmed
    it.

    Closed sets stay typed ``str`` like the other server fields, so a value a
    newer server adds still parses.

    ``id`` and ``provider`` are what code compares; ``name`` and
    ``provider_name`` are display text. ``id`` names a claim, not a verified
    identity, so a decision to let an agent in also checks that
    ``verification.result`` is ``AIVerificationResult.PASS``.

    Attributes:
        id: The agent identifier, an :class:`AIAgentId` value such as
            ``chatgpt-agent``. Present exactly when ``declared`` is true,
            otherwise None.
        name: The agent's label, display text such as ``ChatGPT agent``.
        provider: The provider identifier of the company that operates it,
            an :class:`AIProvider` value such as ``openai``. Present exactly
            when ``declared`` is true, otherwise None.
        provider_name: The provider's label, display text such as ``OpenAI``.
        purpose: What its traffic is for, an :class:`AIPurpose` value.
        runtime: Where it runs, an :class:`AIRuntime` value.
        declared: True when the agent named itself.
        verification: Whether its claim was confirmed, and by which check.
    """

    id: Optional[str]
    name: str
    provider: Optional[str]
    provider_name: str
    purpose: str
    runtime: str
    declared: bool
    verification: AIVerification


@dataclass(frozen=True)
class AgentSighting:
    """One request your server served, reported as raw input.

    Sent by :meth:`Agents.sightings`. Nothing is decided about the visitor
    before it is sent: the server classifies it.

    Attributes:
        user_agent: The ``User-Agent`` header as received, ``""`` when the
            request had none. At most 4096 bytes.
        client_ip: The visitor's address from infrastructure you trust: one
            IPv4 or IPv6 literal, never a forwarded list.
        host: The ``Host`` the request was sent to.
        method: The request method; the server reads ``GET`` when absent.
        signature: The ``Signature`` header, when the request had one.
        signature_input: The ``Signature-Input`` header, when it had one.
        signature_agent: The ``Signature-Agent`` header, when it had one.
        count: How many times this exact request was served since it was last
            reported, this one included; the server reads 1 when absent.
    """

    user_agent: str
    client_ip: str
    host: Optional[str] = None
    method: Optional[str] = None
    signature: Optional[str] = None
    signature_input: Optional[str] = None
    signature_agent: Optional[str] = None
    count: Optional[int] = None

    def to_wire(self) -> dict[str, Any]:
        """The JSON object the API reads, without the fields left unset."""
        wire: dict[str, Any] = {
            "user_agent": self.user_agent,
            "client_ip": self.client_ip,
        }
        for name in (
            "host",
            "method",
            "signature",
            "signature_input",
            "signature_agent",
            "count",
        ):
            value = getattr(self, name)
            if value is not None:
                wire[name] = value
        return wire


@dataclass(frozen=True)
class AgentAnswer:
    """What the server said sent one reported request.

    Compare ``visitor_kind`` with :class:`VisitorKind` members and
    ``ai.verification.result`` with :class:`AIVerificationResult` members.
    :data:`AGENT_UNKNOWN` is the answer for a request the server has not
    answered yet: serve it as usual.

    Attributes:
        ttl: Seconds the answer may be reused for the same user agent, address
            and ``Signature-Agent``; 0 for a request carrying ``Signature``
            and ``Signature-Input``.
        visitor_kind: ``human``, ``ai_bot``, ``automation`` or
            ``search_crawler``, kept as sent so a newer value still parses;
            ``""`` only on :data:`AGENT_UNKNOWN`.
        agent: The agent's name where the server knows it, such as ``GPTBot``.
        ai: The AI agent, present only when ``visitor_kind`` is
            ``VisitorKind.AI_BOT``.
    """

    ttl: int
    visitor_kind: str
    agent: Optional[str] = None
    ai: Optional[AIAgent] = None

    @property
    def known(self) -> bool:
        """False for :data:`AGENT_UNKNOWN`, True for a server answer."""
        return self is not AGENT_UNKNOWN


#: The answer when the server has not answered for a request yet, or it could
#: not be reported. Treat it as "serve as usual". Compare with ``is``.
AGENT_UNKNOWN = AgentAnswer(ttl=0, visitor_kind="")


@dataclass(frozen=True)
class AgentSightingsResult:
    """The server's answer to :meth:`Agents.sightings`.

    Attributes:
        rules_version: Names the classification rules. When it changes, every
            remembered answer is stale.
        items: One answer per reported request, in the order sent;
            :data:`AGENT_UNKNOWN` where the server's answer could not be read.
    """

    rules_version: str
    items: Sequence[AgentAnswer]


@_decoding
def parse_event(payload: Mapping[str, Any]) -> EventObject:
    """Builds an :class:`EventObject` from one decoded event object.

    Raises:
        FingerlyError: If a key the API always sends is missing or holds a
            value of the wrong type.
    """
    return EventObject(
        request_id=_string(payload, "request_id"),
        project_id=_string(payload, "project_id"),
        occurred_at=_instant(payload, "occurred_at"),
        environment=_string(payload, "environment"),
        origin=_nullable_string(payload, "origin"),
        tag=_nullable_string(payload, "tag"),
        state=_string(payload, "state"),
        state_reason=_nullable_string(payload, "state_reason"),
        page=_nullable(payload, "page", _parse_page),
        visitor=_parse_visitor(_object(payload, "visitor")),
        risk=_nullable(payload, "risk", _parse_risk),
        signals=_nullable(payload, "signals", _parse_signals),
        device=_parse_device(_object(payload, "device")),
        sdk=_parse_sdk(_object(payload, "sdk")),
        network=_nullable(payload, "network", _parse_network),
        velocity=_nullable(payload, "velocity", _parse_velocity),
        raw=payload,
    )


@_decoding
def parse_event_read(payload: Mapping[str, Any]) -> EventRead:
    """Builds an :class:`EventRead` from the answer to ``GET /events/{id}``.

    Raises:
        FingerlyError: If the answer or its event is unreadable.
    """
    return EventRead(
        event=parse_event(_object(payload, "event")),
        has_document=_boolean(payload, "has_document"),
        consumed_at=_nullable_string(payload, "consumed_at"),
        document=_nullable(payload, "document", lambda value: value),
        raw=payload,
    )


@_decoding
def parse_event_list(payload: Mapping[str, Any]) -> EventList:
    """Builds an :class:`EventList` from the answer to ``GET /events``.

    Raises:
        FingerlyError: If the page or any of its rows is unreadable.
    """
    return EventList(
        rows=[parse_event(_as_object(row, "rows")) for row in _array(payload, "rows")],
        page=_integer(payload, "page"),
        page_size=_integer(payload, "page_size"),
    )


@_decoding
def parse_refusal(payload: Mapping[str, Any]) -> Refusal:
    """Builds a :class:`Refusal` from an ``identification.refused`` payload."""
    return Refusal(
        request_id=_string(payload, "request_id"),
        sdk_key_id=_string(payload, "sdk_key_id"),
        project_id=_nullable_string(payload, "project_id"),
        reason=_string(payload, "reason"),
        status=_integer(payload, "status"),
        retry_after_seconds=_nullable_integer(payload, "retry_after_seconds"),
        scope=_nullable_string(payload, "scope"),
        suppressed=_integer(payload, "suppressed"),
        raw=payload,
    )


#: The webhook types whose ``data`` is the event object.
_EVENT_WEBHOOKS = frozenset(
    {WebhookEventType.IDENTIFICATION_COMPLETED, WebhookEventType.VISITOR_SUSPECT}
)


@_decoding
def parse_webhook_event(payload: Mapping[str, Any]) -> WebhookEvent:
    """Builds a :class:`WebhookEvent` from a decoded webhook body.

    Raises:
        FingerlyError: If the envelope, or the typed ``data`` of an
            identification webhook, is unreadable.
    """
    kind = _string(payload, "type")
    data: Union[EventObject, Refusal, Mapping[str, Any]]
    if kind in _EVENT_WEBHOOKS:
        data = parse_event(_object(payload, "data"))
    elif kind == WebhookEventType.IDENTIFICATION_REFUSED:
        data = parse_refusal(_object(payload, "data"))
    else:
        data = _object(payload, "data")
    return WebhookEvent(
        id=_string(payload, "id"),
        type=kind,
        version=_integer(payload, "version"),
        organization_id=_string(payload, "organization_id"),
        environment=_string(payload, "environment"),
        created_at=_instant(payload, "created_at"),
        data=data,
        raw=payload,
    )


@_decoding
def parse_agent_sightings(payload: Mapping[str, Any]) -> AgentSightingsResult:
    """Builds :class:`AgentSightingsResult` from a sightings answer.

    An item that cannot be read, such as one without an integer ``ttl`` or a
    string ``visitor_kind``, is :data:`AGENT_UNKNOWN` in its position, so the
    other answers still line up with the requests they answer.

    Raises:
        FingerlyError: If ``rules_version`` or ``items`` is missing.
    """
    rules_version = _require(payload, "rules_version", str)
    items = _require(payload, "items", list)
    return AgentSightingsResult(
        rules_version=rules_version,
        items=tuple(_agent_answer(item) for item in items),
    )


def _agent_answer(item: Any) -> AgentAnswer:
    """One answer of a sightings report, or :data:`AGENT_UNKNOWN` if unreadable."""
    if not isinstance(item, Mapping):
        return AGENT_UNKNOWN
    ttl = item.get("ttl")
    visitor_kind = item.get("visitor_kind")
    if (
        not isinstance(ttl, int)
        or isinstance(ttl, bool)
        or not isinstance(visitor_kind, str)
    ):
        return AGENT_UNKNOWN
    agent = item.get("agent")
    return AgentAnswer(
        ttl=ttl,
        visitor_kind=visitor_kind,
        agent=agent if isinstance(agent, str) and agent else None,
        ai=_parse_sighting_ai(item.get("ai")),
    )


@_decoding
def parse_consume(payload: Mapping[str, Any]) -> ConsumeResult:
    """Builds :class:`ConsumeResult` from a consume answer."""
    return ConsumeResult(
        request_id=_require(payload, "request_id", str),
        consumed_at=_require(payload, "consumed_at", str),
        first=_require(payload, "first", bool),
    )


_UNKNOWN_INSTANT = datetime.min.replace(tzinfo=timezone.utc)
_PLACEHOLDER_INSTANT = "0001-01-01T00:00:00Z"


@_decoding
def parse_verified_event(
    payload: Mapping[str, Any],
) -> tuple[EventObject, Optional[datetime]]:
    """Builds the event ``verify`` checks, tolerating what the checks judge.

    A missing or unreadable ``occurred_at`` reads as the earliest instant, so
    it becomes a failed age check instead of an exception. Every other key is
    read as :func:`parse_event_read` reads it.

    Returns:
        The event, and its ``occurred_at`` or None when it was unusable.
    """
    event = _object(payload, "event")
    occurred: Optional[datetime]
    try:
        occurred = parse_instant(event.get("occurred_at"))  # type: ignore[arg-type]
    except FingerlyError:
        occurred = None
    patched = dict(payload)
    patched["event"] = {**event, "occurred_at": _PLACEHOLDER_INSTANT}
    read = parse_event_read(patched)
    verified = replace(
        read.event,
        occurred_at=occurred if occurred is not None else _UNKNOWN_INSTANT,
        raw=event,
    )
    return verified, occurred


def failed_check(
    event: EventObject,
    occurred: Optional[datetime],
    now: datetime,
    max_age_seconds: int,
    tag: Optional[str],
) -> VerifyReason:
    """The first of ``verify``'s checks before consumption that fails, or ``""``.

    The order is fixed: age, tag, identifiability, scoring. The score's value,
    level and signals are never looked at.
    """
    if occurred is None or (now - occurred).total_seconds() > max_age_seconds:
        return VerifyReason.TOO_OLD
    if tag is not None and (event.tag or "") != tag:
        return VerifyReason.TAG_MISMATCH
    if not event.visitor.identifiable:
        return VerifyReason.UNIDENTIFIABLE
    if event.risk is None:
        return VerifyReason.UNSCORED
    return VerifyReason.OK


@_decoding
def parse_device_check_bits(payload: Mapping[str, Any]) -> DeviceCheckBits:
    """Builds :class:`DeviceCheckBits` from a query answer."""
    last_update = payload.get("last_update")
    return DeviceCheckBits(
        found=_require(payload, "found", bool),
        bit0=_require(payload, "bit0", bool),
        bit1=_require(payload, "bit1", bool),
        last_update=last_update
        if isinstance(last_update, str) and last_update
        else None,
    )


@_decoding
def parse_device_check_write(payload: Mapping[str, Any]) -> DeviceCheckWriteResult:
    """Builds :class:`DeviceCheckWriteResult` from a write answer."""
    bit0, bit1 = payload.get("bit0"), payload.get("bit1")
    return DeviceCheckWriteResult(
        bit0=bit0 if isinstance(bit0, bool) else None,
        bit1=bit1 if isinstance(bit1, bool) else None,
    )


def parse_instant(value: str) -> datetime:
    """Parses an RFC 3339 timestamp into a timezone-aware ``datetime``.

    ``datetime.fromisoformat`` only accepts a ``Z`` suffix from Python 3.11,
    and before 3.11 it accepts only 3 or 6 fractional digits, so the timestamp
    is normalised first.

    Raises:
        FingerlyError: If the value is not an RFC 3339 timestamp.
    """
    match = _INSTANT.match(value.strip()) if isinstance(value, str) else None
    if match is None:
        raise FingerlyError(f"Not an RFC 3339 timestamp: {value!r}")
    micros = (match.group("fraction") or "").ljust(6, "0")[:6]
    offset = (
        "+00:00"
        if match.group("sign") is None
        else f"{match.group('sign')}{match.group('hours')}:{match.group('minutes')}"
    )
    try:
        return datetime.fromisoformat(
            f"{match.group('date')}T{match.group('clock')}.{micros}{offset}"
        )
    except ValueError:
        # Shaped right, but no such instant, such as month 13.
        raise FingerlyError(f"Not an RFC 3339 timestamp: {value!r}") from None


@_decoding
def parse_document(payload: Mapping[str, Any]) -> EventDocument:
    """Builds an :class:`EventDocument` from an archived document mapping."""
    sdk_raw = payload.get("sdk")
    sdk: Mapping[str, Any] = sdk_raw if isinstance(sdk_raw, Mapping) else {}
    att_raw = payload.get("attestation")
    attestation = _parse_attestation(att_raw) if isinstance(att_raw, Mapping) else None
    schema = payload.get("schema")
    return EventDocument(
        schema=schema
        if isinstance(schema, int) and not isinstance(schema, bool)
        else 1,
        request_id=_require(payload, "request_id", str),
        occurred_at=parse_instant(_require(payload, "occurred_at", str)),
        sdk_platform=_text(sdk, "platform"),
        sdk_version=_text(sdk, "version"),
        ip_network=_optional(payload, "ip_network", str) or None,
        ip=_optional(payload, "ip", Mapping),
        ip_error=_optional(payload, "ip_error", str),
        risk=_optional(payload, "risk", Mapping),
        attestation=attestation,
        velocity=_optional(payload, "velocity", Mapping),
        raw=payload,
    )


def _parse_attestation(payload: Mapping[str, Any]) -> Attestation:
    """Builds an :class:`Attestation` from an archived attestation mapping."""
    play = payload.get("play_integrity")
    return Attestation(
        state=_require(payload, "state", str),
        status=_require(payload, "status", str),
        platform=_optional(payload, "platform", str),
        reason=_optional(payload, "reason", str),
        chain_length=_optional(payload, "chain_length", int),
        attestation_security_level=_optional(
            payload, "attestation_security_level", str
        ),
        keymint_security_level=_optional(payload, "keymint_security_level", str),
        device_locked=_optional(payload, "device_locked", bool),
        verified_boot_state=_optional(payload, "verified_boot_state", str),
        nonce=_optional(payload, "nonce", str),
        revocation_checked=_flag(payload, "revocation_checked"),
        package_bound=_flag(payload, "package_bound"),
        signer_bound=_flag(payload, "signer_bound"),
        attest_skipped=_optional(payload, "attest_skipped", str),
        downgrade=_flag(payload, "downgrade"),
        mode=_optional(payload, "mode", str),
        app_id=_optional(payload, "app_id", str),
        environment=_optional(payload, "environment", str),
        receipt=_optional(payload, "receipt", str),
        risk_metric=_optional(payload, "risk_metric", int),
        risk_metric_age_h=_optional(payload, "risk_metric_age_h", int),
        device_check=_optional(payload, "device_check", str),
        play_integrity=play if isinstance(play, Mapping) else None,
        raw=payload,
    )


def _parse_sighting_ai(payload: Any) -> Optional[AIAgent]:
    """Builds the :class:`AIAgent` of a sightings answer, or None when absent.

    Lenient, as the rest of a sightings answer is: values are kept as sent, so
    an unknown identifier, purpose, runtime or verification value parses.
    ``id`` and ``provider`` are None when absent, as they are for an
    undeclared agent.
    """
    if not isinstance(payload, Mapping):
        return None
    verification_raw = payload.get("verification")
    verification: Mapping[str, Any] = (
        verification_raw if isinstance(verification_raw, Mapping) else {}
    )
    return AIAgent(
        id=_optional(payload, "id", str),
        name=_text(payload, "name"),
        provider=_optional(payload, "provider", str),
        provider_name=_text(payload, "provider_name"),
        purpose=_text(payload, "purpose"),
        runtime=_text(payload, "runtime"),
        declared=_flag(payload, "declared"),
        verification=AIVerification(
            method=_text(verification, "method"),
            result=_text(verification, "result"),
        ),
    )


def _parse_page(payload: Mapping[str, Any]) -> EventPage:
    return EventPage(host=_string(payload, "host"), path=_string(payload, "path"))


def _parse_visitor(payload: Mapping[str, Any]) -> EventVisitor:
    return EventVisitor(
        id=_nullable_string(payload, "id"),
        kind=_string(payload, "kind"),
        identifiable=_boolean(payload, "identifiable"),
        is_new=_boolean(payload, "is_new"),
        confidence=_integer(payload, "confidence"),
        first_seen_at=_nullable_instant(payload, "first_seen_at"),
        last_seen_at=_nullable_instant(payload, "last_seen_at"),
        ai=_nullable(payload, "ai", _parse_ai),
    )


def _parse_ai(payload: Mapping[str, Any]) -> EventAI:
    verification = _object(payload, "verification")
    return EventAI(
        id=_nullable_string(payload, "id"),
        name=_string(payload, "name"),
        provider=_nullable_string(payload, "provider"),
        provider_name=_string(payload, "provider_name"),
        purpose=_string(payload, "purpose"),
        runtime=_string(payload, "runtime"),
        declared=_boolean(payload, "declared"),
        verification=EventAIVerification(
            method=_string(verification, "method"),
            result=_string(verification, "result"),
        ),
    )


def _parse_risk(payload: Mapping[str, Any]) -> EventRisk:
    return EventRisk(
        score=_integer(payload, "score"),
        level=_string(payload, "level"),
        threshold=_nullable_integer(payload, "threshold"),
    )


def _parse_signals(payload: Mapping[str, Any]) -> EventSignals:
    """Builds :class:`EventSignals`: every known group is a required key, and a
    group this release does not know goes to ``others``.
    """
    known = {name: _nullable(payload, name, _parse_group) for name in _GROUPS}
    others = {
        name: None if entry is None else _parse_group(_as_object(entry, name))
        for name, entry in payload.items()
        if name not in _GROUP_SET
    }
    return EventSignals(**known, others=others)


def _parse_group(payload: Mapping[str, Any]) -> EventSignalGroup:
    return EventSignalGroup(
        result=_string(payload, "result"),
        confidence=_nullable_string(payload, "confidence"),
        partial=_boolean(payload, "partial"),
        reason=_nullable_string(payload, "reason"),
        fired=tuple(
            _parse_fired(_as_object(row, "fired")) for row in _array(payload, "fired")
        ),
    )


def _parse_fired(payload: Mapping[str, Any]) -> EventFiredSignal:
    return EventFiredSignal(
        signal=_string(payload, "signal"),
        weight=_integer(payload, "weight"),
        confidence=_nullable_string(payload, "confidence"),
    )


def _parse_device(payload: Mapping[str, Any]) -> EventDevice:
    return EventDevice(
        platform=_string(payload, "platform"),
        kind=_nullable_string(payload, "kind"),
        os=_nullable_string(payload, "os"),
        agent=_nullable(
            payload,
            "agent",
            lambda agent: EventDeviceAgent(
                name=_string(agent, "name"),
                version=_nullable_string(agent, "version"),
            ),
        ),
    )


def _parse_sdk(payload: Mapping[str, Any]) -> EventSDK:
    return EventSDK(
        platform=_string(payload, "platform"),
        version=_string(payload, "version"),
        key_id=_string(payload, "key_id"),
    )


def _parse_network(payload: Mapping[str, Any]) -> EventNetwork:
    return EventNetwork(
        ip_network=_string(payload, "ip_network"),
        asn=_nullable(
            payload,
            "asn",
            lambda asn: EventASN(
                number=_integer(asn, "number"), name=_nullable_string(asn, "name")
            ),
        ),
        location=_nullable(
            payload,
            "location",
            lambda location: EventLocation(
                country_code=_string(location, "country_code"),
                country_name=_string(location, "country_name"),
            ),
        ),
        anonymity=_nullable_string(payload, "anonymity"),
    )


def _parse_velocity(payload: Mapping[str, Any]) -> EventVelocity:
    return EventVelocity(
        minutes_5=_parse_window(_object(payload, "minutes_5")),
        hours_1=_parse_window(_object(payload, "hours_1")),
        hours_24=_parse_window(_object(payload, "hours_24")),
    )


def _parse_window(payload: Mapping[str, Any]) -> EventVelocityWindow:
    return EventVelocityWindow(
        events=_nullable_integer(payload, "events"),
        ip_events=_nullable_integer(payload, "ip_events"),
        distinct_networks=_nullable_integer(payload, "distinct_networks"),
        distinct_countries=_nullable_integer(payload, "distinct_countries"),
    )


# Strict readers for the event object: every key is present, a nullable one
# holds null or its type, and anything else is an unreadable answer.


def _key(payload: Mapping[str, Any], name: str) -> Any:
    if name not in payload:
        raise FingerlyError(f"The Fingerly API response is missing {name!r}")
    return payload[name]


def _unreadable(name: str) -> FingerlyError:
    return FingerlyError(f"The Fingerly API response has an unreadable {name!r}")


def _string(payload: Mapping[str, Any], name: str) -> str:
    value = _key(payload, name)
    if not isinstance(value, str):
        raise _unreadable(name)
    return value


def _nullable_string(payload: Mapping[str, Any], name: str) -> Optional[str]:
    value = _key(payload, name)
    if value is not None and not isinstance(value, str):
        raise _unreadable(name)
    return value


def _is_integer(value: Any) -> bool:
    return isinstance(value, int) and not isinstance(value, bool)


def _integer(payload: Mapping[str, Any], name: str) -> int:
    value = _key(payload, name)
    if not _is_integer(value):
        raise _unreadable(name)
    return int(value)


def _nullable_integer(payload: Mapping[str, Any], name: str) -> Optional[int]:
    value = _key(payload, name)
    if value is None:
        return None
    if not _is_integer(value):
        raise _unreadable(name)
    return int(value)


def _boolean(payload: Mapping[str, Any], name: str) -> bool:
    value = _key(payload, name)
    if not isinstance(value, bool):
        raise _unreadable(name)
    return value


def _instant(payload: Mapping[str, Any], name: str) -> datetime:
    return parse_instant(_string(payload, name))


def _nullable_instant(payload: Mapping[str, Any], name: str) -> Optional[datetime]:
    value = _nullable_string(payload, name)
    return None if value is None else parse_instant(value)


def _as_object(value: Any, name: str) -> Mapping[str, Any]:
    if not isinstance(value, Mapping):
        raise _unreadable(name)
    return value


def _object(payload: Mapping[str, Any], name: str) -> Mapping[str, Any]:
    return _as_object(_key(payload, name), name)


def _nullable(
    payload: Mapping[str, Any],
    name: str,
    build: Callable[[Mapping[str, Any]], _Parsed],
) -> Optional[_Parsed]:
    value = _key(payload, name)
    return None if value is None else build(_as_object(value, name))


def _array(payload: Mapping[str, Any], name: str) -> list[Any]:
    value = _key(payload, name)
    if not isinstance(value, list):
        raise _unreadable(name)
    return value


# Lenient readers for the answers outside the event object (sightings, the
# archived document), which keep a wrong-typed optional field as absent.


def _optional(payload: Mapping[str, Any], name: str, kind: type) -> Any:
    """Reads a field the API may leave out, or None.

    A value of another type is dropped too, so a field never holds anything
    but the type it is declared with; ``raw`` still has what was sent.
    """
    value = payload.get(name)
    if isinstance(value, bool) and kind is not bool:
        return None
    return value if isinstance(value, kind) else None


def _text(payload: Mapping[str, Any], name: str) -> str:
    """Reads a string field, or ``""`` when it is absent or not a string."""
    value = payload.get(name)
    return value if isinstance(value, str) else ""


def _flag(payload: Mapping[str, Any], name: str) -> bool:
    """Reads a boolean field; anything but ``true`` is False."""
    return payload.get(name) is True


def _require(payload: Mapping[str, Any], name: str, kind: type) -> Any:
    """Reads a field the API always sends.

    Raises:
        FingerlyError: If the field is absent or of the wrong type. Defaulting
            it would hand the caller a fabricated identity to act on.
    """
    value = payload.get(name)
    if not isinstance(value, kind):
        raise FingerlyError(f"The Fingerly API response is missing {name!r}")
    return value
