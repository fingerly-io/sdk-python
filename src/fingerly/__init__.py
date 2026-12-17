"""Server-side Fingerly SDK: event reads, webhook verification and agent sightings.

Two clients share one API: :class:`Fingerly` for synchronous code such as
Django and Flask, and :class:`AsyncFingerly` for asyncio code such as FastAPI
and Starlette.

Example:
    >>> from fingerly import Fingerly
    >>> fingerly = Fingerly(secret_key=os.environ["FINGERLY_SECRET_KEY"])
    >>> event = fingerly.events.get("01a0a84b-e6a2-7c09-9f51-0b3d7a26c8e4")
"""

from __future__ import annotations

from ._client import (
    Agents,
    AsyncAgents,
    AsyncDeviceCheck,
    AsyncEvents,
    AsyncFingerly,
    DeviceCheck,
    Events,
    Fingerly,
)
from ._enums import (
    AIPurpose,
    AIRuntime,
    AIVerificationMethod,
    AIVerificationResult,
    AnonymityNetwork,
    AttestationState,
    AttestationStatus,
    AttestSkippedReason,
    BillingStatus,
    Browser,
    Confidence,
    DeviceKind,
    Environment,
    EventState,
    OperatingSystem,
    Platform,
    RateLimitScope,
    RefusalReason,
    RiskSource,
    SdkPlatform,
    Signal,
    SuspectLevel,
    VerifyReason,
    VisitorKind,
    WebhookEnvironment,
    WebhookEventType,
)
from ._errors import (
    FingerlyAPIError,
    FingerlyConnectionError,
    FingerlyDeviceCheckError,
    FingerlyError,
    FingerlyEventAlreadyConsumedError,
    FingerlyEventPendingError,
    FingerlyTimeoutError,
)
from ._models import (
    AGENT_UNKNOWN,
    SIGNAL_NAMES,
    AgentAnswer,
    AgentSighting,
    AgentSightingsResult,
    AIAgent,
    AIVerification,
    Attestation,
    ConsumeResult,
    DeviceCheckBits,
    DeviceCheckWriteResult,
    Event,
    EventDocument,
    EventPage,
    EventTrigger,
    VerifyResult,
)
from ._proxy import FingerlyProxy, ProxyRequest
from ._sightings import AgentSightings, AsyncAgentSightings
from ._sightings_middleware import SightingsASGI, SightingsWSGI
from ._version import __version__
from ._webhooks import verify_webhook

__all__ = [
    "AGENT_UNKNOWN",
    "SIGNAL_NAMES",
    "AIAgent",
    "AIPurpose",
    "AIRuntime",
    "AIVerification",
    "AIVerificationMethod",
    "AIVerificationResult",
    "AgentAnswer",
    "AgentSighting",
    "AgentSightings",
    "AgentSightingsResult",
    "Agents",
    "AnonymityNetwork",
    "AsyncAgentSightings",
    "AsyncAgents",
    "AsyncDeviceCheck",
    "AsyncEvents",
    "AsyncFingerly",
    "AttestSkippedReason",
    "Attestation",
    "AttestationState",
    "AttestationStatus",
    "BillingStatus",
    "Browser",
    "Confidence",
    "ConsumeResult",
    "DeviceCheck",
    "DeviceCheckBits",
    "DeviceCheckWriteResult",
    "DeviceKind",
    "Environment",
    "Event",
    "EventDocument",
    "EventPage",
    "EventState",
    "EventTrigger",
    "Events",
    "Fingerly",
    "FingerlyAPIError",
    "FingerlyConnectionError",
    "FingerlyDeviceCheckError",
    "FingerlyError",
    "FingerlyEventAlreadyConsumedError",
    "FingerlyEventPendingError",
    "FingerlyProxy",
    "FingerlyTimeoutError",
    "OperatingSystem",
    "Platform",
    "ProxyRequest",
    "RateLimitScope",
    "RefusalReason",
    "RiskSource",
    "SdkPlatform",
    "SightingsASGI",
    "SightingsWSGI",
    "Signal",
    "SuspectLevel",
    "VerifyReason",
    "VerifyResult",
    "VisitorKind",
    "WebhookEnvironment",
    "WebhookEventType",
    "__version__",
    "verify_webhook",
]
