"""Named constants for the closed string sets the API and webhooks use.

Every member is a ``str``: it compares equal to, and hashes like, the raw
value, so ``event.suspect_level == SuspectLevel.HIGH`` and
``Signal.TOR in {"tor"}`` both hold. ``str()`` and f-strings give the raw
value on every supported Python, not ``"SuspectLevel.HIGH"``.

The models keep these fields typed ``str`` and hold the value exactly as the
API sent it, so a value a newer server adds parses instead of raising. Compare
against the members; do not convert with ``SuspectLevel(value)``, which raises
``ValueError`` for a value this release does not know.
"""

from __future__ import annotations

from enum import Enum


class _StrEnum(str, Enum):
    """A ``str`` enum whose text is its value on every Python from 3.9."""

    def __str__(self) -> str:
        return str.__str__(self)

    def __format__(self, format_spec: str) -> str:
        return str.__format__(str.__str__(self), format_spec)


class Signal(_StrEnum):
    """Risk signal and signal-group identifiers.

    One type names both, since some names are both a signal and a group (such
    as ``DEVICE_FARM``). The groups (such as ``VPN``, ``BOT`` or
    ``ATTESTATION_FAILED``) are the keys of ``EventObject.signals``, and
    ``EventFiredSignal.signal`` is a signal that counted in one of them (such
    as ``VPN_PUBLIC``).
    """

    TOR = "tor"
    DATACENTER_PROXY = "datacenter_proxy"
    PROXY = "proxy"
    DATACENTER_IP = "datacenter_ip"
    RESIDENTIAL_PROXY = "residential_proxy"
    RESIDENTIAL_PROXY_LOW_CONFIDENCE = "residential_proxy_low_confidence"
    RESIDENTIAL_PROXY_MEDIUM_CONFIDENCE = "residential_proxy_medium_confidence"
    RESIDENTIAL_PROXY_HIGH_CONFIDENCE = "residential_proxy_high_confidence"
    VPN = "vpn"
    VPN_PUBLIC = "vpn_public"
    VPN_RELAY = "vpn_relay"
    VPN_MOBILE = "vpn_mobile"
    VPN_OS_MISMATCH = "vpn_os_mismatch"
    VPN_LOW_CONFIDENCE = "vpn_low_confidence"
    VPN_MEDIUM_CONFIDENCE = "vpn_medium_confidence"
    VPN_HIGH_CONFIDENCE = "vpn_high_confidence"
    IP_BLOCKLIST = "ip_blocklist"
    IP_BLOCKLIST_EMAIL_SPAM = "ip_blocklist_email_spam"
    IP_BLOCKLIST_ATTACK_SOURCE = "ip_blocklist_attack_source"
    IP_REPUTATION = "ip_reputation"
    IP_ABUSER = "ip_abuser"
    NETWORK_ANOMALY = "network_anomaly"
    BOGON_IP = "bogon_ip"
    ANYCAST_IP = "anycast_ip"
    LOCATION_SPOOFING = "location_spoofing"
    GEO_MISMATCH = "geo_mismatch"
    IOS_SIMULATOR = "ios_simulator"
    SIMULATOR = "simulator"
    ANDROID_EMULATOR = "android_emulator"
    EMULATOR = "emulator"
    VIRTUAL_MACHINE = "virtual_machine"
    JAILBROKEN_DEVICE = "jailbroken_device"
    JAILBREAK = "jailbreak"
    ROOTED_DEVICE = "rooted_device"
    ROOT_APPS = "root_apps"
    BOOTLOADER_UNLOCKED = "bootloader_unlocked"
    PLAY_DEVICE_INTEGRITY_FAILED = "play_device_integrity_failed"
    CLONED_APP = "cloned_app"
    APP_CLONER = "app_cloner"
    PLAY_APP_UNRECOGNIZED = "play_app_unrecognized"
    DEVICE_FARM = "device_farm"
    REPEATED_REINSTALL = "repeated_reinstall"
    DEVICE_ACTIVITY_HIGH = "device_activity_high"
    DEVICE_ACTIVITY_VERY_HIGH = "device_activity_very_high"
    MITM_ATTACK = "mitm_attack"
    INSTRUMENTATION_DETECTED = "instrumentation_detected"
    INSTRUMENTATION = "instrumentation"
    BROWSER_TAMPERING = "browser_tampering"
    TAMPERING = "tampering"
    ANTIDETECT_BROWSER = "antidetect_browser"
    FINGERPRINT_SUPPRESSED = "fingerprint_suppressed"
    IDENTITY_OBFUSCATED = "identity_obfuscated"
    DEVELOPER_TOOLS = "developer_tools"
    REMOTE_CONTROL = "remote_control"
    BOT = "bot"
    AUTOMATION = "automation"
    BAD_BOT = "bad_bot"
    AI_SPOOFED = "ai_spoofed"
    FETCH_METADATA_MISSING = "fetch_metadata_missing"
    WEB_TICKET_MISSING = "web_ticket_missing"
    WEB_TICKET_INVALID = "web_ticket_invalid"
    HIGH_ACTIVITY = "high_activity"
    INCOGNITO_MODE = "incognito_mode"
    INCOGNITO = "incognito"
    PRIVATE_RECURRENCE = "private_recurrence"
    PRIVACY_SETTINGS = "privacy_settings"
    EMBEDDED_WEB_VIEW = "embedded_web_view"
    ACTIVE_CALL = "active_call"
    ATTESTATION_MISSING = "attestation_missing"
    ATTESTATION_FAILED = "attestation_failed"
    ATTESTATION_DOWNGRADE = "attestation_downgrade"
    DEVICE_INCONSISTENT = "device_inconsistent"
    REPORT_INCOMPLETE = "report_incomplete"
    PROBE_ERRORS = "probe_errors"
    CUSTOM_ROOT_CA = "custom_root_ca"
    SECONDARY_USER_PROFILE = "secondary_user_profile"
    PRIVATE_PROFILE = "private_profile"


class SuspectLevel(_StrEnum):
    """The band ``EventRisk.level`` puts the score in."""

    LOW = "low"
    MEDIUM = "medium"
    HIGH = "high"


class Confidence(_StrEnum):
    """How sure a detection is, as in ``EventSignalGroup.confidence`` and
    ``EventFiredSignal.confidence``.
    """

    LOW = "low"
    MEDIUM = "medium"
    HIGH = "high"


class CheckResult(_StrEnum):
    """The ``result`` of one group in ``EventObject.signals``.

    - ``FOUND``: at least one signal of the group counts; ``fired`` lists
      them.
    - ``NOT_FOUND``: at least one signal of the group was checked and none
      fired. It means checked and not found, not proven absent.
    - ``NOT_CHECKED``: no signal of the group could be checked on this event;
      ``reason`` says why.
    """

    FOUND = "found"
    NOT_FOUND = "not_found"
    NOT_CHECKED = "not_checked"


class CheckReason(_StrEnum):
    """Why a group in ``EventObject.signals`` was not checked: its ``reason``.

    - ``NO_HISTORY``: the group needs request history and none could be read.
    - ``LEARNING``: the group needs the project's learned baseline, which is
      not active yet.
    - ``NOT_IN_REPORT``: the evidence the group needs is not in this event.
    - ``NOT_SUPPORTED``: Fingerly does not check this group on the event's
      platform yet.

    The server may add reasons, so ``EventSignalGroup.reason`` stays a plain string:
    compare it with these members and treat any other value as not checked.
    """

    NO_HISTORY = "no_history"
    LEARNING = "learning"
    NOT_IN_REPORT = "not_in_report"
    NOT_SUPPORTED = "not_supported"


class EventState(_StrEnum):
    """How far a submission has got, as in ``EventObject.state``.

    A read returns an ``ENRICHED`` or ``UNAVAILABLE`` event. An event the
    server has not recorded yet has no state: the read answers
    ``event_pending``, which this SDK raises as ``FingerlyEventPendingError``.
    """

    ENRICHED = "enriched"
    UNAVAILABLE = "unavailable"


class StateReason(_StrEnum):
    """Why an event is ``unavailable``: ``EventObject.state_reason``.

    ``None`` when the state is ``enriched``. The server may add reasons, so
    treat any other value as unavailable.

    - ``NO_IP_DATABASE``: no address database is configured.
    - ``CLIENT_ADDRESS_UNUSABLE``: the request's address could not be used.
    - ``IP_DATABASE_NOT_LOADED``: the address database was not loaded yet.
    - ``IP_DATABASE_RECORD_UNREADABLE``: the address's record could not be
      read.
    - ``NO_ENRICHER_CONFIGURED``: nothing is configured to look the address
      up.
    - ``UNKNOWN``: another reason.
    """

    NO_IP_DATABASE = "no-ip-database"
    CLIENT_ADDRESS_UNUSABLE = "client-address-unusable"
    IP_DATABASE_NOT_LOADED = "ip-database-not-loaded"
    IP_DATABASE_RECORD_UNREADABLE = "ip-database-record-unreadable"
    NO_ENRICHER_CONFIGURED = "no-enricher-configured"
    UNKNOWN = "unknown"


class Environment(_StrEnum):
    """The key environment an event was recorded in: ``EventObject.environment``."""

    PRODUCTION = "production"
    STAGING = "staging"
    DEVELOPMENT = "development"


class VisitorKind(_StrEnum):
    """What sort of client made the request, as in ``EventVisitor.kind``.

    - ``UNKNOWN``: only in an agent sightings answer: a request the server
      could not use; ttl 0, never remembered. An event never carries it.
    """

    HUMAN = "human"
    AI_BOT = "ai_bot"
    AUTOMATION = "automation"
    SEARCH_CRAWLER = "search_crawler"
    UNKNOWN = "unknown"


class AIAgentId(_StrEnum):
    """The agent identifiers ``AIAgent.id`` holds, one per known AI agent.

    Code compares ``AIAgent.id`` with these, never ``AIAgent.name``, which is
    display text and may change. An identifier names a claim, not a verified
    identity: a decision to let an agent in also checks that
    ``AIAgent.verification.result`` is ``AIVerificationResult.PASS``. The
    ``ai_agent`` filter of ``events.list`` takes the same values.

    - ``GPTBOT``: GPTBot, from OpenAI.
    - ``OAI_SEARCHBOT``: OAI-SearchBot, from OpenAI.
    - ``CHATGPT_USER``: ChatGPT-User, from OpenAI.
    - ``CHATGPT_AGENT``: ChatGPT agent, from OpenAI.
    - ``CLAUDE_AGENT``: Claude-Agent, from Anthropic.
    - ``CLAUDE_USER``: Claude-User, from Anthropic.
    - ``CLAUDE_SEARCHBOT``: Claude-SearchBot, from Anthropic.
    - ``CLAUDEBOT``: ClaudeBot, from Anthropic.
    - ``CLAUDE_WEB``: Claude-Web, from Anthropic.
    - ``ANTHROPIC_AI``: Anthropic-AI, from Anthropic.
    - ``GOOGLE_AGENT``: Google-Agent, from Google.
    - ``GOOGLE_NOTEBOOKLM``: Google-NotebookLM, from Google.
    - ``GEMINI_DEEP_RESEARCH``: Gemini-Deep-Research, from Google.
    - ``GOOGLE_CLOUDVERTEXBOT``: Google-CloudVertexBot, from Google.
    - ``PERPLEXITY_USER``: Perplexity-User, from Perplexity.
    - ``PERPLEXITYBOT``: PerplexityBot, from Perplexity.
    - ``META_EXTERNALFETCHER``: Meta-ExternalFetcher, from Meta.
    - ``META_EXTERNALAGENT``: Meta-ExternalAgent, from Meta.
    - ``META_WEBINDEXER``: Meta-WebIndexer, from Meta.
    - ``AMZN_USER``: Amzn-User, from Amazon.
    - ``AMZN_SEARCHBOT``: Amzn-SearchBot, from Amazon.
    - ``AMAZONBOT``: Amazonbot, from Amazon.
    - ``MISTRALAI_USER``: MistralAI-User, from Mistral AI.
    - ``DUCKASSISTBOT``: DuckAssistBot, from DuckDuckGo.
    - ``BYTESPIDER``: Bytespider, from ByteDance.
    - ``CCBOT``: CCBot, from Common Crawl.
    - ``YOUBOT``: YouBot, from You.com.
    - ``DIFFBOT``: Diffbot, from Diffbot.
    - ``COHERE_AI``: Cohere-AI, from Cohere.
    - ``TIMPIBOT``: Timpibot, from Timpi.
    - ``OMGILI``: Omgili, from Webz.io.
    - ``IMAGESIFTBOT``: ImagesiftBot, from ImageSift.
    - ``AI2BOT``: AI2Bot, from the Allen Institute for AI.
    - ``BROWSERBASE``: Browserbase, the hosted browser platform itself.
    - ``ANCHOR_BROWSER``: Anchor Browser, the hosted browser platform itself.
    """

    GPTBOT = "gptbot"
    OAI_SEARCHBOT = "oai-searchbot"
    CHATGPT_USER = "chatgpt-user"
    CHATGPT_AGENT = "chatgpt-agent"
    CLAUDE_AGENT = "claude-agent"
    CLAUDE_USER = "claude-user"
    CLAUDE_SEARCHBOT = "claude-searchbot"
    CLAUDEBOT = "claudebot"
    CLAUDE_WEB = "claude-web"
    ANTHROPIC_AI = "anthropic-ai"
    GOOGLE_AGENT = "google-agent"
    GOOGLE_NOTEBOOKLM = "google-notebooklm"
    GEMINI_DEEP_RESEARCH = "gemini-deep-research"
    GOOGLE_CLOUDVERTEXBOT = "google-cloudvertexbot"
    PERPLEXITY_USER = "perplexity-user"
    PERPLEXITYBOT = "perplexitybot"
    META_EXTERNALFETCHER = "meta-externalfetcher"
    META_EXTERNALAGENT = "meta-externalagent"
    META_WEBINDEXER = "meta-webindexer"
    AMZN_USER = "amzn-user"
    AMZN_SEARCHBOT = "amzn-searchbot"
    AMAZONBOT = "amazonbot"
    MISTRALAI_USER = "mistralai-user"
    DUCKASSISTBOT = "duckassistbot"
    BYTESPIDER = "bytespider"
    CCBOT = "ccbot"
    YOUBOT = "youbot"
    DIFFBOT = "diffbot"
    COHERE_AI = "cohere-ai"
    TIMPIBOT = "timpibot"
    OMGILI = "omgili"
    IMAGESIFTBOT = "imagesiftbot"
    AI2BOT = "ai2bot"
    BROWSERBASE = "browserbase"
    ANCHOR_BROWSER = "anchor-browser"


class AIProvider(_StrEnum):
    """The provider identifiers ``AIAgent.provider`` holds, one per operator.

    Code compares ``AIAgent.provider`` with these, never
    ``AIAgent.provider_name``, which is display text. The ``ai_provider``
    filter of ``events.list`` takes the same values.

    - ``OPENAI``: OpenAI.
    - ``ANTHROPIC``: Anthropic.
    - ``GOOGLE``: Google.
    - ``PERPLEXITY``: Perplexity.
    - ``META``: Meta.
    - ``AMAZON``: Amazon.
    - ``MISTRAL_AI``: Mistral AI.
    - ``DUCKDUCKGO``: DuckDuckGo.
    - ``BYTEDANCE``: ByteDance.
    - ``COMMON_CRAWL``: Common Crawl.
    - ``YOU_COM``: You.com.
    - ``DIFFBOT``: Diffbot.
    - ``COHERE``: Cohere.
    - ``TIMPI``: Timpi.
    - ``WEBZ_IO``: Webz.io.
    - ``IMAGESIFT``: ImageSift.
    - ``ALLEN_INSTITUTE_FOR_AI``: Allen Institute for AI.
    - ``BROWSERBASE``: Browserbase.
    - ``ANCHOR_BROWSER``: Anchor Browser.
    """

    OPENAI = "openai"
    ANTHROPIC = "anthropic"
    GOOGLE = "google"
    PERPLEXITY = "perplexity"
    META = "meta"
    AMAZON = "amazon"
    MISTRAL_AI = "mistral-ai"
    DUCKDUCKGO = "duckduckgo"
    BYTEDANCE = "bytedance"
    COMMON_CRAWL = "common-crawl"
    YOU_COM = "you-com"
    DIFFBOT = "diffbot"
    COHERE = "cohere"
    TIMPI = "timpi"
    WEBZ_IO = "webz-io"
    IMAGESIFT = "imagesift"
    ALLEN_INSTITUTE_FOR_AI = "allen-institute-for-ai"
    BROWSERBASE = "browserbase"
    ANCHOR_BROWSER = "anchor-browser"


class AIPurpose(_StrEnum):
    """What an AI agent's operator says its traffic is for, ``AIAgent.purpose``.

    - ``TRAINING``: collecting content to train models.
    - ``SEARCH``: indexing for an AI answer or search product.
    - ``USER_FETCH``: reading a page a person asked an assistant to read.
    - ``AGENT``: driving a browser on a person's behalf.
    """

    TRAINING = "training"
    SEARCH = "search"
    USER_FETCH = "user_fetch"
    AGENT = "agent"


class AIRuntime(_StrEnum):
    """Where an AI agent runs, ``AIAgent.runtime``.

    ``PROVIDER_CLOUD`` is the operator's own infrastructure,
    ``HOSTED_BROWSER`` a third party's cloud browser and ``USER_DEVICE`` a
    person's own browser.
    """

    PROVIDER_CLOUD = "provider_cloud"
    HOSTED_BROWSER = "hosted_browser"
    USER_DEVICE = "user_device"


class AIVerificationMethod(_StrEnum):
    """Which check confirmed an AI agent's claim, ``AIVerification.method``.

    ``SIGNATURE``, ``IP_LIST``, ``REVERSE_DNS`` or ``NONE`` (it could not be
    confirmed).
    """

    SIGNATURE = "signature"
    IP_LIST = "ip_list"
    REVERSE_DNS = "reverse_dns"
    NONE = "none"


class AIVerificationResult(_StrEnum):
    """Whether an AI agent's claim was confirmed, ``AIVerification.result``.

    ``PASS`` (it comes from the operator it names), ``FAIL`` (the name is
    borrowed: it did not come from that operator) or ``NOT_ATTEMPTED`` (it
    could not be confirmed; the name is only the client's claim).
    """

    PASS = "pass"  # noqa: S105 (a verification outcome, not a password)
    FAIL = "fail"
    NOT_ATTEMPTED = "not_attempted"


class AttestationState(_StrEnum):
    """The server's single hardware attestation verdict, ``Attestation.state``."""

    ATTESTED = "attested"
    NOT_ATTESTED = "not_attested"
    FAILED = "failed"


class AttestationStatus(_StrEnum):
    """The detail behind the verdict, ``Attestation.status``."""

    VERIFIED = "verified"
    INDETERMINATE = "indeterminate"
    INVALID = "invalid"
    ABSENT = "absent"
    UNCONFIGURED = "unconfigured"


class AttestSkippedReason(_StrEnum):
    """The app's own reason for sending no attestation, ``Attestation.attest_skipped``.

    Diagnostic only; it never lowers the score.

    - ``NOT_OFFERED``: the challenge offered no attestation: on iOS the SDK
      key has no Apple app ID for App Attest, on Android the app's transport
      returned no challenge offer.
    - ``UNSUPPORTED``: the device cannot make an attested key: App Attest is
      not supported on the iOS device, or Android is older than 7.0 (API 24).
    - ``CHALLENGE_UNAVAILABLE``: no usable challenge ticket: the challenge
      request failed, or on Android the ticket it returned was malformed.
    - ``KEY_ERROR``: the platform key store failed to create, attest or sign
      with the key, or on Android the stored key record could not be read.
    - ``TIMEOUT``: attestation did not finish in time: a key store call ran
      past its budget, or another identification held the attestation step
      too long.
    - ``BACKOFF``: the server rejected a new key from this install (on iOS,
      also when it asked for a replacement), and the SDK is waiting out a
      backoff before it registers another.
    - ``INSTALL_UNAVAILABLE``: the report has no usable install ID, or on iOS
      the stored key record could not be read or saved.
    """

    NOT_OFFERED = "not_offered"
    UNSUPPORTED = "unsupported"
    CHALLENGE_UNAVAILABLE = "challenge_unavailable"
    KEY_ERROR = "key_error"
    TIMEOUT = "timeout"
    BACKOFF = "backoff"
    INSTALL_UNAVAILABLE = "install_unavailable"


class VerifyReason(_StrEnum):
    """Why :meth:`Events.verify` refused an event, or ``OK`` (``""``) when it passed.

    Members, in the order the checks run:

    - ``NOT_FOUND``: no event for the request id (``404 event_not_found``).
    - ``TOO_OLD``: it occurred more than ``max_age_seconds`` ago.
    - ``TAG_MISMATCH``: its ``tag`` is not exactly the ``tag`` asked for.
    - ``UNIDENTIFIABLE``: its ``visitor.identifiable`` is false.
    - ``UNSCORED``: its ``risk`` is ``None``: the event was not scored.
    - ``ALREADY_CONSUMED``: an earlier call consumed it.
    """

    OK = ""
    NOT_FOUND = "not_found"
    TOO_OLD = "too_old"
    TAG_MISMATCH = "tag_mismatch"
    UNIDENTIFIABLE = "unidentifiable"
    UNSCORED = "unscored"
    ALREADY_CONSUMED = "already_consumed"


class WebhookEventType(_StrEnum):
    """The ``type`` of a webhook delivery.

    ``WEBHOOK_TEST`` is sent only on **Send test event** for one endpoint and
    cannot be subscribed to. Ignore types you do not handle: a newer server
    may send more.
    """

    IDENTIFICATION_COMPLETED = "identification.completed"
    IDENTIFICATION_REFUSED = "identification.refused"
    VISITOR_SUSPECT = "visitor.suspect"
    BILLING_STATUS_CHANGED = "billing.status_changed"
    USAGE_DAILY_SETTLED = "usage.daily_settled"
    WEBHOOK_TEST = "webhook.test"


class Browser(_StrEnum):
    """The browsers ``EventDeviceAgent.name`` can name.

    That field also names apps, crawlers, AI agents and tools, so it is not a
    closed set: compare with these and let any other value through.

    - ``BRAVE``: Brave.
    - ``CHROME``: Chrome, and a browser that names itself nowhere, such as
      Vivaldi by default.
    - ``DUCKDUCKGO``: DuckDuckGo.
    - ``EDGE``: Edge.
    - ``FIREFOX``: Firefox, and Tor Browser on Android, which presents itself as
      Firefox.
    - ``OPERA``: Opera.
    - ``SAFARI``: Safari.
    - ``SAMSUNG_INTERNET``: Samsung Internet.
    - ``TOR_BROWSER``: Tor Browser. Its version is that of the Firefox it is
      built on.
    - ``VIVALDI``: Vivaldi, when its user lets it name itself.
    - ``YANDEX_BROWSER``: Yandex Browser.
    """

    BRAVE = "Brave"
    CHROME = "Chrome"
    DUCKDUCKGO = "DuckDuckGo"
    EDGE = "Edge"
    FIREFOX = "Firefox"
    OPERA = "Opera"
    SAFARI = "Safari"
    SAMSUNG_INTERNET = "Samsung Internet"
    TOR_BROWSER = "Tor Browser"
    VIVALDI = "Vivaldi"
    YANDEX_BROWSER = "Yandex Browser"


class OperatingSystem(_StrEnum):
    """The operating systems ``EventDevice.os`` can name, without a release.

    - ``ANDROID``: Android.
    - ``CHROMEOS``: ChromeOS.
    - ``IOS``: iOS and iPadOS.
    - ``LINUX``: Linux.
    - ``MACOS``: macOS. An iPad asking for desktop sites also says macOS.
    - ``WINDOWS``: Windows.
    """

    ANDROID = "Android"
    CHROMEOS = "ChromeOS"
    IOS = "iOS"
    LINUX = "Linux"
    MACOS = "macOS"
    WINDOWS = "Windows"


class SdkPlatform(_StrEnum):
    """The SDKs ``EventSDK.platform`` can name.

    It is finer than the scoring profile in ``EventDevice.platform``: a Flutter app
    on iOS is scored as iOS.

    - ``WEB``: the browser SDK, and the framework packages built on it.
    - ``IOS``: the iOS SDK.
    - ``ANDROID``: the Android SDK.
    - ``REACT_NATIVE_IOS``: React Native on iOS.
    - ``REACT_NATIVE_ANDROID``: React Native on Android.
    - ``FLUTTER_IOS``: Flutter on iOS.
    - ``FLUTTER_ANDROID``: Flutter on Android.
    - ``LYNX_IOS``: Lynx on iOS.
    - ``LYNX_ANDROID``: Lynx on Android.
    """

    WEB = "web"
    IOS = "ios"
    ANDROID = "android"
    REACT_NATIVE_IOS = "react-native-ios"
    REACT_NATIVE_ANDROID = "react-native-android"
    FLUTTER_IOS = "flutter-ios"
    FLUTTER_ANDROID = "flutter-android"
    LYNX_IOS = "lynx-ios"
    LYNX_ANDROID = "lynx-android"


class DeviceKind(_StrEnum):
    """What the fingerprint was taken on: ``EventDevice.kind``.

    - ``DESKTOP``: a desktop or laptop.
    - ``MOBILE``: a phone.
    - ``TABLET``: a tablet.
    - ``SERVER``: a client with no device at all.
    """

    DESKTOP = "desktop"
    MOBILE = "mobile"
    TABLET = "tablet"
    SERVER = "server"


class Platform(_StrEnum):
    """The scoring profile an event was scored under: ``EventDevice.platform``.

    - ``WEB``: a browser.
    - ``ANDROID``: an Android app.
    - ``IOS``: an iOS app.
    """

    WEB = "web"
    ANDROID = "android"
    IOS = "ios"


class Anonymity(_StrEnum):
    """What kind of network the address belongs to: ``EventNetwork.anonymity``.

    - ``TOR``: a Tor exit node.
    - ``RELAY``: a privacy relay such as Apple's Private Relay.
    - ``VPN``: a reported VPN endpoint.
    - ``PROXY``: a proxy.
    - ``HOSTING``: a hosting or datacenter network.
    - ``NONE``: an ordinary address, on none of these networks.

    The field is ``None`` when the address could not be classified.
    """

    TOR = "tor"
    RELAY = "relay"
    VPN = "vpn"
    PROXY = "proxy"
    HOSTING = "hosting"
    NONE = "none"


class RiskSource(_StrEnum):
    """Which risk profile scored an event: the ``source`` of an archived
    document's ``risk``.

    - ``KEY``: the SDK key's own profile.
    - ``ORGANIZATION``: the organization's profile.
    - ``DEFAULT``: the weights the platform ships with.
    """

    KEY = "key"
    ORGANIZATION = "organization"
    DEFAULT = "default"


class WebhookEnvironment(_StrEnum):
    """The ``environment`` of a webhook delivery.

    - ``LIVE``: sent for production traffic.
    - ``TEST``: sent for staging and development traffic.
    """

    LIVE = "live"
    TEST = "test"


class RefusalReason(_StrEnum):
    """Why identify requests were refused: the ``reason`` of an
    ``identification.refused`` webhook.

    - ``EXPIRED_KEY``: the key has expired.
    - ``REVOKED_KEY``: the key was revoked.
    - ``ORIGIN_NOT_ALLOWED``: the site is not among the key's allowed origins.
    - ``SECRET_KEY_IN_APP``: a secret key was sent from a mobile app.
    - ``APP_NOT_CONFIGURED``: the production key names no app for the platform.
    - ``APP_NOT_ALLOWED``: the app is not among the key's allowed apps.
    - ``ORGANIZATION_SUSPENDED``: the organization is suspended or closed.
    - ``BILLING_BLOCKED``: billing is blocked.
    - ``NO_CREDIT``: the organization is out of credit.
    - ``RATE_LIMITED``: a rate limit was exceeded; ``scope`` says which.
    """

    EXPIRED_KEY = "expired_key"
    REVOKED_KEY = "revoked_key"
    ORIGIN_NOT_ALLOWED = "origin_not_allowed"
    SECRET_KEY_IN_APP = "secret_key_in_app"  # noqa: S105 (a refusal, not a password)
    APP_NOT_CONFIGURED = "app_not_configured"
    APP_NOT_ALLOWED = "app_not_allowed"
    ORGANIZATION_SUSPENDED = "organization_suspended"
    BILLING_BLOCKED = "billing_blocked"
    NO_CREDIT = "no_credit"
    RATE_LIMITED = "rate_limited"


class DeviceCheckErrorCode(_StrEnum):
    """The ``code`` of a :class:`FingerlyDeviceCheckError`.

    What each one means is on that class.
    """

    DEVICE_CHECK_NOT_HELD = "device_check_not_held"
    DEVICE_CHECK_SPENT = "device_check_spent"
    DEVICE_CHECK_BUSY = "device_check_busy"
    CREDENTIAL_UNAVAILABLE = "credential_unavailable"
    BITS_REQUIRED = "bits_required"
    APPLE_REJECTED = "apple_rejected"
    DEVICE_CHECK_UNAVAILABLE = "device_check_unavailable"


class RateLimitScope(_StrEnum):
    """Which limit refused a request: ``FingerlyAPIError.rate_limit_scope``,
    and the ``scope`` of an ``identification.refused`` webhook for
    ``rate_limited``.

    - ``KEY``: the key's own limit.
    - ``ORGANIZATION``: the organization's limit.
    - ``ORGANIZATION_NONPRODUCTION``: the organization's limit on staging and
      development traffic together.
    - ``ORGANIZATION_RESERVE``: the share of the organization's limit that is
      kept for production.
    - ``PROJECT_SHARE``: the project's share of the organization's limit.
    - ``ADDRESS``: one visitor address sending too fast with a public key.
    - ``DAILY``: the organization's daily allowance, renewed at the next UTC
      day. Only agent sightings have one.
    """

    KEY = "key"
    ORGANIZATION = "organization"
    ORGANIZATION_NONPRODUCTION = "organization_nonproduction"
    ORGANIZATION_RESERVE = "organization_reserve"
    PROJECT_SHARE = "project_share"
    ADDRESS = "address"
    DAILY = "daily"


class BillingStatus(_StrEnum):
    """An organization's billing status: ``previous_status`` and
    ``current_status`` of a ``billing.status_changed`` webhook.

    - ``FREE``: no payment method on file. Traffic is paid from credit.
    - ``ACTIVE``: a payment method is on file.
    - ``PAST_DUE``: a payment failed. Traffic is still accepted.
    - ``BLOCKED``: identify requests are refused.
    """

    FREE = "free"
    ACTIVE = "active"
    PAST_DUE = "past_due"
    BLOCKED = "blocked"
