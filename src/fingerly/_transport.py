"""Request building and response interpretation.

These are plain functions with no I/O, so the synchronous and asyncio clients
share one definition of what a request looks like and what a failure means.
"""

from __future__ import annotations

import json
from collections.abc import Generator, Mapping, Sequence
from datetime import datetime, timezone
from email.utils import parsedate_to_datetime
from typing import Any, Optional, Union
from urllib.parse import quote

import httpx

from ._config import REDACTED, Secret, positive_int
from ._errors import (
    FingerlyAPIError,
    FingerlyDeviceCheckError,
    FingerlyEventAlreadyConsumedError,
    FingerlyEventPendingError,
)
from ._models import AgentSighting
from ._version import __version__

#: Sent on every request so events record which SDK build made them.
USER_AGENT = f"fingerly-python/{__version__}"


def headers_for() -> dict[str, str]:
    """Builds the headers every request carries, the credential aside.

    The key is added per request by :class:`KeyAuth`, so the client's own
    default headers, which debuggers and error trackers show, never hold it.
    """
    return {"accept": "application/json", "user-agent": USER_AGENT}


class KeyAuth(httpx.Auth):
    """Adds the secret key to each request as it is sent."""

    def __init__(self, secret_key: Secret) -> None:
        self._key = secret_key

    def auth_flow(
        self, request: httpx.Request
    ) -> Generator[httpx.Request, httpx.Response, None]:
        request.headers["x-api-key"] = self._key.reveal()
        yield request

    def __repr__(self) -> str:
        return f"KeyAuth({REDACTED})"


def event_path(request_id: str) -> str:
    """Builds the path for one event, encoding the id into a single segment.

    Args:
        request_id: The ``request_id`` returned by identification.

    Raises:
        TypeError: If the id is empty, which would address the event list
            instead of one event. Nothing is sent.
    """
    if not str(request_id):
        raise TypeError("request_id must be a non-empty string")
    # quote() leaves dots alone and httpx removes a "." or ".." segment before
    # sending, so an id of "." would read the event list instead of one event.
    # The id usually comes from the browser.
    return f"/events/{quote(str(request_id), safe='').replace('.', '%2E')}"


def list_params(
    from_: Union[datetime, str, None],
    to: Union[datetime, str, None],
    page: Optional[int],
    limit: Optional[int],
    visitor: Optional[str],
    level: Optional[str],
    kind: Optional[str] = None,
    ai_provider: Optional[str] = None,
    ai_purpose: Optional[str] = None,
    ai_agent: Optional[str] = None,
) -> dict[str, str]:
    """Builds the query for a listing, omitting filters the caller left unset.

    Returns:
        The query parameters as strings, ready for httpx.

    Raises:
        TypeError: If a bound, page or limit is unusable.
    """
    params: dict[str, str] = {}
    if from_ is not None:
        params["from"] = rfc3339(from_, "from_")
    if to is not None:
        params["to"] = rfc3339(to, "to")
    if page is not None:
        params["page"] = str(positive_int(page, "page"))
    if limit is not None:
        params["limit"] = str(positive_int(limit, "limit"))
    if visitor is not None:
        params["visitor"] = str(visitor)
    if level is not None:
        params["level"] = str(level)
    if kind is not None:
        params["kind"] = str(kind)
    if ai_provider is not None:
        params["ai_provider"] = str(ai_provider)
    if ai_purpose is not None:
        params["ai_purpose"] = str(ai_purpose)
    if ai_agent is not None:
        params["ai_agent"] = str(ai_agent)
    return params


def rfc3339(value: Union[datetime, str], name: str) -> str:
    """Renders a window bound in the RFC 3339 form the API expects.

    A naive ``datetime`` is read as UTC, because the API only accepts an
    absolute instant and guessing the caller's local zone would silently shift
    the window.

    Args:
        value: A ``datetime``, or a string to pass through unchanged.
        name: The argument name, used in the error message.

    Raises:
        TypeError: If the value is neither a ``datetime`` nor a string.
    """
    if isinstance(value, str):
        return value
    if not isinstance(value, datetime):
        raise TypeError(f"{name} must be a datetime or an RFC 3339 string")
    moment = value if value.tzinfo is not None else value.replace(tzinfo=timezone.utc)
    return moment.astimezone(timezone.utc).isoformat().replace("+00:00", "Z")


def decode_json(body: bytes, status: int = 200) -> Mapping[str, Any]:
    """Decodes a successful response body.

    Args:
        body: The raw response body.
        status: The response's HTTP status, carried into any error.

    Raises:
        FingerlyAPIError: If the body is not a JSON object, which means the
            response did not come from the Fingerly API. The body itself is
            never echoed.
    """
    try:
        payload = json.loads(body)
    except ValueError as error:
        raise FingerlyAPIError(
            "Fingerly API returned a non-JSON body", status
        ) from error
    if not isinstance(payload, dict):
        raise FingerlyAPIError("Fingerly API returned an unexpected body", status)
    return payload


def retry_after_seconds(
    value: Optional[str], now: Optional[datetime] = None
) -> Optional[float]:
    """Parses ``Retry-After`` into seconds from now.

    Both forms HTTP allows are read: a number of seconds and an HTTP date. A
    date in the past is zero seconds.

    Args:
        value: The header, or None when the response had none.
        now: Current time; override only in tests.

    Returns:
        The seconds to wait, or None when the header is absent or unreadable.
    """
    if value is None:
        return None
    text = value.strip()
    if text.isdecimal():  # isdigit() also accepts "²", which float() refuses.
        return float(text)
    try:
        moment = parsedate_to_datetime(text)
    except (TypeError, ValueError, IndexError):
        return None
    if moment.tzinfo is None:
        moment = moment.replace(tzinfo=timezone.utc)
    current = now if now is not None else datetime.now(timezone.utc)
    return max(0.0, (moment - current).total_seconds())


def api_error(
    status: int,
    body: bytes,
    secret_key: Union[Secret, str],
    retry_after: Optional[str] = None,
    rate_limit_scope: Optional[str] = None,
) -> FingerlyAPIError:
    """Maps an error response to a redacted :class:`FingerlyAPIError`.

    The raw body is never surfaced: only the status, and the structured fields
    the API documents, with the secret key stripped from each.

    Args:
        status: The HTTP status code.
        body: The raw response body, which may be empty or not JSON at all.
        secret_key: The key to redact from anything carried into logs.
        retry_after: The ``Retry-After`` header, when the response had one.
        rate_limit_scope: The ``Fingerly-RateLimit-Scope`` header, when the
            response had one.
    """
    code: Optional[str] = None
    details: Any = None
    request_id: Optional[str] = None
    payload: Any = None
    try:
        payload = json.loads(body)
        error = payload.get("error") if isinstance(payload, dict) else None
        if isinstance(error, dict) and isinstance(error.get("code"), str):
            code = _redact(error["code"], secret_key)
        elif isinstance(payload, dict) and isinstance(payload.get("code"), str):
            code = _redact(payload["code"], secret_key)
        if isinstance(error, dict) and error.get("details") is not None:
            # A JSON round-trip redacts nested values without walking the tree.
            details = json.loads(_redact(json.dumps(error["details"]), secret_key))
        if isinstance(payload, dict) and isinstance(payload.get("request_id"), str):
            request_id = _redact(payload["request_id"], secret_key)
    except ValueError:
        # A non-JSON body still reports its HTTP status, and its contents are
        # deliberately dropped rather than surfaced.
        pass
    message = f"Fingerly API returned HTTP {status}"
    seconds = retry_after_seconds(retry_after)
    if status == 409 and code == "event_already_consumed":
        consumed_at = _consumed_at(payload)
        return FingerlyEventAlreadyConsumedError(
            message,
            status,
            code=code,
            details=details,
            request_id=request_id,
            retry_after=seconds,
            consumed_at=_redact(consumed_at, secret_key) if consumed_at else None,
        )
    error_class = (
        FingerlyEventPendingError
        if status == 404 and code == "event_pending"
        else FingerlyAPIError
    )
    return error_class(
        message,
        status,
        code=code,
        details=details,
        request_id=request_id,
        retry_after=seconds,
        rate_limit_scope=_redact(rate_limit_scope, secret_key)
        if rate_limit_scope
        else None,
    )


def sightings_body(items: Sequence[AgentSighting]) -> bytes:
    """Builds the body of an agent sightings report.

    Raises:
        TypeError: If an item is not an :class:`AgentSighting`. Nothing is
            sent. The item count is left to the server to judge.
    """
    wire = []
    for item in items:
        if not isinstance(item, AgentSighting):
            raise TypeError("items must be AgentSighting values")
        wire.append(item.to_wire())
    return json.dumps({"items": wire}, separators=(",", ":")).encode()


def _consumed_at(payload: Any) -> Optional[str]:
    """Reads ``consumed_at`` from an ``event_already_consumed`` body.

    It may sit at the top level, inside ``error``, or as an ``error.details``
    entry whose ``field`` is ``consumed_at`` and whose ``issue`` is the time.
    """
    if not isinstance(payload, dict):
        return None
    if isinstance(payload.get("consumed_at"), str):
        return str(payload["consumed_at"])
    error = payload.get("error")
    if not isinstance(error, dict):
        return None
    if isinstance(error.get("consumed_at"), str):
        return str(error["consumed_at"])
    details = error.get("details")
    if isinstance(details, list):
        for detail in details:
            if isinstance(detail, dict) and detail.get("field") == "consumed_at":
                issue = detail.get("issue")
                return issue if isinstance(issue, str) else None
    return None


def verify_options(max_age_seconds: int, tag: Optional[str], consume: bool) -> None:
    """Validates the options of ``events.verify`` before anything is sent.

    Raises:
        TypeError: If ``max_age_seconds`` is not a positive integer, ``tag``
            is not None or a non-empty string (an empty tag would match
            untagged events), or ``consume`` is not a bool.
    """
    positive_int(max_age_seconds, "max_age_seconds")
    if tag is not None and (not isinstance(tag, str) or not tag):
        raise TypeError("tag must be None or a non-empty string")
    if not isinstance(consume, bool):
        raise TypeError("consume must be a bool")


def is_not_found(error: FingerlyAPIError) -> bool:
    """Whether an API error is ``404 event_not_found``, and nothing else."""
    return error.status == 404 and error.code == "event_not_found"


def device_check_body(bit0: Optional[bool], bit1: Optional[bool]) -> bytes:
    """Builds a DeviceCheck write body, naming only the bits given.

    Raises:
        TypeError: If neither bit is given, or a bit is not a bool. Nothing is
            sent, so the held token is not touched.
    """
    bits: dict[str, bool] = {}
    for name, value in (("bit0", bit0), ("bit1", bit1)):
        if value is None:
            continue
        if not isinstance(value, bool):
            raise TypeError(f"{name} must be a bool or None")
        bits[name] = value
    if not bits:
        raise TypeError("Name bit0, bit1 or both")
    return json.dumps(bits, separators=(",", ":")).encode()


def device_check_error(error: FingerlyAPIError) -> FingerlyDeviceCheckError:
    """Re-types an API error from a DeviceCheck route, reading ``apple_status``."""
    apple_status: Optional[int] = None
    if error.code == "apple_rejected" and isinstance(error.details, list):
        for detail in error.details:
            if isinstance(detail, dict) and detail.get("field") == "apple_status":
                issue = detail.get("issue")
                if isinstance(issue, str) and issue.isdigit():
                    apple_status = int(issue)
                elif isinstance(issue, int) and not isinstance(issue, bool):
                    apple_status = issue
                break
    return FingerlyDeviceCheckError(
        str(error),
        error.status,
        code=error.code,
        details=error.details,
        request_id=error.request_id,
        retry_after=error.retry_after,
        apple_status=apple_status,
    )


def _redact(value: str, secret_key: Union[Secret, str]) -> str:
    """Strips the secret key from anything an error may carry to logs."""
    key = secret_key.reveal() if isinstance(secret_key, Secret) else secret_key
    return value.replace(key, REDACTED) if key else value
