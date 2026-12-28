"""HAR 1.2 data models, analyzer settings, config facts, and report schemas."""

from __future__ import annotations

import json
import math
import re
from datetime import UTC, datetime, timedelta
from enum import StrEnum
from fnmatch import fnmatchcase
from pathlib import Path
from typing import Any, Self, cast
from urllib.parse import urlsplit

from pydantic import (
    BaseModel,
    Field,
    ValidationInfo,
    field_serializer,
    field_validator,
    model_validator,
)

from .formatting import (
    normalize_http_version,
    parse_nonneg_int,
    strip_url_credentials,
)

__all__ = [
    "CHROME_DEVTOOLS_PRODUCER",
    "DEFAULT_EXPECTED_RULES",
    "ERROR_BODY_MAX_CHARS",
    "HTTP_STATUS_BAD_GATEWAY",
    "HTTP_STATUS_BAD_REQUEST",
    "HTTP_STATUS_GATEWAY_TIMEOUT",
    "HTTP_STATUS_MAX",
    "HTTP_STATUS_MIN",
    "HTTP_STATUS_MULTIPLE_CHOICES",
    "HTTP_STATUS_NOT_MODIFIED",
    "HTTP_STATUS_OK",
    "HTTP_STATUS_SWITCHING_PROTOCOLS",
    "LONG_LIVED_RESOURCE_TYPES",
    "MIN_SAMPLES_FOR_P99",
    "MIN_SAMPLES_FOR_TAIL_PERCENTILES",
    "NETWORK_URL_SCHEMES",
    "OUTAGE_MIN_FAILURES",
    "PHASE_DISPLAY_NAMES",
    "PLAIN_SCHEMES",
    "PROBLEM_OUTCOMES",
    "SKIPPED_ENTRY_REASON_LIMIT",
    "WAIT_PROFILES",
    "WEBSOCKET_MESSAGES_FIELD",
    "AnalyzerSettings",
    "BackendNodeStats",
    "CacheAnalysis",
    "CompressionAnalysis",
    "ConfigFact",
    "ConnectionReuseStats",
    "DependencyPath",
    "DetectedIssue",
    "DomainAnalysis",
    "DomainHealth",
    "ElapsedBreakdown",
    "EndpointElapsed",
    "EndpointStats",
    "ErrorBurst",
    "ErrorOrigin",
    "Har",
    "HarAnalysisReport",
    "HarCache",
    "HarContent",
    "HarCreator",
    "HarEntry",
    "HarFormatError",
    "HarHeader",
    "HarLoadNotes",
    "HarLog",
    "HarPage",
    "HarPageTimings",
    "HarPostData",
    "HarRequest",
    "HarResponse",
    "HarTimings",
    "HostClockOffset",
    "HostConnectionStats",
    "Incident",
    "IssueSeverity",
    "IssueType",
    "KeyFinding",
    "LargeRequestBody",
    "LatencyPopulation",
    "LenientHarModel",
    "LongLivedConnection",
    "PageSummary",
    "PhaseBreakdown",
    "RequestOutcome",
    "RequestRateStats",
    "RequestSummary",
    "RetryChain",
    "ServiceFailureStats",
    "SessionEvent",
    "StallEvent",
    "TimeGap",
    "TimelineBucket",
    "TimeoutCluster",
    "TimingStatistics",
    "TransferEvidence",
    "describe_fact",
    "known_ms",
    "load_config_facts",
    "tail_label",
    "tail_value",
    "timeout_fact_applies_to_response_wait",
    "timeout_fact_seconds",
]

HTTP_STATUS_MIN = 100
HTTP_STATUS_BAD_REQUEST = 400
HTTP_STATUS_NOT_MODIFIED = 304
HTTP_STATUS_BAD_GATEWAY = 502
HTTP_STATUS_GATEWAY_TIMEOUT = 504


class IssueSeverity(StrEnum):
    """Issue severity levels."""

    CRITICAL = "critical"
    HIGH = "high"
    MEDIUM = "medium"
    LOW = "low"


class IssueType(StrEnum):
    """Types of detected issues."""

    NETWORK_ERROR = "network_error"
    DURATION_EXCEEDED = "duration_exceeded"
    SERVER_ERROR = "server_error"
    CLIENT_ERROR = "client_error"
    RATE_LIMITED = "rate_limited"
    LARGE_PAYLOAD = "large_payload"
    SLOW_ENDPOINT = "slow_endpoint"
    BLOCKING = "blocking"
    REDIRECT_CHAIN = "redirect_chain"
    REDIRECT_LOOP = "redirect_loop"
    REQUEST_ABORTED = "request_aborted"


class RequestOutcome(StrEnum):
    """The single bucket each request falls into (buckets always sum to the total)."""

    SUCCESS = "success"  # 1xx-3xx
    EXPECTED = "expected"  # matched an expected rule
    ABORTED = "aborted"  # cancelled / blocked by the client (informational)
    NETWORK_ERROR = "network_error"
    CLIENT_ERROR = "client_error"  # 4xx
    SERVER_ERROR = "server_error"  # 5xx


PROBLEM_OUTCOMES = frozenset(
    {RequestOutcome.NETWORK_ERROR, RequestOutcome.CLIENT_ERROR, RequestOutcome.SERVER_ERROR}
)


class DomainHealth(StrEnum):
    """Health status for a domain."""

    CRITICAL = "critical"
    DEGRADED = "degraded"
    HEALTHY = "healthy"


# =============================================================================
# HAR Models (HTTP Archive 1.2 spec, plus the producer extensions seen in practice)
# =============================================================================
#
# What each producer writes was established against a ground-truth server (see the
# README, "How accuracy is verified"). The normalisation below turns those
# conventions into one model:
#
# * Chrome DevTools: failed requests have ``status`` 0 and ``_error``; ``bodySize`` is
#   negative (``-headersSize``) when nothing was transferred, and -1 on HTTP/2;
#   ``connection`` holds the server port while ``_connectionId`` is the socket; cache
#   hits carry ``_fromCache``; service-worker answers carry ``_fetchedViaServiceWorker``;
#   uploads are recorded with ``bodySize`` 0 and no ``postData``.
# * Playwright (Chromium, Firefox, WebKit): failed requests have ``status`` -1, ``time``
#   -1 and ``_failureText``; ``ssl`` is a made-up value on plain HTTP and ``time``
#   counts the TLS handshake twice on HTTPS (``connect`` already contains it).
# * mitmproxy: no pages, no ``blocked``/``dns``; ``content.size`` is the encoded size
#   and ``content.compression`` the bytes saved; errors are free text in ``_error``.

HTTP_STATUS_MAX = 999
# One name per timing phase, used by every output.
PHASE_DISPLAY_NAMES = {
    "Blocked": "Queued",
    "DNS": "DNS",
    "Connect (excl. TLS)": "TCP connect",
    "SSL": "TLS",
    "Send": "Send",
    "TTFB": "Wait (TTFB)",
    "Receive": "Receive",
}
CHROME_DEVTOOLS_PRODUCER = "WebInspector"  # log.creator.name of Chrome/Edge DevTools exports
ERROR_BODY_MAX_CHARS = 65_536


class LenientHarModel(BaseModel):
    """Base for HAR models: a JSON ``null`` means "not recorded" and takes the default.

    Real exporters (Firefox, Safari, proxies) write ``null`` or omit optional fields; one
    such field must not make the whole capture unreadable.
    """

    @model_validator(mode="before")
    @classmethod
    def _drop_nulls(cls, data: Any) -> Any:
        if not isinstance(data, dict):
            return data
        raw = cast("dict[str, Any]", data)
        return {key: value for key, value in raw.items() if value is not None}


def _size_or_unknown(value: object) -> object:
    """A size below zero (or not a number) means "not recorded" (-1)."""
    if isinstance(value, bool) or not isinstance(value, int | float):
        return -1
    return int(value) if value >= 0 else -1


class HarHeader(LenientHarModel):
    """HTTP header name-value pair."""

    name: str
    value: str = ""


class HarPostData(LenientHarModel):
    """POST request data (only the length of the text is kept)."""

    mime_type: str = Field("", alias="mimeType")
    text_length: int = 0

    @model_validator(mode="before")
    @classmethod
    def _keep_length_only(cls, data: Any) -> Any:
        if not isinstance(data, dict):
            return data
        raw = dict(cast("dict[str, Any]", data))
        text = raw.pop("text", None)
        if isinstance(text, str) and "text_length" not in raw:
            raw["text_length"] = len(text.encode("utf-8", errors="surrogatepass"))
        return raw


class HarRequest(LenientHarModel):
    """HTTP request."""

    method: str
    url: str
    http_version: str = Field("", alias="httpVersion")
    headers: list[HarHeader] = Field(default_factory=list[HarHeader])
    headers_size: int = Field(-1, alias="headersSize")
    body_size: int = Field(-1, alias="bodySize")
    post_data: HarPostData | None = Field(None, alias="postData")

    @field_validator("headers_size", "body_size", mode="before")
    @classmethod
    def _sizes(cls, value: object) -> object:
        return _size_or_unknown(value)

    @field_validator("url")
    @classmethod
    def _validate_url(cls, value: str) -> str:
        parsed = urlsplit(value)
        if parsed.scheme.lower() in NETWORK_URL_SCHEMES:
            if not parsed.hostname:
                raise ValueError("network URL requires a host")
            _ = parsed.port  # validates malformed and out-of-range ports
            if parsed.username is not None or parsed.password is not None:
                return strip_url_credentials(value)
        return value

    @property
    def body_bytes(self) -> int:
        """Request body bytes: the largest of ``bodySize``, the posted text and Content-Length.

        Chrome records uploads with ``bodySize`` 0 and no ``postData``; Playwright's
        WebKit counts only the text parts of a multipart body. ``Content-Length`` is what
        was actually announced to the server. -1 when nothing was recorded.
        """
        candidates = [self.body_size]
        if self.post_data is not None:
            candidates.append(self.post_data.text_length)
        candidates.extend(
            parsed
            for header in self.headers
            if header.name.lower() == "content-length"
            and (parsed := parse_nonneg_int(header.value)) is not None
        )
        return max(candidates)


class HarContent(LenientHarModel):
    """Response body details. ``text`` is kept only for 4xx/5xx responses (capped)."""

    size: int = Field(default=-1)
    compression: int = -1  # bytes saved by Content-Encoding (-1 = not recorded)
    mime_type: str = Field("", alias="mimeType")
    text: str = ""  # body as recorded by the exporter (often absent)
    encoding: str = ""  # "base64" when ``text`` is base64-encoded

    @field_validator("size", "compression", mode="before")
    @classmethod
    def _sizes(cls, value: object) -> object:
        return _size_or_unknown(value)


class HarResponse(LenientHarModel):
    """HTTP response. ``status`` 0 means no response was received."""

    status: int = Field(ge=0, le=HTTP_STATUS_MAX)
    status_text: str = Field("", alias="statusText")
    http_version: str = Field("", alias="httpVersion")
    headers: list[HarHeader] = Field(default_factory=list[HarHeader])
    redirect_url: str = Field("", alias="redirectURL")
    headers_size: int = Field(-1, alias="headersSize")
    body_size: int = Field(-1, alias="bodySize")  # encoded body bytes on the wire
    content: HarContent | None = None
    transfer_size: int | None = Field(None, alias="_transferSize")  # headers + body
    error: str | None = Field(None, alias="_error")
    error_recorded_empty: bool = False  # ``_error`` present but empty (Chrome: blocked)
    fetched_via_service_worker: bool = Field(False, alias="_fetchedViaServiceWorker")
    service_worker_source: str = Field("", alias="_serviceWorkerResponseSource")

    @model_validator(mode="before")
    @classmethod
    def _producer_conventions(cls, data: Any) -> Any:
        if not isinstance(data, dict):
            return data
        raw = dict(cast("dict[str, Any]", data))
        # Playwright: status -1 = no response, reason in ``_failureText``.
        if raw.get("status") == -1:
            raw["status"] = 0
        failure_text = raw.pop("_failureText", None)
        if isinstance(failure_text, str) and failure_text and not raw.get("_error"):
            raw["_error"] = failure_text
        if raw.get("_error") == "":
            raw["error_recorded_empty"] = True
            raw["_error"] = None
        transfer = raw.get("_transferSize")
        if transfer is not None and (
            isinstance(transfer, bool)
            or not isinstance(transfer, int | float)
            or not math.isfinite(transfer)
            or transfer < 0
        ):
            raw["_transferSize"] = None
        return raw

    @field_validator("headers_size", "body_size", mode="before")
    @classmethod
    def _sizes(cls, value: object) -> object:
        return _size_or_unknown(value)

    @field_validator("status")
    @classmethod
    def _validate_status(cls, value: int) -> int:
        if 0 < value < HTTP_STATUS_MIN:
            raise ValueError("status must be 0 (no response) or 100 through 999")
        return value


class HarCache(LenientHarModel):
    """Cache information (``beforeRequest`` is set when a cache entry was used)."""

    before_request: dict[str, Any] | None = Field(None, alias="beforeRequest")


class HarTimings(LenientHarModel):
    """Request/response timings (all in milliseconds; -1 = not recorded)."""

    blocked: float = -1.0
    dns: float = -1.0
    ssl: float = -1.0
    connect: float = -1.0
    send: float = -1.0
    wait: float = -1.0
    receive: float = -1.0

    @property
    def connect_excluding_ssl(self) -> float:
        """TCP connect time without TLS, or -1 if unknown.

        Per HAR 1.2, ``ssl`` is included in ``connect`` when both are >= 0, so summing
        ``connect + ssl`` would count the TLS handshake twice.
        """
        if self.connect < 0:
            return -1.0
        if self.ssl >= 0:
            return self.connect - self.ssl if self.ssl <= self.connect else -1.0
        return self.connect

    @property
    def before_response_headers_ms(self) -> float:
        """Blocked + DNS + connect + send + wait (recorded phases only)."""
        phases = (self.blocked, self.dns, self.connect, self.send, self.wait)
        return sum(phase for phase in phases if phase >= 0)


_TIMING_PHASES = ("blocked", "dns", "connect", "ssl", "send", "wait", "receive")
_TOTAL_PHASES = ("blocked", "dns", "connect", "send", "wait", "receive")  # ssl is in connect
PLAIN_SCHEMES = frozenset({"http", "ws"})
WEBSOCKET_MESSAGES_FIELD = "_webSocketMessages"


def _initiator_url(value: object) -> str:
    """Keep the direct parser URL or top script frame only."""
    if not isinstance(value, dict):
        return ""
    source = cast("dict[str,object]", value)
    url = source.get("url")
    stack = source.get("stack")
    if isinstance(stack, dict):
        frames = cast("dict[str,object]", stack).get("callFrames")
        if isinstance(frames, list) and frames:
            first = cast("list[object]", frames)[0]
            if isinstance(first, dict):
                url = cast("dict[str,object]", first).get("url")
    return url if isinstance(url, str) else ""


class HarEntry(LenientHarModel):
    """Single HTTP transaction."""

    started_date_time: datetime = Field(alias="startedDateTime")
    time: float
    request: HarRequest
    response: HarResponse
    cache: HarCache | None = None
    timings: HarTimings = Field(default_factory=HarTimings)
    server_ip_address: str | None = Field(None, alias="serverIPAddress")
    connection: str | None = None  # connection ID (never a port)
    from_cache: str | None = Field(None, alias="_fromCache")
    resource_type: str | None = Field(None, alias="_resourceType")

    @field_validator("from_cache", mode="before")
    @classmethod
    def _coerce_from_cache(cls, value: object) -> str | None:
        if value is True:
            return "cache"
        if isinstance(value, str):
            return value
        return None

    pageref: str | None = None
    initiator_url: str = Field(default="", exclude=True)
    websocket_message_count: int = 0
    started_date_time_raw: str = ""  # startedDateTime exactly as written in the HAR
    timestamp_assumed_utc: bool = False  # startedDateTime had no UTC offset
    entry_index: int = 0  # 1-based position in the HAR file (0 = not loaded via load_har)
    producer: str = ""  # log.creator.name of the capture (set by the loader)
    duration_source: str = "recorded"
    timing_warnings: list[str] = Field(default_factory=list)

    @model_validator(mode="before")
    @classmethod
    def _keep_raw_start_and_derive_time(  # noqa: PLR0912, PLR0915
        cls, data: Any, info: ValidationInfo
    ) -> Any:
        if not isinstance(data, dict):
            return data
        raw = dict(cast("dict[str, Any]", data))
        if "startedDateTime" in raw and "started_date_time_raw" not in raw:
            raw["started_date_time_raw"] = str(raw["startedDateTime"])
        raw["initiator_url"] = _initiator_url(raw.pop("_initiator", None))
        messages = raw.pop(WEBSOCKET_MESSAGES_FIELD, None)
        if isinstance(messages, list):
            raw["websocket_message_count"] = len(cast("list[object]", messages))
        request = raw.get("request")
        url = cast("dict[str, Any]", request).get("url", "") if isinstance(request, dict) else ""
        parts = urlsplit(url) if isinstance(url, str) else urlsplit("")
        # Chrome writes the server port in ``connection`` and the socket in
        # ``_connectionId``; a value equal to the port is not a connection ID.
        connection_id = raw.pop("_connectionId", None)
        if connection_id not in (None, ""):
            raw["connection"] = str(connection_id)
        elif raw.get("connection") is not None:
            try:
                port = parts.port or {"https": 443, "wss": 443}.get(parts.scheme.lower(), 80)
            except ValueError:
                port = None
            if str(raw["connection"]).strip() in ("", str(port)):
                raw["connection"] = None
            else:
                raw["connection"] = str(raw["connection"])
        warnings = list(cast("list[str]", raw.get("timing_warnings", [])))
        raw_timings: object = raw.get("timings")
        if raw_timings is None:
            raw_timings = {}
        if not isinstance(raw_timings, dict):
            raise ValueError("timings must be an object")
        phases = {
            key: value
            for key, value in cast("dict[str, Any]", raw_timings).items()
            if key in _TIMING_PHASES
        }
        for name in _TIMING_PHASES:
            value = phases.get(name)
            if value is not None and (
                isinstance(value, bool)
                or not isinstance(value, int | float)
                or not math.isfinite(value)
                or (value < 0 and value != -1)
            ):
                phases[name] = -1
                warnings.append(f"invalid {name} timing excluded")
        recorded = {
            name: float(value)
            for name, value in phases.items()
            if isinstance(value, int | float) and value >= 0
        }
        total = raw.get("time")
        total_is_number = (
            isinstance(total, int | float) and not isinstance(total, bool) and math.isfinite(total)
        )
        context = cast("dict[str, object]", info.context or {})
        producer = str(context.get("producer", "")).lower()
        ssl = recorded.get("ssl", 0.0)
        connect = recorded.get("connect", -1.0)
        phase_sum = sum(recorded.get(name, 0.0) for name in _TOTAL_PHASES)
        total_value = float(cast("float", total)) if total_is_number else -1.0
        total_counts_ssl_again = (
            ssl > 0
            and math.isclose(total_value, phase_sum + ssl, rel_tol=0.001, abs_tol=0.05)
            and not math.isclose(total_value, phase_sum, rel_tol=0.001, abs_tol=0.05)
        )
        if parts.scheme.lower() in PLAIN_SCHEMES and "ssl" in recorded:
            # No TLS on a plain connection: Playwright writes connectEnd + 1 here and
            # adds it to ``time``.
            phases["ssl"] = -1
            del recorded["ssl"]
            if total_counts_ssl_again:
                raw["time"] = total = phase_sum
                raw["duration_source"] = "corrected"
        elif total_counts_ssl_again and (ssl > connect or producer == "mitmproxy"):
            # ``connect`` without TLS (mitmproxy): make it include TLS as HAR 1.2 says.
            phases["connect"] = connect + ssl if connect >= 0 else ssl
            recorded["connect"] = float(phases["connect"])
        elif total_counts_ssl_again:
            # Playwright adds ``ssl`` to a ``connect`` that already contains it.
            raw["time"] = total = phase_sum
            raw["duration_source"] = "corrected"
        raw["timings"] = phases
        if total is None:
            # Derive only when all mandatory phases are recorded. A partial sum is
            # a lower bound, not a measured request duration.
            if all(name in recorded for name in ("send", "wait", "receive")):
                raw["time"] = sum(recorded.get(name, 0.0) for name in _TOTAL_PHASES)
                raw["duration_source"] = "derived"
            else:
                raw["time"] = -1
                raw["duration_source"] = "unavailable"
                warnings.append("total timing unavailable")
        elif (
            isinstance(total, bool)
            or not isinstance(total, int | float)
            or not math.isfinite(total)
            or total < 0
        ):
            raw["time"] = -1
            raw["duration_source"] = "unavailable"
            if total != -1:
                warnings.append("invalid total timing excluded")
        raw["timing_warnings"] = warnings
        return raw

    @model_validator(mode="after")
    def _assume_utc_without_offset(self) -> Self:
        if self.started_date_time.tzinfo is None:
            self.started_date_time = self.started_date_time.replace(tzinfo=UTC)
            self.timestamp_assumed_utc = True
        try:
            _ = self.started_date_time + timedelta(milliseconds=max(self.time, 0))
            _ = self.started_date_time + timedelta(
                milliseconds=self.timings.before_response_headers_ms
            )
        except OverflowError, ValueError:
            self.time = -1
            self.duration_source = "unavailable"
            self.timings = HarTimings()
            self.timing_warnings.append("timing outside representable timestamp range excluded")
        if self.timings.ssl > self.timings.connect >= 0:
            self.timing_warnings.append("TLS exceeds connect; exclusive connect timing unavailable")
        phases = [getattr(self.timings, name) for name in _TOTAL_PHASES]
        if self.time >= 0 and all(value >= 0 for value in phases[3:]):
            phase_sum = sum(value for value in phases if value >= 0)
            if not math.isclose(self.time, phase_sum, rel_tol=0.01, abs_tol=1):
                self.timing_warnings.append("total timing differs from recorded phase sum")
        return self

    @property
    def http_version(self) -> str:
        """Normalised protocol (response first, as the request may be a placeholder)."""
        return normalize_http_version(self.response.http_version) or normalize_http_version(
            self.request.http_version
        )


class HarCreator(LenientHarModel):
    """Tool that produced the HAR (``log.creator`` / ``log.browser``)."""

    name: str = ""
    version: str = ""


class HarPageTimings(LenientHarModel):
    """Page load milestones, in ms after the page's ``startedDateTime`` (-1 = unknown)."""

    on_content_load: float = Field(-1.0, alias="onContentLoad")
    on_load: float = Field(-1.0, alias="onLoad")

    @field_validator("on_content_load", "on_load", mode="before")
    @classmethod
    def _milliseconds(cls, value: object) -> object:
        if isinstance(value, bool) or not isinstance(value, int | float):
            return -1.0
        return float(value) if value >= 0 and math.isfinite(value) else -1.0


class HarPage(LenientHarModel):
    """One page (navigation) of the capture."""

    id: str = ""
    started_date_time: datetime | None = Field(None, alias="startedDateTime")
    title: str = ""
    page_timings: HarPageTimings = Field(
        default_factory=lambda: HarPageTimings.model_validate({}), alias="pageTimings"
    )

    @model_validator(mode="after")
    def _assume_utc(self) -> Self:
        if self.started_date_time is not None and self.started_date_time.tzinfo is None:
            self.started_date_time = self.started_date_time.replace(tzinfo=UTC)
        return self


class HarLoadNotes(BaseModel):
    """What ``load_har`` left out or adjusted, so reports can say so."""

    skipped_entry_count: int = 0
    skipped_entry_reasons: list[str] = Field(default_factory=list[str])  # first few only
    non_http_entry_count: int = 0  # data:, blob:, chrome-extension:, about: ...
    corrected_duration_count: int = 0  # totals that double-counted TLS (Playwright)


class HarLog(LenientHarModel):
    """HAR log container."""

    version: str = ""
    entries: list[HarEntry]
    pages: list[HarPage] = Field(default_factory=list[HarPage])
    creator: HarCreator | None = None
    browser: HarCreator | None = None


class Har(LenientHarModel):
    """Root HAR object."""

    log: HarLog
    load_notes: HarLoadNotes = Field(default_factory=HarLoadNotes)


NETWORK_URL_SCHEMES = frozenset({"http", "https", "ws", "wss"})
SKIPPED_ENTRY_REASON_LIMIT = 5


class HarFormatError(ValueError):
    """The input is not a usable HAR document (exit code 3)."""


DEFAULT_EXPECTED_RULES: tuple[str, ...] = (
    "401:/SASLogon/*",
    "3xx:/SASLogon/*",
    "404:*/favicon.ico",
)


WAIT_PROFILES: dict[str, tuple[float, float, float]] = {
    "interactive": (500, 2000, 5000),
    "enterprise": (1000, 5000, 10000),
    "reporting": (5000, 15000, 30000),
}


def _parse_wait_limits(value: str) -> tuple[float, float, float]:
    try:
        warning, high, critical = map(float, value.split(","))
        if 0 <= warning < high < critical and math.isfinite(critical):
            return warning, high, critical
    except ValueError:
        pass
    raise ValueError("Expected increasing finite wait thresholds in ms: WARNING,HIGH,CRITICAL")


class AnalyzerSettings(BaseModel):
    """User-tunable thresholds and rules (printed in every report)."""

    profile: str = "compatibility"
    custom_limits: str = ""
    wait_overrides: dict[str, str] = Field(default_factory=dict)
    slow_endpoint_ms: float = Field(default=10_000, ge=0, allow_inf_nan=False)
    duration_exceeded_ms: float = Field(default=30_000, ge=0, allow_inf_nan=False)
    large_payload_bytes: int = Field(default=1_048_576, ge=0)
    blocking_ms: float = Field(default=5_000, ge=0, allow_inf_nan=False)
    idle_gap_ms: float = Field(default=1_000, ge=0, allow_inf_nan=False)
    large_request_body_bytes: int = Field(default=102_400, ge=0)
    redirect_chain_min_hops: int = Field(default=3, ge=1)
    timeout_cluster_min_requests: int = Field(default=3, ge=2)
    timeout_cluster_tolerance_pct: float = Field(default=2.0, gt=0, le=100, allow_inf_nan=False)
    expected_rules: list[str] = Field(default_factory=lambda: list(DEFAULT_EXPECTED_RULES))
    path_rules: list[str] = Field(default_factory=list)

    @model_validator(mode="after")
    def _validate_profile(self) -> Self:
        if self.profile not in (*WAIT_PROFILES, "compatibility", "custom"):
            raise ValueError("Choose compatibility, interactive, enterprise, reporting or custom")
        if self.custom_limits and self.profile != "custom":
            raise ValueError("--wait-limits requires --profile custom")
        if self.profile != "compatibility":
            limits = self.limits("")
            if "slow_endpoint_ms" in self.model_fields_set and self.slow_endpoint_ms != limits[0]:
                raise ValueError("Use --slow-ms alone or choose a performance profile")
            self.slow_endpoint_ms = limits[0]
        for pattern, value in self.wait_overrides.items():
            if not pattern.startswith("/"):
                raise ValueError("Endpoint overrides use /path*=WARNING,HIGH,CRITICAL")
            _parse_wait_limits(value)
        return self

    def limits(self, path: str) -> tuple[float, float, float]:
        """Return warning, high and critical wait thresholds in milliseconds."""
        for pattern, value in self.wait_overrides.items():
            if fnmatchcase(path, pattern):
                return _parse_wait_limits(value)
        if self.profile == "custom":
            return _parse_wait_limits(self.custom_limits)
        return WAIT_PROFILES.get(
            self.profile, (self.slow_endpoint_ms, self.slow_endpoint_ms, math.inf)
        )

    def wait_severity(self, url: str, wait: float) -> IssueSeverity | None:
        """Apply the first matching path rule, then the selected profile."""
        warning, high, critical = self.limits(urlsplit(url).path)
        if wait > critical:
            return IssueSeverity.CRITICAL
        if wait > high:
            return IssueSeverity.HIGH
        return IssueSeverity.MEDIUM if wait > warning else None


MIN_SAMPLES_FOR_TAIL_PERCENTILES = 20
MIN_SAMPLES_FOR_P99 = 100
OUTAGE_MIN_FAILURES = 3  # capture-level threshold for repeated endpoint problems

HTTP_STATUS_SWITCHING_PROTOCOLS = 101
HTTP_STATUS_OK = 200
HTTP_STATUS_MULTIPLE_CHOICES = 300
LONG_LIVED_RESOURCE_TYPES = frozenset({"websocket", "eventsource"})


def tail_label(stats: TimingStatistics) -> str:
    """``p95`` when there are enough samples, otherwise ``max``."""
    return "p95" if stats.count >= MIN_SAMPLES_FOR_TAIL_PERCENTILES else "max"


def tail_value(stats: TimingStatistics) -> float:
    """p95 when n >= 20; with fewer samples p95 is meaningless, so use max."""
    return known_ms(stats.p95 if stats.count >= MIN_SAMPLES_FOR_TAIL_PERCENTILES else stats.max)


# =============================================================================
# Config Facts (from ``sas-casefile config``)
# =============================================================================


class ConfigFact(BaseModel):
    """One configuration setting as written by ``sas-casefile config extract``."""

    component: str = ""
    instance: str | None = None
    file: str | None = None
    line: int | None = None
    path: str | None = None
    key: str
    value: str | None = None
    value_num: float | None = None
    unit: str | None = None


# Unit of a bare number, by component and key (checked against each product's
# documentation). A timeout whose unit is not known here is never matched: a guessed
# unit would name the wrong setting.
_UNIT_TO_SECONDS = {
    "ms": 0.001,
    "msec": 0.001,
    "milliseconds": 0.001,
    "s": 1.0,
    "sec": 1.0,
    "seconds": 1.0,
    "m": 60.0,
    "min": 60.0,
    "minutes": 60.0,
    "h": 3600.0,
    "hours": 3600.0,
}
_HTTPD_SECONDS_KEYS = frozenset(
    {"timeout", "proxytimeout", "keepalivetimeout", "connectiontimeout", "ttl", "retry"}
)
_MOD_JK_SECONDS_KEYS = frozenset({"socket_timeout", "connection_pool_timeout"})
_MOD_JK_MILLISECOND_KEYS = frozenset(
    {
        "reply_timeout",
        "connect_timeout",
        "prepost_timeout",
        "ping_timeout",
        "socket_connect_timeout",
    }
)
_TOMCAT_MILLISECOND_KEYS = frozenset(
    {"connectiontimeout", "keepalivetimeout", "asynctimeout", "connectionuploadtimeout"}
)
_TOMCAT_MINUTES_KEYS = frozenset({"session-timeout"})
_VALUE_WITH_UNIT_RE = re.compile(r"^\s*([0-9]+(?:\.[0-9]+)?)\s*([a-zA-Z]*)\s*$")


def _default_timeout_unit(component: str, key: str) -> str | None:  # noqa: PLR0911
    """Unit of a bare timeout number for ``component``/``key``; None when not known."""
    key_name = re.split(r"[./\s]", key)[-1] if component != "haproxy" else key
    if key_name.endswith("millis"):
        return "ms"
    if component in ("httpd", "apache"):
        return "s" if key_name in _HTTPD_SECONDS_KEYS else None
    if component == "nginx":
        return "s" if key_name.endswith("_timeout") else None
    if component in ("mod_jk", "jk"):
        if key_name in _MOD_JK_SECONDS_KEYS:
            return "s"
        return "ms" if key_name in _MOD_JK_MILLISECOND_KEYS else None
    if component == "tomcat":
        if key_name in _TOMCAT_MINUTES_KEYS:
            return "min"
        return "ms" if key_name in _TOMCAT_MILLISECOND_KEYS else None
    if component == "haproxy":
        return "ms" if key_name.startswith("timeout") else None
    return None


def timeout_fact_seconds(fact: ConfigFact) -> float | None:
    """Return the fact's timeout in seconds, or None if it is not a usable timeout.

    The unit comes from the fact (``unit`` or a suffix on the value), else from the
    per-product table. Unknown units give None rather than a guess.
    """
    key_lower = fact.key.lower()
    if "timeout" not in key_lower and not key_lower.endswith("millis"):
        return None
    number = fact.value_num
    unit = (fact.unit or "").lower()
    if fact.value is not None:
        match = _VALUE_WITH_UNIT_RE.match(fact.value)
        if match:
            number = float(match.group(1)) if number is None else number
            unit = unit or match.group(2).lower()
    if number is None or not math.isfinite(number) or number <= 0:
        return None
    if not unit:
        unit = _default_timeout_unit(fact.component.lower(), key_lower) or ""
    factor = _UNIT_TO_SECONDS.get(unit)
    return number * factor if factor is not None else None


def describe_fact(fact: ConfigFact) -> str:
    """Return ``component key=value (instance, file:line)`` for display."""
    location_parts = [part for part in (fact.instance, fact.file) if part]
    location = ", ".join(location_parts)
    if fact.line is not None and fact.file:
        location += f":{fact.line}"
    suffix = f" ({location})" if location else ""
    return f"{fact.component} {fact.key}={fact.value}{suffix}".strip()


def timeout_fact_applies_to_response_wait(fact: ConfigFact) -> bool:
    """Allow only known response-wait timers as duration-comparison candidates.

    These timers have different start/reset conditions. A duration match never
    establishes that the setting applied to the captured request or caused it to fail.
    """
    key = re.split(r"[./\s]", fact.key.lower())[-1]
    component = fact.component.lower()
    return (
        (component in ("httpd", "apache") and key in ("proxytimeout", "timeout"))
        or (component == "nginx" and key == "proxy_read_timeout")
        or (component in ("mod_jk", "jk") and key in ("reply_timeout", "socket_timeout"))
        or (component == "haproxy" and fact.key.lower() in ("timeout server", "timeout tunnel"))
        or (component == "tomcat" and key == "asynctimeout")
    )


def load_config_facts(path: Path) -> list[ConfigFact]:
    """Load facts from a JSON list, ``{"facts": [...]}``, or JSON Lines file."""
    text = path.read_text(encoding="utf-8")
    raw_facts: list[Any]
    try:
        loaded: Any = json.loads(text)
    except json.JSONDecodeError:
        raw_facts = [json.loads(line) for line in text.splitlines() if line.strip()]
    else:
        if isinstance(loaded, list):
            raw_facts = list(loaded)  # pyright: ignore[reportUnknownArgumentType]
        elif isinstance(loaded, dict) and "facts" in loaded:
            raw_facts = list(loaded["facts"])  # pyright: ignore[reportUnknownArgumentType]
        else:
            raw_facts = [loaded]
    return [ConfigFact.model_validate(raw) for raw in raw_facts]


# =============================================================================
# Analysis Models
# =============================================================================


class DetectedIssue(BaseModel):
    """A detected performance or error issue."""

    issue_type: IssueType
    severity: IssueSeverity
    url: str
    message: str
    details: dict[str, Any]
    timestamp: datetime
    duration_ms: float | None = None
    size_bytes: int | None = None
    domain: str = ""


class TimingStatistics(BaseModel):
    """Timing statistics in milliseconds; every figure is None when ``count`` is 0."""

    count: int = 0
    p50: float | None = None
    p95: float | None = None
    p99: float | None = None
    max: float | None = None
    mean: float | None = None
    total_duration_ms: float = 0.0

    @field_serializer("p95", when_used="json")
    def _reported_p95(self, value: float | None) -> float | None:
        return value if self.count >= MIN_SAMPLES_FOR_TAIL_PERCENTILES else None

    @field_serializer("p99", when_used="json")
    def _reported_p99(self, value: float | None) -> float | None:
        return value if self.count >= MIN_SAMPLES_FOR_P99 else None


def known_ms(value: float | None) -> float:
    """A statistic for display: -1 (shown as "-") when there were no samples."""
    return -1.0 if value is None else value


class DomainAnalysis(BaseModel):
    """Per-domain analysis summary."""

    domain: str
    total_requests: int
    failed_requests: int
    failure_rate_pct: float  # failed requests as a percentage of the host's requests
    timing_stats: TimingStatistics
    status_codes: dict[int, int]
    issue_count: int
    health: DomainHealth
    dominant_bottleneck: str = ""  # "wait", "network", "client", or "" when no timings
    expected_count: int = 0  # responses matching expected rules (not counted as failures)
    aborted_count: int = 0  # informational network errors (aborted / blocked by client)
    server_error_count: int = 0  # 5xx responses not matching an expected rule
    network_error_count: int = 0  # real network failures
    # Median TCP connect time for new connections: about one network round trip.
    round_trip_estimate_ms: float | None = None
    round_trip_sample_count: int = 0


class EndpointStats(BaseModel):
    """Aggregated statistics for an endpoint."""

    url_pattern: str
    method: str = ""
    count: int
    failure_count: int = 0  # network errors, and 4xx/5xx that no expected rule matches
    timings: TimingStatistics
    blocked_timings: TimingStatistics
    dns_timings: TimingStatistics
    connect_timings: TimingStatistics
    ssl_timings: TimingStatistics
    send_timings: TimingStatistics
    ttfb_timings: TimingStatistics
    receive_timings: TimingStatistics
    client_total_timings: TimingStatistics
    network_total_timings: TimingStatistics
    status_codes: dict[int, int]
    first_seen: datetime
    last_seen: datetime
    examples: list[str] = Field(default_factory=list)  # concrete URLs behind the template
    server_timings: dict[str, TimingStatistics] = Field(default_factory=dict)
    failed_urls: set[str] = Field(default_factory=set, exclude=True)
    successful_urls: set[str] = Field(default_factory=set, exclude=True)
    network_success_count: int = 0
    local_count: int = 0
    successful_wait_timings: TimingStatistics = Field(default_factory=TimingStatistics)
    served_total_timings: TimingStatistics = Field(default_factory=TimingStatistics)
    served_network_timings: TimingStatistics = Field(default_factory=TimingStatistics)
    served_receive_ms: float = 0
    served_queue_ms: float = 0
    served_send_ms: float = 0
    # Recorded waits and corresponding totals from the same non-5xx samples.
    served_wait_timings: TimingStatistics = Field(default_factory=TimingStatistics)


class ServiceFailureStats(BaseModel):
    """Backend/API service health and failure breakdown."""

    domain: str
    method: str
    path: str
    request_count: int
    success_count: int
    status_4xx_count: int
    status_5xx_count: int
    network_error_count: int
    duration_exceeded_count: int
    status_codes: dict[int, int]
    timings: TimingStatistics
    ttfb_timings: TimingStatistics
    network_total_timings: TimingStatistics
    first_seen: datetime
    last_seen: datetime
    aborted_count: int = 0
    expected_count: int = 0
    confirmed_network_error_count: int | None = Field(default=None, exclude=True)
    # Requests with an error outcome or over the duration threshold, each counted once.
    problem_count: int = 0

    @property
    def problem_rate(self) -> float:
        """Fraction of requests that had any problem (0.0 to 1.0)."""
        if self.request_count == 0:
            return 0.0
        return self.problem_count / self.request_count

    @property
    def is_outage(self) -> bool:
        """No healthy/expected answer and enough confirmed 5xx/network failures."""
        confirmed_net = (
            self.network_error_count
            if self.confirmed_network_error_count is None
            else self.confirmed_network_error_count
        )
        failures = confirmed_net + self.status_5xx_count
        return (
            self.success_count == 0 and self.expected_count == 0 and failures >= OUTAGE_MIN_FAILURES
        )

    @property
    def is_always_rejected(self) -> bool:
        """Every answer was an unexpected 4xx (and there were several)."""
        return (
            self.success_count == 0
            and self.expected_count == 0
            and self.network_error_count + self.status_5xx_count == 0
            and self.status_4xx_count >= OUTAGE_MIN_FAILURES
        )


class LargeRequestBody(BaseModel):
    """Request body above the large-request-body threshold."""

    url: str
    method: str
    body_size_bytes: int
    content_type: str
    timestamp: datetime
    status: int = 0
    note: str = ""  # what a body of this size is known to run into


class TimeGap(BaseModel):
    """Idle period with no request in flight, longer than the idle-gap threshold."""

    gap_duration_ms: float
    before_url: str
    after_url: str
    before_timestamp: datetime
    after_timestamp: datetime


class ConnectionReuseStats(BaseModel):
    """Connection ID statistics across the capture."""

    total_requests: int
    unique_connections: int
    reuse_ratio: float  # requests per connection (higher = better)


class HostConnectionStats(BaseModel):
    """How many requests to one host had to open a new connection."""

    domain: str
    network_request_count: int  # requests answered over the network with timings
    new_connection_count: int  # of those, requests that spent time connecting
    connection_close_count: int  # responses carrying ``Connection: close``

    @property
    def new_connection_ratio(self) -> float:
        """Fraction of requests that opened a new connection (0.0 to 1.0)."""
        if self.network_request_count == 0:
            return 0.0
        return self.new_connection_count / self.network_request_count


class PhaseBreakdown(BaseModel):
    """Time breakdown by request phase."""

    phase_name: str
    total_ms: float
    percentage_of_total: float


class CompressionAnalysis(BaseModel):
    """Compression analysis results."""

    encoding_distribution: dict[str, int]  # e.g. {"gzip": 50, "br": 20, "none": 30}
    compressible_uncompressed_count: int
    compressible_uncompressed_bytes: int
    total_responses_analyzed: int


class CacheAnalysis(BaseModel):
    """Cache analysis over GET requests answered 200 or 304."""

    cacheable_get_count: int  # browser cache hits + 304s + network 200s
    not_modified_count: int = 0  # 304 responses
    browser_cache_hit_count: int = 0  # served from memory/disk cache
    network_download_count: int = 0  # 200 responses with evidence of network activity
    unknown_cache_count: int = 0  # 200 responses lacking sufficient evidence
    possible_savings_bytes: int = 0
    repeated_url_count: int = 0
    static_repeat_count: int = 0
    static_repeat_bytes: int = 0
    repeated_download_request_count: int = 0  # network 200s for a URL fetched 2+ times
    repeated_downloads: list[dict[str, Any]]  # [{url, count, total_bytes}]
    missing_cache_control_count: int
    served_without_download_ratio: float  # (cache hits + 304s) / cacheable GETs


class EndpointElapsed(BaseModel):
    """How much of the clock one endpoint took, with overlapping requests counted once."""

    method: str
    domain: str
    endpoint: str
    request_count: int
    failure_count: int
    in_flight_ms: float  # at least one of its requests was open
    alone_ms: float  # and no other endpoint's was


class ElapsedBreakdown(BaseModel):
    """Clock time of the capture. Unlike summed request times, it never exceeds the capture."""

    capture_ms: float
    in_flight_ms: float  # at least one request was open
    idle_ms: float
    indeterminate_ms: float = 0
    concurrent_ms: float = 0
    endpoints: list[EndpointElapsed]  # the longest alone first


class RetryChain(BaseModel):
    """The same request sent again after it failed, until it worked or was given up."""

    method: str
    domain: str
    endpoint: str
    entry_indexes: list[int]
    outcomes: list[str]  # HTTP status or network error category of each attempt
    start_time: datetime
    elapsed_ms: float  # first attempt's start to the last attempt's end
    is_recovered: bool
    suspected_timeout_ms: float | None = None  # failed attempts all stopped at this length


class ErrorBurst(BaseModel):
    """A run of network errors and 5xx, each failing within the window of the previous one.

    Times are when the requests failed (start + duration), not when they started.
    """

    start_time: datetime
    end_time: datetime
    error_count: int
    affected_domains: list[str]
    endpoint_count: int = 0


class RequestRateStats(BaseModel):
    """Request rate statistics."""

    overall_requests_per_second: float
    peak_requests_per_second: float


class KeyFinding(BaseModel):
    """A synthesized key finding from the analysis."""

    category: str  # "outage", "bottleneck", "protocol", "dns", "compression", etc.
    severity: IssueSeverity
    summary: str
    recommendation: str
    confidence: str = "medium"
    interpretation: str = ""

    @property
    def guidance(self) -> str:
        """Keep the confidence in the observation separate from follow-up advice."""
        return f"Confidence {self.confidence}. {self.interpretation} Next: {self.recommendation}"

    frontend: bool = False  # generic front-end advice, shown in an informational section


class RequestSummary(BaseModel):
    """One request with its phase split (for the slowest-requests list)."""

    url: str
    method: str
    status: int
    started: datetime
    total_ms: float
    blocked_ms: float
    dns_ms: float
    connect_excl_tls_ms: float
    tls_ms: float
    send_ms: float
    wait_ms: float
    receive_ms: float
    error_category: str | None = None
    correlation: dict[str, str] = Field(default_factory=dict)
    entry_index: int = 0
    sent_at: datetime | None = None  # estimated browser send completion
    headers_at: datetime | None = None  # first response byte arrived
    ended_at: datetime | None = None
    server_ip: str = ""
    node: str = ""


class TimeoutCluster(BaseModel):
    """Similar failure durations; causes remain hypotheses.

    ``basis`` is either recorded browser ``wait`` on a 5xx or browser
    ``total minus queue`` for the other measurements.
    """

    kind: str  # "gateway" (504), "proxy_502", "network", "client_cancel", "failure"
    basis: str = "wait"
    proxy_reasons: dict[str, int] = Field(default_factory=dict)  # from error bodies
    max_queued_ms: float = 0.0  # longest browser queueing among the members
    request_count: int
    min_ms: float
    max_ms: float
    median_ms: float
    status_codes: dict[int, int]
    endpoints: dict[str, int]  # endpoint template -> count
    first_seen: datetime
    last_seen: datetime
    near_success_count: int = 0
    matching_settings: list[str] = Field(default_factory=list)
    member_entry_indexes: set[int] = Field(default_factory=set, exclude=True)


class LongLivedConnection(BaseModel):
    """A WebSocket or event stream: open by design, so not a slow request."""

    kind: str  # "websocket" or "event-stream"
    url: str
    status: int
    started: datetime
    duration_ms: float


class LatencyPopulation(BaseModel):
    """Which requests the latency percentiles cover, and what was left out."""

    measured_count: int  # answered over the network
    browser_cache_hit_count: int
    aborted_count: int
    network_error_count: int
    timing_unavailable_count: int = 0
    cache_source_unknown_count: int = 0
    service_worker_count: int = 0


class ErrorOrigin(BaseModel):
    """Headers on one host's 5xx responses next to its successful responses."""

    domain: str
    status: int
    count: int
    median_active_ms: float  # median recorded wait, or -1 if unavailable
    error_servers: dict[str, int]  # Server header value ("(none)" when absent) -> count
    success_servers: dict[str, int]
    error_content_types: dict[str, int]
    via_count: int  # error responses carrying a Via header
    reading: str  # what the header comparison is consistent with
    status_hint: str  # what this status at this duration is consistent with
    comparison_scope: str = ""  # which successes the errors were compared with
    fingerprints: dict[str, int] = Field(default_factory=dict)  # responder -> count
    exceptions: dict[str, int] = Field(default_factory=dict)  # Java exception -> count


class HostClockOffset(BaseModel):
    """``Date`` response header minus the browser's clock, per host.

    ``Date`` is stamped by whichever tier generated or rewrote it (nginx replaces the
    backend's Date by default), so ``date_servers`` lists the Server headers seen on
    the sampled responses.
    """

    domain: str
    median_seconds: float
    sample_count: int
    date_servers: dict[str, int] = Field(default_factory=dict)


class SessionEvent(BaseModel):
    """Browser-visible login redirects and session cookie updates."""

    kind: str  # "login_redirect", "route_changed", "reissued", "cookie_refreshed"
    domain: str
    timestamp: datetime
    entry_index: int
    request: str  # "METHOD /templated/path"
    detail: str
    idle_seconds: float | None = None  # since the previous request to the host ended
    cookie_scope: str = Field(default="", exclude=True)


class StallEvent(BaseModel):
    """Requests sent at different times whose first bytes all arrived together."""

    domain: str
    stall_start: datetime  # earliest moment one of the requests was sent
    release_time: datetime  # when the first of the delayed responses arrived
    release_spread_ms: float
    request_count: int
    endpoint_count: int
    min_wait_ms: float
    max_wait_ms: float
    host_median_wait_ms: float
    entry_indexes: list[int]
    connection_count: int | None = None  # distinct connection IDs, when recorded
    http_versions: list[str] = Field(default_factory=list)


class TimelineBucket(BaseModel):
    """Requests of one host that started inside one time bucket."""

    domain: str
    start: datetime
    request_count: int
    server_error_count: int
    network_error_count: int
    client_error_count: int
    wait_sample_count: int
    wait_p50_ms: float | None = None
    wait_max_ms: float | None = None


class Incident(BaseModel):
    """Failed requests of one endpoint with one signature, with their evidence."""

    severity: IssueSeverity
    domain: str
    method: str
    endpoint: str  # path template
    signature: str  # HTTP status or network error category
    outcome: RequestOutcome
    failure_count: int
    endpoint_request_count: int
    endpoint_success_count: int
    first_failure: datetime  # when the first of them failed (start + duration)
    last_failure: datetime
    first_sent: datetime | None  # earliest available browser send estimate
    min_wait_ms: float
    max_wait_ms: float
    evidence: list[str] = Field(default_factory=list)
    entry_indexes: list[int] = Field(default_factory=list)  # first few
    correlation_ids: list[str] = Field(default_factory=list)  # first few
    server_ips: list[str] = Field(default_factory=list)
    nodes: dict[str, int] = Field(default_factory=dict)
    where_to_look: list[str] = Field(default_factory=list)


class PageSummary(BaseModel):
    """One page (navigation) of the capture, with its load milestones.

    Milestones are milliseconds after the page started (-1 when not recorded); the
    requests are those whose ``pageref`` names the page.
    """

    page_id: str
    title: str  # usually the page URL
    started: datetime | None
    dom_content_loaded_ms: float = -1.0
    load_ms: float = -1.0
    request_count: int = 0
    failed_count: int = 0
    last_response_end_ms: float = -1.0  # last request of the page finished, after start


class BackendNodeStats(BaseModel):
    """Responses grouped by the X-Served-By value reported in the capture."""

    domain: str
    node: str
    source: str  # where the node name came from
    request_count: int
    server_error_count: int
    network_error_count: int
    timings: TimingStatistics


class DependencyPath(BaseModel):
    """Sequential linked requests, with gaps reported separately from activity."""

    requests: list[int]
    links: list[str]
    span_ms: float
    active_ms: float


class TransferEvidence(BaseModel):
    """Independent observations. Header and body totals can cover different subsets."""

    recorded_bytes: int = 0
    recorded_count: int = 0
    reconstructed_bytes: int = 0
    reconstructed_count: int = 0
    body_only_bytes: int = 0
    headers_bytes: int = 0
    headers_count: int = 0
    encoded_bytes: int = 0
    encoded_count: int = 0
    decoded_bytes: int = 0
    decoded_count: int = 0


class HarAnalysisReport(BaseModel):
    """Complete analysis report."""

    total_requests: int
    total_duration_ms: float
    total_bytes_transferred: int
    transfer_evidence: TransferEvidence = Field(default_factory=TransferEvidence)
    investigations: list[tuple[str, str, str]] = Field(default_factory=list)
    dependencies: list[DependencyPath] = Field(default_factory=list)
    background_candidates: dict[str, int] = Field(default_factory=dict)
    successful_timings: TimingStatistics = Field(default_factory=TimingStatistics)
    failed_timings: TimingStatistics = Field(default_factory=TimingStatistics)
    slow_dns_count: int = 0
    queued_http11_count: int = 0
    overall_timings: TimingStatistics
    blocked_timings: TimingStatistics
    dns_timings: TimingStatistics
    connect_timings: TimingStatistics
    ssl_timings: TimingStatistics
    send_timings: TimingStatistics
    ttfb_timings: TimingStatistics
    receive_timings: TimingStatistics
    status_codes: dict[int, int]
    endpoints: list[EndpointStats]
    issues: list[DetectedIssue]
    domains: list[DomainAnalysis] = []
    service_failures: list[ServiceFailureStats] = []
    referer_hostnames: dict[str, int] = Field(default_factory=dict)
    # Infrastructure diagnostic fields
    server_ips_by_domain: dict[str, list[str]] = Field(default_factory=dict)
    http_version_distribution: dict[str, int] = Field(default_factory=dict)
    large_request_bodies: list[LargeRequestBody] = Field(default_factory=list)
    large_request_body_total_count: int = Field(default=0, exclude=True)
    connection_reuse_stats: ConnectionReuseStats | None = None
    time_gaps: list[TimeGap] = Field(default_factory=list)
    time_gap_total_count: int = Field(default=0, exclude=True)
    server_software_by_domain: dict[str, dict[str, int]] = Field(default_factory=dict)
    capture_start: datetime | None = None
    capture_end: datetime | None = None
    phase_breakdown: list[PhaseBreakdown] = Field(default_factory=list)
    compression_analysis: CompressionAnalysis | None = None
    cache_analysis: CacheAnalysis | None = None
    error_bursts: list[ErrorBurst] = Field(default_factory=list)
    retry_chains: list[RetryChain] = Field(default_factory=list)
    elapsed: ElapsedBreakdown | None = None
    # Hosts outside the page's site that never answered, when several sites did that at once.
    unreached_external_hosts: list[str] = Field(default_factory=list)
    request_rate_stats: RequestRateStats | None = None
    key_findings: list[KeyFinding] = Field(default_factory=list)
    settings: AnalyzerSettings = Field(default_factory=AnalyzerSettings)
    timeout_clusters: list[TimeoutCluster] = Field(default_factory=list)
    network_errors_by_category: dict[str, int] = Field(default_factory=dict)
    aborted_request_count: int = 0  # informational: cancelled, blocked or never sent
    informational_by_category: dict[str, int] = Field(default_factory=dict)
    expected_response_count: int = 0
    config_facts_loaded: int = 0
    slowest_requests: list[RequestSummary] = Field(default_factory=list)
    capture_tool: str = ""  # log.creator / log.browser
    load_notes: HarLoadNotes = Field(default_factory=HarLoadNotes)
    assumed_utc_timestamp_count: int = 0
    long_lived_connections: list[LongLivedConnection] = Field(default_factory=list)
    latency_population: LatencyPopulation | None = None
    host_connection_stats: list[HostConnectionStats] = Field(default_factory=list)
    error_origins: list[ErrorOrigin] = Field(default_factory=list)
    clock_offsets: list[HostClockOffset] = Field(default_factory=list)
    backend_nodes: list[BackendNodeStats] = Field(default_factory=list)
    timing_warning_count: int = 0
    timing_warning_examples: list[str] = Field(default_factory=list)
    derived_duration_count: int = 0
    unavailable_duration_count: int = 0
    transfer_unknown_count: int = 0
    transfer_body_only_count: int = 0
    backend_unknown_request_count: int = 0
    backend_unknown_failure_count: int = 0
    backend_ambiguous_request_count: int = 0  # several different routes in one cookie header
    idle_gap_unknown_count: int = 0  # gaps not judged: a request of unknown length came first
    session_events: list[SessionEvent] = Field(default_factory=list)
    cookie_header_request_count: int = 0  # requests whose Cookie/Set-Cookie headers were kept
    stall_events: list[StallEvent] = Field(default_factory=list)
    timeline: list[TimelineBucket] = Field(default_factory=list)
    timeline_bucket_seconds: int = 0
    incidents: list[Incident] = Field(default_factory=list)
    log_correlation: list[RequestSummary] = Field(default_factory=list)
    max_request_header_bytes: int = 0
    max_request_header_note: str = ""
    pages: list[PageSummary] = Field(default_factory=list)
    error_body_count: int = 0  # 4xx/5xx responses whose body text the capture kept
    error_response_count: int = 0  # 4xx/5xx responses in all

    @property
    def headline_severity(self) -> IssueSeverity | None:
        """Highest priority across operational findings and incidents."""
        return min(
            [f.severity for f in self.key_findings if not f.frontend]
            + [incident.severity for incident in self.incidents],
            key=list(IssueSeverity).index,
            default=None,
        )


# =============================================================================
# HAR Analyzer
# =============================================================================
