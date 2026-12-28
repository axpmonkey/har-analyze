"""Per-entry network error classification, timings, error fingerprints, and cookies."""

from __future__ import annotations

import base64
import binascii
import json
import math
import re
from dataclasses import dataclass
from datetime import UTC, datetime, timedelta
from email.utils import parsedate_to_datetime
from typing import cast
from urllib.parse import urlsplit

from .formatting import (
    format_bytes,
    parse_nonneg_int,
    split_header_fields,
)
from .models import (
    CHROME_DEVTOOLS_PRODUCER,
    ERROR_BODY_MAX_CHARS,
    HTTP_STATUS_BAD_REQUEST,
    HTTP_STATUS_NOT_MODIFIED,
    HTTP_STATUS_OK,
    HTTP_STATUS_SWITCHING_PROTOCOLS,
    HarEntry,
    HarHeader,
)

__all__ = [
    "FORM_URLENCODED",
    "HEADER_SIZE_STATUSES",
    "HTTP_STATUS_PAYLOAD_TOO_LARGE",
    "INFORMATIONAL_ERROR_CATEGORIES",
    "INFORMATIONAL_LABELS",
    "JSESSIONID_ROUTE_RE",
    "NETWORK_ERROR_HINTS",
    "PRE_SEND_ERROR_CATEGORIES",
    "REQUEST_HEADER_BLOCK_LIMIT_BYTES",
    "REQUEST_HEADER_FIELD_LIMIT_BYTES",
    "REQUEST_HEADER_LIMIT_NOTE",
    "REQUEST_HEADER_NEAR_LIMIT_BYTES",
    "ROUTEID_RE",
    "SESSION_ROUTE_RE",
    "TOMCAT_MAX_POST_SIZE_BYTES",
    "ErrorFingerprint",
    "RequestHeaderSize",
    "classify_network_error",
    "content_encoding",
    "correlation_headers",
    "decoded_body_bytes",
    "entry_end_time",
    "error_fingerprint",
    "has_cookie_headers",
    "header_values",
    "is_browser_cache_hit",
    "is_real_network_error",
    "is_served_locally",
    "is_service_worker_response",
    "long_lived_kind",
    "parse_server_timings",
    "request_active_ms",
    "request_header_size",
    "request_sent_time",
    "response_body_text",
    "response_content_type",
    "response_header",
    "response_headers_time",
    "routes_in",
    "session_cookie_updates",
]

INFORMATIONAL_ERROR_CATEGORIES = frozenset(
    {"aborted", "blocked_by_client", "blocked_by_page_policy", "not_sent"}
)
_NETWORK_ERROR_CATEGORIES: tuple[tuple[str, tuple[str, ...]], ...] = (
    (
        "aborted",
        (
            "ERR_ABORTED",
            "ERR_CANCELED",
            "ERR_CANCELLED",
            "NS_BINDING_ABORTED",
            "LOAD REQUEST CANCELLED",  # WebKit
            "CLIENT DISCONNECTED",  # mitmproxy: the browser went away
        ),
    ),
    ("blocked_by_client", ("ERR_BLOCKED_BY_CLIENT", "NS_ERROR_TRACKING_URI")),
    # The page's own policy stopped the request before it was sent (Playwright writes
    # the reason: "csp", "mixed-content", "inspector", ...).
    (
        "blocked_by_page_policy",
        ("ERR_BLOCKED_BY_CSP", "MIXED-CONTENT", "MIXED_CONTENT", "NS_ERROR_CONTENT_BLOCKED"),
    ),
    # The server's own headers (CORP/COEP/X-Frame-Options, opaque-response blocking)
    # made the browser discard the response: a server-side configuration matter.
    ("blocked_by_response_policy", ("ERR_BLOCKED_BY_RESPONSE", "ERR_BLOCKED_BY_ORB")),
    ("cors_rejected", ("NOT ALLOWED BY ACCESS-CONTROL-ALLOW-ORIGIN", "CORS")),
    (
        "connection_refused",
        (
            "ERR_CONNECTION_REFUSED",
            "NS_ERROR_CONNECTION_REFUSED",
            "CONNECTION REFUSED",
            "CONNECT CALL FAILED",
        ),
    ),
    (
        "timed_out",
        ("ERR_TIMED_OUT", "ERR_CONNECTION_TIMED_OUT", "NS_ERROR_NET_TIMEOUT", "TIMED OUT"),
    ),
    (
        "dns",
        (
            "ERR_NAME_NOT_RESOLVED",
            "ERR_NAME_RESOLUTION_FAILED",
            "NS_ERROR_UNKNOWN_HOST",
            "NAME OR SERVICE NOT KNOWN",
            "ERROR RESOLVING",
            "NODENAME NOR SERVNAME",
            "COULD NOT RESOLVE",
        ),
    ),
    (
        "tls",
        ("ERR_SSL_", "ERR_CERT_", "SSL_ERROR_", "SEC_ERROR_", "ERR_QUIC_HANDSHAKE", "CERTIFICATE"),
    ),
    # The response started and was cut off, or the stream was reset part-way.
    (
        "truncated_response",
        (
            "ERR_INCOMPLETE_CHUNKED_ENCODING",
            "ERR_INVALID_CHUNKED_ENCODING",
            "ERR_CONTENT_LENGTH_MISMATCH",
            "ERR_HTTP2_PROTOCOL_ERROR",
            "ERR_SPDY_PROTOCOL_ERROR",
            "ERR_QUIC_PROTOCOL_ERROR",
            "ERR_RESPONSE_HEADERS_TRUNCATED",
            "NS_ERROR_NET_PARTIAL_TRANSFER",
        ),
    ),
    ("empty_response", ("ERR_EMPTY_RESPONSE",)),
    (
        "connection_reset",
        (
            "ERR_CONNECTION_RESET",
            "ERR_CONNECTION_CLOSED",
            "ERR_CONNECTION_ABORTED",
            "NS_ERROR_NET_RESET",
            "NS_ERROR_NET_INTERRUPT",
            "CONNECTION RESET",
            "CONNECTION TERMINATED UNEXPECTEDLY",  # WebKit
            "SERVER CLOSED CONNECTION",  # mitmproxy
        ),
    ),
    (
        "proxy_tunnel",
        (
            "ERR_TUNNEL_CONNECTION_FAILED",
            "ERR_PROXY_CONNECTION_FAILED",
            "NS_ERROR_PROXY_CONNECTION_REFUSED",
        ),
    ),
    (
        "client_network_changed",
        (
            "ERR_NETWORK_CHANGED",
            "ERR_INTERNET_DISCONNECTED",
            "ERR_ADDRESS_UNREACHABLE",
            "NS_ERROR_OFFLINE",
        ),
    ),
    (
        "too_many_redirects",
        ("ERR_TOO_MANY_REDIRECTS", "NS_ERROR_REDIRECT_LOOP", "CANNOT FOLLOW MORE THAN"),
    ),
    # Chrome reports net::ERR_FAILED for CORS rejections and other unspecific failures.
    ("generic_failure", ("ERR_FAILED",)),
)
# How informational categories are named to the reader.
INFORMATIONAL_LABELS: dict[str, str] = {
    "aborted": "cancelled by the browser",
    "blocked_by_client": "blocked by a browser extension",
    "blocked_by_page_policy": "blocked by the page's own policy (CSP, mixed content)",
    "not_sent": "not sent by the browser (no reason recorded; often CSP)",
}

# What each category is consistent with (shown only for categories that occurred).
NETWORK_ERROR_HINTS: dict[str, str] = {
    "connection_reset": "a proxy or server closed or reset the connection",
    "connection_refused": "nothing was listening on the address (service down or blocked)",
    "timed_out": "no answer at the network level (firewall drop, host down, overload)",
    "dns": "the hostname did not resolve on the client",
    "tls": "certificate or TLS protocol setup",
    "empty_response": (
        "the connection closed before any response bytes. Check proxy and upstream logs"
    ),
    "truncated_response": (
        "the response was cut off mid-stream (proxy timeout during a streamed response, "
        "backend abort, or an HTTP/2 stream reset)"
    ),
    "proxy_tunnel": "the client-side forward proxy could not reach the site",
    "client_network_changed": "the client machine's own network changed or dropped",
    "too_many_redirects": "a redirect loop the browser gave up on",
    "blocked_by_response_policy": (
        "the server's response headers (CORP/COEP/X-Frame-Options) made the browser discard it"
    ),
    "cors_rejected": (
        "the browser received a response but refused it, most often because it lacked the "
        "CORS headers the page's origin needs"
    ),
    "generic_failure": "unspecific browser failure (often a CORS rejection; see the console)",
    "no_response": "no HTTP response or error reason was recorded; cause unknown",
    "other": "an error this tool does not classify",
}


def classify_network_error(entry: HarEntry) -> str | None:
    """Return a network error category, or None when the request got a response.

    ``aborted``, ``blocked_by_client``, ``blocked_by_page_policy`` and ``not_sent`` are
    informational (user navigated away, app cancelled polling, ad blocker, the page's
    Content-Security-Policy); every other category is a real failure.
    """
    error = entry.response.error
    if not error:
        return _classify_without_error_text(entry)
    error_upper = error.upper()
    category = next(
        (
            name
            for name, markers in _NETWORK_ERROR_CATEGORIES
            if any(marker in error_upper for marker in markers)
        ),
        None,
    )
    if category is None:
        return "blocked_by_page_policy" if error_upper.strip() in _POLICY_REASONS else "other"
    if entry.response.status > 0:
        # A status line arrived first: a later abort does not undo it (the browser
        # stopped reading), a close means the body was cut off, and a generic failure
        # on a received response is the browser refusing it (Chrome reports CORS
        # rejections this way).
        return _AFTER_STATUS_CATEGORY.get(category, category)
    return category


_POLICY_REASONS = frozenset({"CSP", "INSPECTOR", "SUBRESOURCE-FILTER", "DEVTOOLS"})
_AFTER_STATUS_CATEGORY: dict[str, str | None] = {
    "aborted": None,
    "connection_reset": "truncated_response",
    "empty_response": "truncated_response",
    "generic_failure": "cors_rejected",
}


def _classify_without_error_text(entry: HarEntry) -> str | None:
    """No error text: a response was received, never sent, or not recorded at all."""
    if entry.response.status != 0:
        return None
    timings = entry.timings
    nothing_sent = all(
        value <= 0 for value in (timings.dns, timings.connect, timings.send, timings.wait)
    )
    # Chrome writes ``_error: ""`` for requests its own policy stopped (CSP, mixed
    # content); they never reached the network.
    if entry.response.error_recorded_empty and nothing_sent:
        return "not_sent"
    return "no_response"


def is_real_network_error(entry: HarEntry) -> bool:
    """Return True for network failures that are not informational (e.g. aborted)."""
    category = classify_network_error(entry)
    return category is not None and category not in INFORMATIONAL_ERROR_CATEGORIES


_SERVER_TIMING_DUR_RE = re.compile(r'\s*dur\s*=\s*"?([0-9]+(?:\.[0-9]+)?)"?\s*', re.I)
_DURATION_WITH_UNIT_RE = re.compile(r"^\s*([0-9]+(?:\.[0-9]+)?)\s*(ms|s|sec|seconds)?\s*$", re.I)


def parse_server_timings(headers: list[HarHeader]) -> dict[str, float]:
    """Extract server-reported timings (ms) from ``Server-Timing`` and custom headers.

    Supports ``Server-Timing: app;dur=123.4, db;dur=5``, ``X-Response-Time: 123ms``
    (bare number = ms) and ``X-Runtime: 0.123`` (seconds, Rails/Rack convention).
    """
    timings: dict[str, float] = {}
    for header in headers:
        name = header.name.lower()
        if name == "server-timing":
            for metric in split_header_fields(header.value, ","):
                metric_name, *parameters = split_header_fields(metric, ";")
                metric_name = metric_name.strip()
                for parameter in parameters:
                    match = _SERVER_TIMING_DUR_RE.fullmatch(parameter)
                    if metric_name and match:
                        duration = float(match.group(1))
                        if math.isfinite(duration):
                            timings.setdefault(metric_name, duration)
                        break
        elif name in ("x-response-time", "x-runtime"):
            match = _DURATION_WITH_UNIT_RE.match(header.value)
            if not match:
                continue
            value = float(match.group(1))
            unit = (match.group(2) or ("s" if name == "x-runtime" else "ms")).lower()
            duration = value if unit == "ms" else value * 1000
            if math.isfinite(duration):
                timings.setdefault(header.name, duration)
    return timings


JSESSIONID_ROUTE_RE = re.compile(
    r"(?:^|[;,\s])JSESSIONID=[^;,\s.]+\.([A-Za-z0-9_.-]{1,64})(?=[;,\s]|$)"
)
ROUTEID_RE = re.compile(r"(?:^|[;,\s])ROUTEID=\.?([A-Za-z0-9_.-]{1,64})(?=[;,\s]|$)")
_JSESSIONID_SET_RE = re.compile(r"(?:^|\n)\s*JSESSIONID=([^;,\s]*)([^\n]*)")
SESSION_ROUTE_RE = re.compile(r"[A-Za-z0-9_.-]{1,64}")

_CORRELATION_HEADER_RE = re.compile(
    r"^(x-[a-z0-9-]*(request|correlation|trace)-?id|traceparent|request-id|x-amzn-trace-id)$"
)


def correlation_headers(entry: HarEntry) -> dict[str, str]:
    """Return allowlisted correlation-ID headers from the request and response."""
    request_ids = {
        header.name.lower(): header.value
        for header in entry.request.headers
        if _CORRELATION_HEADER_RE.match(header.name.lower())
    }
    response_ids = {
        header.name.lower(): header.value
        for header in entry.response.headers
        if _CORRELATION_HEADER_RE.match(header.name.lower())
    }
    return (
        request_ids
        | response_ids
        | {
            f"request:{name}": value
            for name, value in request_ids.items()
            if name in response_ids and response_ids[name] != value
        }
    )


# Second-level labels under which countries register names (example.co.uk, example.com.au).


def entry_end_time(entry: HarEntry) -> datetime:
    """Return when the request finished (start + total time)."""
    return entry.started_date_time + timedelta(milliseconds=max(entry.time, 0.0))


def is_service_worker_response(entry: HarEntry) -> bool:
    """True when a service worker answered (Chrome ``_fetchedViaServiceWorker``).

    If the worker fetched from the network, that fetch is its own entry in the
    capture, so this one is not counted as network traffic a second time.
    """
    return entry.response.fetched_via_service_worker


def is_browser_cache_hit(entry: HarEntry) -> bool:
    """Return True when the browser served the response from memory/disk cache.

    Chrome DevTools marks every hit with ``_fromCache`` (memory or disk), so for its
    captures that marker alone decides. Other producers (Playwright) write no marker:
    a 200 with ``_transferSize`` 0, no error and no DNS or connection setup is a hit.
    """
    if (
        entry.response.status == HTTP_STATUS_NOT_MODIFIED
        or entry.response.fetched_via_service_worker
    ):
        return False
    if entry.from_cache in ("memory", "disk", "memory-cache", "disk-cache", "cache"):
        return True
    if entry.producer == CHROME_DEVTOOLS_PRODUCER:
        return False
    return (
        entry.response.status == HTTP_STATUS_OK
        and entry.response.transfer_size == 0
        and not entry.response.error
        and entry.timings.dns <= 0
        and entry.timings.connect <= 0
    )


def is_served_locally(entry: HarEntry) -> bool:
    """Answered without the network: browser cache or service worker."""
    return is_browser_cache_hit(entry) or is_service_worker_response(entry)


def response_header(entry: HarEntry, name: str) -> str | None:
    """Return the first response header called ``name`` (case-insensitive), or None."""
    name_lower = name.lower()
    for header in entry.response.headers:
        if header.name.lower() == name_lower:
            return header.value
    return None


def response_content_type(entry: HarEntry) -> str:
    """Content-Type header, else ``content.mimeType``, lower-cased ("" when unknown)."""
    value = response_header(entry, "content-type")
    if not value and entry.response.content:
        value = entry.response.content.mime_type
    return (value or "").lower().strip()


def long_lived_kind(entry: HarEntry) -> str | None:
    """Return ``websocket`` / ``event-stream`` for connections that stay open by design.

    Their duration is the lifetime of the connection, not a response time, so they are
    kept out of latency statistics and duration rules. A failed handshake (any other
    status) is an ordinary request.
    """
    resource_type = (entry.resource_type or "").lower()
    status = entry.response.status
    is_websocket = resource_type == "websocket" or urlsplit(entry.request.url).scheme.lower() in (
        "ws",
        "wss",
    )
    # HTTP/1.1 upgrades answer 101; WebSockets over HTTP/2 (RFC 8441) and HTTP/3 answer 200.
    if status == HTTP_STATUS_SWITCHING_PROTOCOLS or (is_websocket and status == HTTP_STATUS_OK):
        return "websocket"
    is_event_stream = resource_type == "eventsource" or response_content_type(entry).startswith(
        "text/event-stream"
    )
    if is_event_stream and status == HTTP_STATUS_OK:
        return "event-stream"
    return None


def request_active_ms(entry: HarEntry) -> float:
    """Total minus recorded queueing; still includes setup, upload and download.

    This is not the duration seen by a proxy or application execution timer.
    """
    return max(entry.time - max(entry.timings.blocked, 0.0), 0.0)


def content_encoding(entry: HarEntry) -> str:
    """Response ``Content-Encoding`` lower-cased ("identity" when absent)."""
    value = (response_header(entry, "content-encoding") or "").strip().lower()
    return value or "identity"


def decoded_body_bytes(entry: HarEntry) -> int:
    """Size of the response body after decoding, or -1 when the capture does not say.

    0 for 304 and HEAD (no body crossed). Producers disagree on ``content.size``:
    mitmproxy writes the encoded size there, so ``bodySize + compression`` is used
    when it is larger.
    """
    if entry.response.status == HTTP_STATUS_NOT_MODIFIED or entry.request.method.upper() == "HEAD":
        return 0
    content = entry.response.content
    size = content.size if content else -1
    body = entry.response.body_size
    if content and content.compression > 0 and body >= 0:
        size = max(size, body + content.compression)
    if content_encoding(entry) != "identity":
        return size
    declared = response_header(entry, "content-length") or ""
    # Unencoded: Content-Length is the body size. Chrome writes content.size 0 when a
    # service worker consumed the body, and its bodySize is one byte high on HTTP/1.1.
    declared_int = parse_nonneg_int(declared)
    if declared_int is not None and (size < 0 or (size == 0 and body > 0)):
        return declared_int
    if size >= 0:
        return size
    return body


def request_sent_time(entry: HarEntry) -> datetime | None:
    """Estimate browser send completion from available phases and a recorded send."""
    timings = entry.timings
    if (
        timings.send < 0
        or classify_network_error(entry) in PRE_SEND_ERROR_CATEGORIES
        or is_served_locally(entry)
    ):
        return None
    phases = (timings.blocked, timings.dns, timings.connect, timings.send)
    elapsed_ms = sum(phase for phase in phases if phase >= 0)
    if entry.time >= 0 and elapsed_ms > entry.time + 1e-6:
        return None
    return entry.started_date_time + timedelta(milliseconds=elapsed_ms)


def response_headers_time(entry: HarEntry) -> datetime | None:
    """Estimate first byte arrival for requests with an HTTP status and recorded wait."""
    sent_at = request_sent_time(entry)
    if sent_at is None or entry.response.status == 0 or entry.timings.wait < 0:
        return None
    return sent_at + timedelta(milliseconds=entry.timings.wait)


PRE_SEND_ERROR_CATEGORIES = frozenset(
    {
        "dns",
        "tls",
        "connection_refused",
        "proxy_tunnel",
        "blocked_by_client",
        "blocked_by_page_policy",
        "not_sent",
    }
)


# -----------------------------------------------------------------------------
# Request header size
# -----------------------------------------------------------------------------

# Default request-header limits (checked against each product's documentation):
# Tomcat maxHttpHeaderSize 8192 bytes for the request line plus all headers; httpd
# LimitRequestFieldSize 8190 bytes per header field; nginx large_client_header_buffers
# 4 x 8k, one field per buffer.
REQUEST_HEADER_BLOCK_LIMIT_BYTES = 8_192
REQUEST_HEADER_FIELD_LIMIT_BYTES = 8_190
REQUEST_HEADER_NEAR_LIMIT_BYTES = 6_144
REQUEST_HEADER_LIMIT_NOTE = (
    "check effective request line, header block and individual field limits at each hop"
)
HEADER_SIZE_STATUSES = frozenset({400, 431})


@dataclass(frozen=True)
class RequestHeaderSize:
    """Size of a request's header block and of its largest field."""

    total_bytes: int
    largest_field: str
    largest_field_bytes: int
    computed: bool  # summed from the recorded headers (``headersSize`` was absent)

    @property
    def near_default_limit(self) -> bool:
        """Whether the block or its largest field reaches a common default limit."""
        return (
            self.total_bytes >= REQUEST_HEADER_BLOCK_LIMIT_BYTES
            or self.largest_field_bytes >= REQUEST_HEADER_FIELD_LIMIT_BYTES
        )

    def describe(self) -> str:
        """``9.1 KiB (largest field Cookie 9.0 KiB; estimated from the captured request)``."""
        text = format_bytes(self.total_bytes)
        parts: list[str] = []
        if self.largest_field:
            parts.append(
                f"largest field {self.largest_field} {format_bytes(self.largest_field_bytes)}"
            )
        if self.computed:
            parts.append("estimated from the captured request; headers may be omitted")
        return f"{text} ({'; '.join(parts)})" if parts else text


def request_header_size(entry: HarEntry) -> RequestHeaderSize | None:
    """Request header bytes: ``headersSize`` when recorded, else summed from the headers."""
    headers = entry.request.headers
    largest_name, largest_bytes, summed = "", 0, 0
    for header in headers:
        field_bytes = len(header.name.encode()) + len(header.value.encode()) + 4  # ": " + CRLF
        summed += field_bytes
        if field_bytes > largest_bytes:
            largest_name, largest_bytes = header.name, field_bytes
    if entry.request.headers_size > 0:
        return RequestHeaderSize(entry.request.headers_size, largest_name, largest_bytes, False)
    if not headers:
        return None
    parts = urlsplit(entry.request.url)
    target = parts.path or "/"
    if parts.query:
        target += "?" + parts.query
    version = entry.request.http_version or "HTTP/1.1"
    request_line = f"{entry.request.method} {target} {version}\r\n\r\n"
    return RequestHeaderSize(summed + len(request_line.encode()), largest_name, largest_bytes, True)


# -----------------------------------------------------------------------------
# Error response fingerprint (which tier wrote the error page)
# -----------------------------------------------------------------------------

FORM_URLENCODED = "application/x-www-form-urlencoded"
# Tomcat maxPostSize: default 2 MiB of form body is parsed into request parameters.
TOMCAT_MAX_POST_SIZE_BYTES = 2_097_152
HTTP_STATUS_PAYLOAD_TOO_LARGE = 413

_TOMCAT_VERSION_RE = re.compile(r"Apache Tomcat/([0-9][0-9A-Za-z.\-]{0,20})")
_TOMCAT_STATUS_TITLE_RE = re.compile(r"HTTP Status \d{3}\s+[\u2013-]")
_HTTPD_SIGNATURE_RE = re.compile(r"<address>Apache(?:/([0-9][0-9.]{0,12}))?")
_HTTPD_REASON_RE = re.compile(r"Reason:\s*(?:<strong>)?\s*([A-Za-z][A-Za-z0-9 .:'_-]{2,80})")
_NGINX_BODY_RE = re.compile(r"<center>nginx(?:/([0-9][0-9.]{0,12}))?</center>")
_JAVA_EXCEPTION_RE = re.compile(
    r"\b((?:[a-z_][A-Za-z0-9_$]*\.)+[A-Z][A-Za-z0-9_$]*(?:Exception|Error|Throwable))\b"
)
_JAVA_CAUSED_BY_RE = re.compile(r"Caused by:\s*((?:[a-z_][A-Za-z0-9_$]*\.)+[A-Z][A-Za-z0-9_$]*)")
_JAVA_FRAME_RE = re.compile(
    r"\bat\s+((?:[A-Za-z_$][A-Za-z0-9_$]*\.)+[A-Za-z_$<][A-Za-z0-9_$<>]*)"
    r"\(([A-Za-z0-9_$.]{1,60}(?::\d+)?)\)"
)
_SPRING_BOOT_ERROR_KEYS = frozenset({"timestamp", "status", "error", "path"})


@dataclass(frozen=True)
class ErrorFingerprint:
    """What an error response says about the tier that produced it.

    Only product names, versions, a fixed proxy reason phrase and Java class / frame
    names are kept; exception messages and other body text are never copied.
    """

    responder: str = ""  # e.g. "Tomcat default error page (Apache Tomcat/9.0.85)"
    source: str = ""  # "body" or "headers"
    proxy_reason: str = ""  # httpd "Reason:" phrase, e.g. "Error reading from remote server"
    exception: str = ""  # first Java exception class in the body
    root_cause: str = ""  # last "Caused by:" class
    first_frame: str = ""  # first "at pkg.Class.method(File.java:NN)" frame

    def describe(self) -> str:
        """One-line evidence text ("" when there is none)."""
        parts: list[str] = []
        if self.responder:
            parts.append(f"{self.responder} [{self.source}]")
        if self.proxy_reason:
            parts.append(f'reason "{self.proxy_reason}"')
        if self.exception:
            exception = self.exception
            if self.root_cause and self.root_cause != self.exception:
                exception += f" (root cause {self.root_cause})"
            parts.append(exception)
        if self.first_frame:
            parts.append(f"at {self.first_frame}")
        return "; ".join(parts)


def response_body_text(entry: HarEntry) -> str:
    """Recorded response body as text, capped; "" when the exporter kept none."""
    content = entry.response.content
    if content is None or not content.text:
        return ""
    text = content.text[: ERROR_BODY_MAX_CHARS * 2]
    if content.encoding.lower() == "base64":
        cleaned = re.sub(r"\s+", "", text)
        try:
            text = base64.b64decode(
                cleaned[: len(cleaned) - len(cleaned) % 4], validate=False
            ).decode("utf-8", errors="replace")
        except binascii.Error, ValueError:
            return ""
    return text[:ERROR_BODY_MAX_CHARS]


def _spring_boot_error(body: str) -> tuple[bool, str]:
    """(is Spring Boot's default error JSON, exception class if it names one)."""
    if not body.lstrip().startswith("{"):
        return False, ""
    try:
        loaded: object = json.loads(body)
    except ValueError:
        return False, ""
    if not isinstance(loaded, dict):
        return False, ""
    fields = cast("dict[str, object]", loaded)
    if not fields.keys() >= _SPRING_BOOT_ERROR_KEYS:
        return False, ""
    exception = fields.get("exception")
    return True, exception if isinstance(exception, str) else ""


def _header_responder(entry: HarEntry) -> str:
    """Responder named by headers alone; weaker than a body fingerprint."""
    server = (response_header(entry, "server") or "").strip()
    server_lower = server.lower()
    if server_lower.startswith("awselb"):
        return f"AWS load balancer (Server: {server})"
    if server_lower.startswith("apache-coyote"):
        return f"Tomcat connector (Server: {server})"
    content_type = (response_header(entry, "content-type") or "").lower().replace(" ", "")
    if content_type == "text/html;charset=iso-8859-1":
        # httpd's built-in error documents are sent with exactly this type.
        return "Content-Type matches httpd's built-in error documents (weak clue)"
    if content_type == "text/html;charset=utf-8" and response_header(entry, "content-language"):
        # Tomcat's ErrorReportValve sets text/html, utf-8 and the response locale.
        return "headers match Tomcat's default error page (weak clue)"
    return ""


def error_fingerprint(entry: HarEntry) -> ErrorFingerprint | None:
    """Fingerprint a 4xx/5xx response from its body and headers; None for no evidence."""
    if entry.response.status < HTTP_STATUS_BAD_REQUEST:
        return None
    body = response_body_text(entry)
    responder = ""
    proxy_reason = ""
    exception = ""
    if body:
        tomcat_version = _TOMCAT_VERSION_RE.search(body)
        httpd_signature = _HTTPD_SIGNATURE_RE.search(body)
        nginx_body = _NGINX_BODY_RE.search(body)
        is_spring_boot, spring_exception = _spring_boot_error(body)
        if tomcat_version or _TOMCAT_STATUS_TITLE_RE.search(body):
            version = f" (Apache Tomcat/{tomcat_version.group(1)})" if tomcat_version else ""
            responder = f"Tomcat default error page{version}"
        elif "-//IETF//DTD HTML 2.0//EN" in body or httpd_signature:
            version = (
                f" (Apache/{httpd_signature.group(1)})"
                if httpd_signature and httpd_signature.group(1)
                else ""
            )
            responder = f"Apache httpd error document{version}"
            reason = _HTTPD_REASON_RE.search(body)
            if reason:
                proxy_reason = reason.group(1).strip()
        elif nginx_body:
            version = f" (nginx/{nginx_body.group(1)})" if nginx_body.group(1) else ""
            responder = f"nginx error page{version}"
        elif is_spring_boot:
            responder = "Spring Boot default error JSON (application tier)"
            exception = spring_exception
    exception_match = _JAVA_EXCEPTION_RE.search(body) if body else None
    if exception_match and not exception:
        exception = exception_match.group(1)
    causes = _JAVA_CAUSED_BY_RE.findall(body) if body else []
    frame = _JAVA_FRAME_RE.search(body) if body else None
    if exception and not responder:
        responder = "Java application (stack trace in the response body)"
    source = "body" if responder else ""
    if not responder:
        responder = _header_responder(entry)
        source = "headers" if responder else ""
    if not responder and not exception:
        return None
    return ErrorFingerprint(
        responder=responder,
        source=source,
        proxy_reason=proxy_reason,
        exception=exception,
        root_cause=causes[-1] if causes else "",
        first_frame=f"{frame.group(1)}({frame.group(2)})" if frame else "",
    )


# -----------------------------------------------------------------------------
# Session cookies (route names only; session IDs are never kept)
# -----------------------------------------------------------------------------


def routes_in(pattern: re.Pattern[str], values: list[str]) -> list[str]:
    """Distinct route names matched in the header values, in first-seen order."""
    routes: list[str] = []
    for value in values:
        for match in pattern.finditer(value):
            if match.group(1) not in routes:
                routes.append(match.group(1))
    return routes


def header_values(headers: list[HarHeader], name: str) -> list[str]:
    """Return every header value matching ``name`` (case-insensitive)."""
    return [header.value for header in headers if header.name.lower() == name]


def has_cookie_headers(entry: HarEntry) -> bool:
    """True when the capture kept this request's Cookie or Set-Cookie headers."""
    return bool(
        header_values(entry.request.headers, "cookie")
        or header_values(entry.response.headers, "set-cookie")
    )


def session_cookie_updates(entry: HarEntry) -> list[tuple[str, str, str]]:
    """Cookie domain, path and value for each JSESSIONID update, for in-memory comparison."""
    parts = urlsplit(entry.request.url)
    hostname = parts.hostname or ""
    default_path = parts.path.rpartition("/")[0] or "/"
    updates: list[tuple[str, str, str]] = []
    for value in header_values(entry.response.headers, "set-cookie"):
        for match in _JSESSIONID_SET_RE.finditer(value):
            session_id, raw_attributes = match.groups()
            attributes: dict[str, str] = {}
            for raw_attribute in raw_attributes.split(";"):
                name, _, attribute_value = raw_attribute.strip().partition("=")
                attributes[name.strip().lower()] = attribute_value.strip()
            domain = attributes.get("domain", "").lower().removeprefix(".") or hostname
            if domain != hostname and not hostname.endswith("." + domain):
                continue
            path = attributes.get("path", "")
            if not path.startswith("/"):
                path = default_path
            max_age = attributes.get("max-age", "")
            if re.fullmatch(r"-?[0-9]+", max_age):
                if max_age.startswith("-") or not max_age.strip("0"):
                    session_id = ""
            elif expires := attributes.get("expires"):
                try:
                    expires_at = parsedate_to_datetime(expires)
                except ValueError, TypeError, OverflowError:
                    pass
                else:
                    if expires_at.tzinfo is None:
                        expires_at = expires_at.replace(tzinfo=UTC)
                    if expires_at <= entry.started_date_time:
                        session_id = ""
            updates.append((domain, path, session_id))
    return updates
