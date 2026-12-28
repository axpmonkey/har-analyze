"""What the tabs draw: one row per request, and the totals behind each graph.

Every classification and size comes from ``HarAnalyzer``, so the window cannot disagree
with the report. Nothing here needs Qt.
"""

from __future__ import annotations

import math
from collections import defaultdict
from collections.abc import Callable, Iterable
from dataclasses import dataclass
from datetime import UTC, datetime, timedelta
from enum import StrEnum
from pathlib import PurePosixPath
from urllib.parse import urlsplit

from ..cli import (
    PROBLEM_OUTCOMES,
    Har,
    HarAnalyzer,
    HarEntry,
    Incident,
    RequestOutcome,
    classify_network_error,
    correlation_headers,
    decoded_body_bytes,
    long_lived_kind,
    parse_server_timings,
    redact_url,
    response_content_type,
)


class Phase(StrEnum):
    """Phases of a request in the order they happen, named as in the report."""

    QUEUED = "Queued"
    DNS = "DNS"
    TCP = "Connect excl. TLS"
    TLS = "TLS"
    SEND = "Send"
    WAIT = "Wait (TTFB)"
    RECEIVE = "Receive"


@dataclass(frozen=True, slots=True)
class RequestRow:
    """One request. Milliseconds and bytes are -1 when the capture did not record them."""

    entry_index: int
    started: datetime
    offset_ms: float  # after the first request of the capture
    total_ms: float
    phases: dict[Phase, float]  # recorded phases only
    method: str
    status: int
    host: str
    path: str  # query values redacted
    path_with_query: str
    path_template: str
    endpoint: str  # scheme, host and path template, as the report names it
    kind: str
    wire_bytes: int
    body_bytes: int
    outcome: RequestOutcome
    error_category: str | None
    error_text: str
    protocol: str
    server_ip: str
    connection: str
    local_source: str  # "browser cache", "service worker" or ""
    stream_kind: str  # "websocket", "event-stream" or ""
    is_latency_sample: bool
    warnings: tuple[str, ...]
    correlation: dict[str, str]
    server_timings: dict[str, float]  # as the server reported them, in ms

    @property
    def is_problem(self) -> bool:
        """A network error, or a 4xx/5xx that no expected rule matches."""
        return self.outcome in PROBLEM_OUTCOMES

    @property
    def signature(self) -> str:
        """HTTP status or browser error category, as incidents name it."""
        return self.error_category or str(self.status)

    @property
    def end_ms(self) -> float:
        """When it finished, after the start of the capture (its start when unknown)."""
        return self.offset_ms + max(self.total_ms, 0.0)

    @property
    def unexplained_ms(self) -> float:
        """Recorded duration that no recorded phase accounts for."""
        return max(self.total_ms - math.fsum(self.phases.values()), 0.0)


_KIND_BY_RESOURCE_TYPE = {
    "document": "document",
    "script": "script",
    "stylesheet": "stylesheet",
    "image": "image",
    "font": "font",
    "media": "media",
    "xhr": "fetch",
    "fetch": "fetch",
}
_KIND_BY_CONTENT_TYPE = (
    ("text/html", "document"),
    ("javascript", "script"),
    ("ecmascript", "script"),
    ("text/css", "stylesheet"),
    ("image/", "image"),
    ("font", "font"),
    ("video/", "media"),
    ("audio/", "media"),
    ("json", "fetch"),
    ("xml", "fetch"),
)


def request_kind(entry: HarEntry) -> str:
    """What was requested: the browser's own type, else judged by the content type."""
    if stream := long_lived_kind(entry):
        return stream
    if known := _KIND_BY_RESOURCE_TYPE.get((entry.resource_type or "").lower()):
        return known
    content_type = response_content_type(entry).lower()
    return next((kind for marker, kind in _KIND_BY_CONTENT_TYPE if marker in content_type), "other")


def _recorded_phases(entry: HarEntry) -> dict[Phase, float]:
    timings = entry.timings
    values = {
        Phase.QUEUED: timings.blocked,
        Phase.DNS: timings.dns,
        Phase.TCP: timings.connect_excluding_ssl,
        Phase.TLS: timings.ssl,
        Phase.SEND: timings.send,
        # Without a response there was no first byte to wait for (as in the report)
        Phase.WAIT: timings.wait if entry.response.status else -1.0,
        Phase.RECEIVE: timings.receive,
    }
    return {phase: value for phase, value in values.items() if value >= 0}


def _local_source(entry: HarEntry) -> str:
    if HarAnalyzer.is_service_worker_response(entry):
        return "service worker"
    return "browser cache" if HarAnalyzer.is_browser_cache_hit(entry) else ""


def build_rows(har: Har, analyzer: HarAnalyzer) -> list[RequestRow]:
    """Every request of the capture, oldest first, streams included."""
    entries = sorted(har.log.entries, key=lambda e: (e.started_date_time, e.entry_index))
    if not entries:
        return []
    capture_start = entries[0].started_date_time
    return [
        RequestRow(
            entry_index=entry.entry_index,
            started=entry.started_date_time,
            offset_ms=(entry.started_date_time - capture_start).total_seconds() * 1000,
            total_ms=entry.time if entry.time >= 0 else -1.0,
            phases=_recorded_phases(entry),
            method=entry.request.method.upper(),
            status=entry.response.status,
            host=urlsplit(entry.request.url).netloc,
            path=redact_url(entry.request.url),
            path_with_query=redact_url(entry.request.url, show_query=True),
            path_template=analyzer.path_template(entry.request.url),
            endpoint=analyzer.endpoint_key(entry.request.url),
            kind=request_kind(entry),
            wire_bytes=analyzer.wire_bytes(entry),
            body_bytes=decoded_body_bytes(entry),
            outcome=analyzer.outcome(entry),
            error_category=classify_network_error(entry),
            error_text=entry.response.error or "",
            protocol=entry.http_version,
            server_ip=entry.server_ip_address or "",
            connection=entry.connection or "",
            local_source=_local_source(entry),
            stream_kind=long_lived_kind(entry) or "",
            is_latency_sample=long_lived_kind(entry) is None and analyzer.is_latency_sample(entry),
            warnings=tuple(entry.timing_warnings),
            correlation=correlation_headers(entry),
            server_timings=parse_server_timings(entry.response.headers),
        )
        for entry in entries
    ]


def log_search_text(row: RequestRow, *, show_query: bool) -> str:
    """What to look for in server logs, as plain text; times are in UTC, as most logs use."""

    def utc(moment: datetime) -> str:
        return moment.astimezone(UTC).isoformat(timespec="milliseconds").replace("+00:00", "Z")

    lines = [
        f"{row.method} {row.host}{row.path_with_query if show_query else row.path}",
        f"Result: {row.status or ''} {row.error_text or row.error_category or ''}".rstrip(),
        f"Sent: {utc(row.started)} (UTC, browser clock)",
    ]
    if row.total_ms >= 0:
        lines.append(f"Finished: {utc(row.started + timedelta(milliseconds=row.total_ms))}")
    lines.extend(f"{name}: {value}" for name, value in row.correlation.items())
    if row.server_ip:
        lines.append(f"Server IP seen by the browser: {row.server_ip}")
    lines.append(f"HAR entry: {row.entry_index}")
    return "\n".join(lines)


def display_name(row: RequestRow, *, show_query: bool) -> str:
    """The last part of the path, as browser tools show it; the whole path if there is none."""
    path = row.path_with_query if show_query else row.path
    before_query, mark, query = path.partition("?")
    name = PurePosixPath(before_query).name or before_query
    return f"{name}{mark}{query}"


# ---------------------------------------------------------------- filters


@dataclass(frozen=True, slots=True)
class RowFilter:
    """Which requests the waterfall lists. Empty fields do not restrict."""

    text: str = ""
    host: str = ""
    kind: str = ""
    problems_only: bool = False
    chosen: frozenset[int] | None = None  # entry indexes picked on another tab

    def matches(self, row: RequestRow) -> bool:
        """Return True when ``row`` passes every restriction."""
        if (
            (self.host and row.host != self.host)
            or (self.kind and row.kind != self.kind)
            or (self.problems_only and not row.is_problem)
            or (self.chosen is not None and row.entry_index not in self.chosen)
        ):
            return False
        words = self.text.casefold().split()
        if not words:
            return True
        searched = (
            f"{row.method} {row.signature} {row.host}{row.path_with_query} "
            f"{row.server_ip} {' '.join(row.correlation.values())}"
        ).casefold()
        return all(word in searched for word in words)


def incident_rows(incident: Incident, rows: Iterable[RequestRow]) -> frozenset[int]:
    """Entry indexes of every failed request an incident covers."""
    return frozenset(
        row.entry_index
        for row in rows
        if row.is_problem
        and not row.stream_kind
        and row.method == incident.method.upper()
        and row.host == incident.domain
        and row.path_template == incident.endpoint
        and row.signature == incident.signature
    )


def endpoint_rows(method: str, url_pattern: str, rows: Iterable[RequestRow]) -> frozenset[int]:
    """Entry indexes of the requests behind one endpoint of the report."""
    return frozenset(
        row.entry_index
        for row in rows
        if not row.stream_kind and row.method == method and row.endpoint == url_pattern
    )


# ---------------------------------------------------------------- graphs


@dataclass(frozen=True, slots=True)
class TimeBucket:
    """Requests started in one slice of the capture."""

    start_ms: float
    answered: int
    failed: int
    informational: int  # cancelled by the browser or never sent


BUCKET_WIDTHS_MS: tuple[float, ...] = (
    *(50, 100, 200, 500, 1000, 2000, 5000, 10_000, 30_000),
    *(60_000, 300_000, 600_000, 1_800_000, 3_600_000, 21_600_000, 86_400_000),
)
MAX_BUCKETS = 60


def time_buckets(rows: Iterable[RequestRow]) -> tuple[list[TimeBucket], float]:
    """Requests per slice of time, and the width of a slice in milliseconds."""
    counted = [row for row in rows if not row.stream_kind]
    if not counted:
        return [], BUCKET_WIDTHS_MS[0]
    first_offset = min(row.offset_ms for row in counted)
    span = max(row.offset_ms for row in counted) - first_offset
    width = next((w for w in BUCKET_WIDTHS_MS if span / w < MAX_BUCKETS), BUCKET_WIDTHS_MS[-1])
    grouped: dict[int, list[RequestRow]] = defaultdict(list)
    for row in counted:
        grouped[int(row.offset_ms // width)].append(row)
    buckets: list[TimeBucket] = []
    for index, members in sorted(grouped.items()):
        failed = sum(row.is_problem for row in members)
        informational = sum(row.outcome == RequestOutcome.ABORTED for row in members)
        answered = len(members) - failed - informational
        buckets.append(TimeBucket(index * width, answered, failed, informational))
    return buckets, width


@dataclass(frozen=True, slots=True)
class HostPhases:
    """Summed phase time of the requests a host answered over the network."""

    host: str
    request_count: int
    phase_ms: dict[Phase, float]

    @property
    def total_ms(self) -> float:
        """All recorded phase time."""
        return math.fsum(self.phase_ms.values())


def host_phases(rows: Iterable[RequestRow]) -> list[HostPhases]:
    """Phase time per host, the largest total first."""
    by_host: dict[str, list[RequestRow]] = defaultdict(list)
    for row in rows:
        if row.is_latency_sample:
            by_host[row.host].append(row)

    def summed(members: list[RequestRow], phase: Phase) -> float:
        return math.fsum(row.phases.get(phase, 0.0) for row in members)

    hosts = [
        HostPhases(host, len(members), {phase: summed(members, phase) for phase in Phase})
        for host, members in by_host.items()
    ]
    return sorted(hosts, key=lambda item: (-item.total_ms, item.host))


def distinct(rows: Iterable[RequestRow], value: Callable[[RequestRow], str]) -> list[str]:
    """The different values, most frequent first."""
    counts: dict[str, int] = defaultdict(int)
    for row in rows:
        counts[value(row)] += 1
    return sorted((name for name in counts if name), key=lambda name: (-counts[name], name))
