"""Canonical per-request records, filters, concurrency sweep, and log-search formatting.

Every surface (CLI, Markdown, Brief, JSONL events, GUI waterfall, and GUI timeline) reads
from these records so per-request timings, classifications, and log-correlation timestamps
never diverge. Zero Qt or Rich dependencies live here.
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

from .analyzer import HarAnalyzer
from .evidence import (
    classify_network_error,
    correlation_headers,
    decoded_body_bytes,
    entry_end_time,
    error_fingerprint,
    is_browser_cache_hit,
    is_service_worker_response,
    long_lived_kind,
    parse_server_timings,
    request_header_size,
    request_sent_time,
    response_content_type,
    response_headers_time,
)
from .formatting import format_duration_ms, redact_url
from .models import (
    PROBLEM_OUTCOMES,
    Har,
    HarAnalysisReport,
    HarEntry,
    Incident,
    RequestOutcome,
)

__all__ = [
    "BUCKET_WIDTHS_MS",
    "MAX_BUCKETS",
    "ConcurrencyPoint",
    "HostPhases",
    "Phase",
    "RequestFilter",
    "RequestRecord",
    "TimeBucket",
    "build_request_records",
    "concurrency_series",
    "display_name",
    "distinct",
    "endpoint_entry_indexes",
    "format_log_search",
    "host_phases",
    "incident_entry_indexes",
    "phase_label",
    "request_kind",
    "status_text",
    "time_buckets",
]


class Phase(StrEnum):
    """Phases of a request in execution order, using one canonical label everywhere."""

    QUEUED = "Queued"
    DNS = "DNS"
    TCP = "TCP connect"
    TLS = "TLS"
    SEND = "Send"
    WAIT = "Wait (TTFB)"
    RECEIVE = "Receive"


def phase_label(phase: Phase, *, has_http3: bool = False) -> str:
    """Display name for ``phase``; HTTP/3 uses QUIC so TCP connect becomes Connect excl. TLS."""
    if phase is Phase.TCP and has_http3:
        return "Connect excl. TLS"
    return str(phase)


@dataclass(frozen=True, slots=True)
class RequestRecord:
    """Canonical per-request record. Milliseconds and bytes are -1 when not recorded."""

    entry_index: int
    started: datetime
    sent_at: datetime | None
    headers_at: datetime | None
    ended_at: datetime | None
    offset_ms: float  # ms after the first request of the capture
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
    request_body_bytes: int
    request_header_bytes: int
    request_header_note: str
    outcome: RequestOutcome
    error_category: str | None
    error_text: str
    error_responder: str
    error_proxy_reason: str
    error_exception: str
    error_root_cause: str
    error_first_frame: str
    protocol: str
    server_ip: str
    node: str
    connection: str
    local_source: str  # "browser cache", "service worker" or ""
    stream_kind: str  # "websocket", "event-stream" or ""
    is_latency_sample: bool
    warnings: tuple[str, ...]
    correlation: dict[str, str]
    server_timings: dict[str, float]  # as the server reported them, in ms
    clock_offset_seconds: float | None = None

    @property
    def is_problem(self) -> bool:
        """True for a network error, or a 4xx/5xx that no expected rule matches."""
        return self.outcome in PROBLEM_OUTCOMES

    @property
    def signature(self) -> str:
        """HTTP status or browser error category, matching incident signatures."""
        return self.error_category or str(self.status)

    @property
    def end_ms(self) -> float:
        """Offset when the request finished (its start offset when duration is unknown)."""
        return self.offset_ms + max(self.total_ms, 0.0)

    @property
    def wait_ms(self) -> float:
        """Recorded wait (TTFB) in milliseconds, or -1 when unavailable."""
        return self.phases.get(Phase.WAIT, -1.0)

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
    """Resource category: stream kind, browser resourceType, else content-type heuristic."""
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
        # Without a response there was no first byte to wait for (matches HarAnalyzer).
        Phase.WAIT: timings.wait if entry.response.status else -1.0,
        Phase.RECEIVE: timings.receive,
    }
    return {phase: value for phase, value in values.items() if value >= 0}


def _local_source(entry: HarEntry) -> str:
    if is_service_worker_response(entry):
        return "service worker"
    return "browser cache" if is_browser_cache_hit(entry) else ""


def build_request_records(
    har: Har,
    analyzer: HarAnalyzer,
    report: HarAnalysisReport | None = None,
) -> list[RequestRecord]:
    """Build canonical per-request records in chronological order, streams included."""
    entries = sorted(har.log.entries, key=lambda e: (e.started_date_time, e.entry_index))
    if not entries:
        return []
    capture_start = entries[0].started_date_time
    offsets_by_host: dict[str, float] = {}
    if report is not None:
        offsets_by_host = {
            offset.domain: offset.median_seconds
            for offset in report.clock_offsets
            if abs(offset.median_seconds) > HarAnalyzer.CLOCK_OFFSET_REPORT_S
        }
    records: list[RequestRecord] = []
    for position, entry in enumerate(entries, start=1):
        host = urlsplit(entry.request.url).netloc
        fp = error_fingerprint(entry)
        header_size = request_header_size(entry)
        node_info = analyzer.backend_node(entry)
        records.append(
            RequestRecord(
                entry_index=entry.entry_index or position,
                started=entry.started_date_time,
                sent_at=request_sent_time(entry),
                headers_at=response_headers_time(entry),
                ended_at=entry_end_time(entry) if entry.time >= 0 else None,
                offset_ms=(entry.started_date_time - capture_start).total_seconds() * 1000,
                total_ms=entry.time if entry.time >= 0 else -1.0,
                phases=_recorded_phases(entry),
                method=entry.request.method.upper(),
                status=entry.response.status,
                host=host,
                path=redact_url(entry.request.url),
                path_with_query=redact_url(entry.request.url, show_query=True),
                path_template=analyzer.path_template(entry.request.url),
                endpoint=analyzer.endpoint_key(entry.request.url),
                kind=request_kind(entry),
                wire_bytes=analyzer.wire_bytes(entry),
                body_bytes=decoded_body_bytes(entry),
                request_body_bytes=entry.request.body_bytes,
                request_header_bytes=header_size.total_bytes if header_size else -1,
                request_header_note=header_size.describe()
                if header_size and header_size.near_default_limit
                else "",
                outcome=analyzer.outcome(entry),
                error_category=classify_network_error(entry),
                error_text=entry.response.error or "",
                error_responder=fp.responder if fp else "",
                error_proxy_reason=fp.proxy_reason if fp else "",
                error_exception=fp.exception if fp else "",
                error_root_cause=fp.root_cause if fp else "",
                error_first_frame=fp.first_frame if fp else "",
                protocol=entry.http_version,
                server_ip=entry.server_ip_address or "",
                node=node_info[0] if node_info else "",
                connection=entry.connection or "",
                local_source=_local_source(entry),
                stream_kind=long_lived_kind(entry) or "",
                is_latency_sample=long_lived_kind(entry) is None
                and analyzer.is_latency_sample(entry),
                warnings=tuple(entry.timing_warnings),
                correlation=correlation_headers(entry),
                server_timings=parse_server_timings(entry.response.headers),
                clock_offset_seconds=offsets_by_host.get(host),
            )
        )
    return records


def status_text(record: RequestRecord) -> str:
    """Human-readable HTTP status or browser network error category."""
    if record.error_category:
        reason = record.error_category.replace("_", " ")
        return f"{record.status} {reason}" if record.status else reason
    return str(record.status)


def format_log_search(record: RequestRecord, *, show_query: bool = False) -> str:
    """Canonical UTC correlation bundle for searching server, proxy, and JVM logs."""

    def utc(moment: datetime) -> str:
        return moment.astimezone(UTC).isoformat(timespec="milliseconds").replace("+00:00", "Z")

    path = record.path_with_query if show_query else record.path
    error_detail = record.error_text or record.error_category or ""
    lines = [
        f"{record.method} {record.host}{path}",
        f"Result: {record.status or ''} {error_detail}".rstrip(),
    ]
    if record.sent_at is not None:
        lines.append(f"Browser send estimate: {utc(record.sent_at)} (UTC, browser clock)")
    else:
        lines.append(f"Started: {utc(record.started)} (UTC, browser clock)")
    if record.headers_at is not None:
        lines.append(
            f"First byte: {utc(record.headers_at)} (wait {format_duration_ms(record.wait_ms)})"
        )
    if record.ended_at is not None:
        lines.append(
            f"Finished: {utc(record.ended_at)} (total {format_duration_ms(record.total_ms)})"
        )
    elif record.total_ms >= 0:
        finished = record.started + timedelta(milliseconds=record.total_ms)
        lines.append(f"Finished: {utc(finished)} (total {format_duration_ms(record.total_ms)})")
    if record.clock_offset_seconds is not None:
        lines.append(
            f"Clock offset note: Date headers on {record.host} differ by "
            f"{record.clock_offset_seconds:+.0f}s from browser clock; widen log search window"
        )
    lines.extend(f"{name}: {value}" for name, value in sorted(record.correlation.items()))
    if record.server_ip:
        lines.append(f"Server IP seen by the browser: {record.server_ip}")
    if record.node:
        lines.append(f"Routing/responder hint: {record.node}")
    if record.error_responder:
        lines.append(f"Error responder: {record.error_responder}")
    if record.error_exception:
        cause = (
            f" (root cause {record.error_root_cause})"
            if record.error_root_cause and record.error_root_cause != record.error_exception
            else ""
        )
        frame = f" at {record.error_first_frame}" if record.error_first_frame else ""
        lines.append(f"Java exception: {record.error_exception}{cause}{frame}")
    lines.append(f"HAR entry: {record.entry_index}")
    return "\n".join(lines)


def display_name(record: RequestRecord, *, show_query: bool) -> str:
    """Last path segment (as browser dev tools show), falling back to full path."""
    path = record.path_with_query if show_query else record.path
    before_query, mark, query = path.partition("?")
    name = PurePosixPath(before_query).name or before_query
    return f"{name}{mark}{query}"


# -----------------------------------------------------------------------------
# Filters & drill-down selectors
# -----------------------------------------------------------------------------


@dataclass(frozen=True, slots=True)
class RequestFilter:
    """Criteria narrowing which requests are shown. Empty fields do not restrict."""

    text: str = ""
    host: str = ""
    kind: str = ""
    problems_only: bool = False
    chosen: frozenset[int] | None = None  # entry indexes picked from another view
    time_range_ms: tuple[float, float] | None = None  # inclusive [start_ms, end_ms]

    def matches(self, record: RequestRecord) -> bool:
        """Return True when ``record`` satisfies every active restriction."""
        if (
            (self.host and record.host != self.host)
            or (self.kind and record.kind != self.kind)
            or (self.problems_only and not record.is_problem)
            or (self.chosen is not None and record.entry_index not in self.chosen)
        ):
            return False
        if self.time_range_ms is not None:
            low, high = self.time_range_ms
            if record.end_ms < low or record.offset_ms > high:
                return False
        words = self.text.casefold().split()
        if not words:
            return True
        searched = (
            f"{record.method} {record.signature} {record.host}{record.path_with_query} "
            f"{record.server_ip} {record.node} {record.error_responder} "
            f"{record.error_exception} {' '.join(record.correlation.values())}"
        ).casefold()
        return all(word in searched for word in words)


def incident_entry_indexes(incident: Incident, records: Iterable[RequestRecord]) -> frozenset[int]:
    """Entry indexes of every failed request an incident covers."""
    return frozenset(
        record.entry_index
        for record in records
        if record.is_problem
        and not record.stream_kind
        and record.method == incident.method.upper()
        and record.host == incident.domain
        and record.path_template == incident.endpoint
        and record.signature == incident.signature
    )


def endpoint_entry_indexes(
    method: str, url_pattern: str, records: Iterable[RequestRecord]
) -> frozenset[int]:
    """Entry indexes of the non-stream requests behind one report endpoint."""
    return frozenset(
        record.entry_index
        for record in records
        if not record.stream_kind and record.method == method and record.endpoint == url_pattern
    )


# -----------------------------------------------------------------------------
# Timeline buckets, concurrency sweep, and host phase rollups
# -----------------------------------------------------------------------------


@dataclass(frozen=True, slots=True)
class TimeBucket:
    """Requests started inside one time slice of the capture."""

    start_ms: float
    answered: int
    failed: int
    informational: int  # cancelled by the browser or never sent


BUCKET_WIDTHS_MS: tuple[float, ...] = (
    *(50, 100, 200, 500, 1000, 2000, 5000, 10_000, 30_000),
    *(60_000, 300_000, 600_000, 1_800_000, 3_600_000, 21_600_000, 86_400_000),
)
MAX_BUCKETS = 60


def time_buckets(records: Iterable[RequestRecord]) -> tuple[list[TimeBucket], float]:
    """Count requests per time slice and return ``(buckets, bucket_width_ms)``."""
    counted = [record for record in records if not record.stream_kind]
    if not counted:
        return [], BUCKET_WIDTHS_MS[0]
    first_offset = min(record.offset_ms for record in counted)
    span = max(record.offset_ms for record in counted) - first_offset
    width = next((w for w in BUCKET_WIDTHS_MS if span / w < MAX_BUCKETS), BUCKET_WIDTHS_MS[-1])
    grouped: dict[int, list[RequestRecord]] = defaultdict(list)
    for record in counted:
        grouped[int(record.offset_ms // width)].append(record)
    buckets: list[TimeBucket] = []
    for index, members in sorted(grouped.items()):
        failed = sum(record.is_problem for record in members)
        informational = sum(record.outcome == RequestOutcome.ABORTED for record in members)
        answered = len(members) - failed - informational
        buckets.append(TimeBucket(index * width, answered, failed, informational))
    return buckets, width


@dataclass(frozen=True, slots=True)
class ConcurrencyPoint:
    """In-flight non-stream request count at ``offset_ms``."""

    offset_ms: float
    in_flight: int


def concurrency_series(records: Iterable[RequestRecord]) -> list[ConcurrencyPoint]:
    """Step-function sweep of concurrent in-flight non-stream requests with known durations."""
    events: list[tuple[float, int]] = []
    for record in records:
        if record.stream_kind or record.total_ms < 0:
            continue
        start = record.offset_ms
        end = max(record.end_ms, start)
        events.append((start, 1))
        events.append((end, -1))
    if not events:
        return []
    # Process ends before starts at identical timestamps so back-to-back requests don't spike.
    events.sort(key=lambda item: (item[0], item[1]))
    points: list[ConcurrencyPoint] = []
    current = 0
    index = 0
    total_events = len(events)
    while index < total_events:
        ts = events[index][0]
        before = current
        while index < total_events and events[index][0] == ts:
            current += events[index][1]
            index += 1
        if not points:
            points.append(ConcurrencyPoint(ts, 0))
        elif points[-1].offset_ms < ts:
            points.append(ConcurrencyPoint(ts, before))
        points.append(ConcurrencyPoint(ts, current))
    return points


@dataclass(frozen=True, slots=True)
class HostPhases:
    """Summed phase time of network-answered requests for one host."""

    host: str
    request_count: int
    phase_ms: dict[Phase, float]

    @property
    def total_ms(self) -> float:
        """All recorded phase time."""
        return math.fsum(self.phase_ms.values())


def host_phases(records: Iterable[RequestRecord]) -> list[HostPhases]:
    """Summed phase time per host, largest total first."""
    by_host: dict[str, list[RequestRecord]] = defaultdict(list)
    for record in records:
        if record.is_latency_sample:
            by_host[record.host].append(record)

    def summed(members: list[RequestRecord], phase: Phase) -> float:
        return math.fsum(record.phases.get(phase, 0.0) for record in members)

    hosts = [
        HostPhases(host, len(members), {phase: summed(members, phase) for phase in Phase})
        for host, members in by_host.items()
    ]
    return sorted(hosts, key=lambda item: (-item.total_ms, item.host))


def distinct(records: Iterable[RequestRecord], value: Callable[[RequestRecord], str]) -> list[str]:
    """Distinct non-empty values ordered by descending frequency then alphabetically."""
    counts: dict[str, int] = defaultdict(int)
    for record in records:
        counts[value(record)] += 1
    return sorted((name for name in counts if name), key=lambda name: (-counts[name], name))
