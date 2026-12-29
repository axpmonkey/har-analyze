"""Single source of truth for every report surface (CLI, Markdown, Brief, GUI).

Every verdict, headline figure, KPI tile, finding, table, footnote, evidence block,
and timeline annotation is computed once here from ``HarAnalysisReport`` (and optional
``RequestRecord``s). Renderers only format these immutable structures; they never
recompute metrics, thresholds, labels, or drill-down mappings.
"""

from __future__ import annotations

import re
from collections import defaultdict
from dataclasses import dataclass
from datetime import datetime, timedelta, tzinfo
from typing import Literal, cast
from urllib.parse import urlparse, urlsplit

from .analyzer import HarAnalyzer
from .evidence import INFORMATIONAL_LABELS
from .formatting import (
    REDACTED,
    format_bucket,
    format_bytes,
    format_duration,
    format_duration_ms,
    host_port,
    redact_text_urls,
    redact_url,
)
from .models import (
    MIN_SAMPLES_FOR_P99,
    MIN_SAMPLES_FOR_TAIL_PERCENTILES,
    OUTAGE_MIN_FAILURES,
    AnalyzerSettings,
    CacheAnalysis,
    DetectedIssue,
    DomainAnalysis,
    DomainHealth,
    EndpointStats,
    HarAnalysisReport,
    Incident,
    IssueSeverity,
    IssueType,
    KeyFinding,
    ServiceFailureStats,
    TimingStatistics,
    known_ms,
    tail_label,
    tail_value,
)
from .records import (
    RequestRecord,
    concurrency_series,
    endpoint_entry_indexes,
    incident_entry_indexes,
)

__all__ = [
    "BOTTLENECK_LABELS",
    "CONNECTION_REUSE_UNAVAILABLE_MSG",
    "DOMAIN_TABLE_MAX_ROWS",
    "ELAPSED_TABLE_MAX_ROWS",
    "INCIDENT_TABLE_MAX_ROWS",
    "ISSUES_BY_DOMAIN_MAX_DOMAINS",
    "ISSUES_BY_DOMAIN_MAX_ISSUES",
    "ISSUE_GROUP_ENTRY_LIMIT",
    "ISSUE_GROUP_VALUE_LIMIT",
    "LARGE_REQUEST_BODY_TABLE_MAX_ROWS",
    "MARKDOWN_MAX_ISSUES_PER_SEVERITY",
    "MARKDOWN_TOP_ENDPOINTS",
    "OUTAGE_TABLE_MAX_ROWS",
    "PATH_TRUNCATE_LONG",
    "PATH_TRUNCATE_MEDIUM",
    "SERVER_IPS_TABLE_MAX_ROWS",
    "SERVER_SOFTWARE_MAX_DOMAINS",
    "SERVER_TIMING_MAX_ROWS",
    "SERVICE_TABLE_MAX_ROWS",
    "SESSION_EVENT_TABLE_MAX_ROWS",
    "SEVERITY_BADGE",
    "SEVERITY_ORDER",
    "TIMEOUT_CLUSTER_ENDPOINTS_LIMIT",
    "TIMEOUT_CLUSTER_KINDS",
    "TIME_GAP_TABLE_MAX_ROWS",
    "CaptureVerdict",
    "ColumnSpec",
    "FindingItem",
    "KeyValueGroup",
    "MetricTile",
    "PhaseShare",
    "ReportView",
    "SectionTier",
    "TableBlock",
    "TableRow",
    "TimeAnnotation",
    "TimelineSlot",
    "Tone",
    "build_report_view",
    "describe_thresholds",
    "evidence_lines",
    "format_percentiles",
    "format_tail",
    "ms_or_dash",
    "seconds_range",
    "status_class_counts",
]

type Tone = Literal["neutral", "ok", "warning", "critical", "muted"]
type SectionTier = Literal["triage", "evidence", "frontend"]
type ColumnAlign = Literal["left", "right", "center"]
type ColumnPriority = Literal["core", "detail"]

DOMAIN_TABLE_MAX_ROWS = 20
OUTAGE_TABLE_MAX_ROWS = 25
SERVICE_TABLE_MAX_ROWS = 25
ISSUES_BY_DOMAIN_MAX_DOMAINS = 15
ISSUES_BY_DOMAIN_MAX_ISSUES = 8
MARKDOWN_MAX_ISSUES_PER_SEVERITY = 50
INCIDENT_TABLE_MAX_ROWS = 15
SESSION_EVENT_TABLE_MAX_ROWS = 20
ISSUE_GROUP_VALUE_LIMIT = 3
ISSUE_GROUP_ENTRY_LIMIT = 8
MARKDOWN_TOP_ENDPOINTS = 10
ELAPSED_TABLE_MAX_ROWS = 5
SERVER_IPS_TABLE_MAX_ROWS = 15
TIME_GAP_TABLE_MAX_ROWS = 10
LARGE_REQUEST_BODY_TABLE_MAX_ROWS = 10
SERVER_SOFTWARE_MAX_DOMAINS = 10
SERVER_TIMING_MAX_ROWS = 30
TIMEOUT_CLUSTER_ENDPOINTS_LIMIT = 5
PATH_TRUNCATE_LONG = 80
PATH_TRUNCATE_MEDIUM = 60
TIMELINE_STRIP_SLOTS = 24

CONNECTION_REUSE_UNAVAILABLE_MSG = "Not available: HAR has no connection IDs"

SEVERITY_ORDER: tuple[IssueSeverity, ...] = tuple(IssueSeverity)
SEVERITY_BADGE: dict[IssueSeverity, str] = {
    IssueSeverity.CRITICAL: "✖ Critical",
    IssueSeverity.HIGH: "▲ High",
    IssueSeverity.MEDIUM: "◆ Medium",
    IssueSeverity.LOW: "● Low",
}
_SEVERITY_TO_STATUS: dict[IssueSeverity, Literal["ok", "warning", "critical"]] = {
    IssueSeverity.CRITICAL: "critical",
    IssueSeverity.HIGH: "warning",
    IssueSeverity.MEDIUM: "warning",
    IssueSeverity.LOW: "ok",
}
_HEALTH_TONE: dict[DomainHealth, Tone] = {
    DomainHealth.CRITICAL: "critical",
    DomainHealth.DEGRADED: "warning",
    DomainHealth.HEALTHY: "ok",
}
BOTTLENECK_LABELS: dict[str, str] = {
    "wait": "Wait (TTFB)",
    "receive": "Receive",
    "network": "Network",
    "queued": "Queued",
    "send": "Send",
    "client": "Browser",
}
TIMEOUT_CLUSTER_KINDS: dict[str, str] = {
    "gateway": "504 gateway timeout evidence",
    "proxy_502": "502 with similar durations",
    "failure": "failure duration cluster (cause unknown)",
    "network": "browser timeout error",
    "client_cancel": "cancelled by browser",
}
DETAIL_LABELS: dict[str, str] = {
    "error": "Browser error",
    "responder": "Responder",
    "request_headers": "Request headers",
    "request_body": "Request body",
    "server_ip": "Server IP",
    "correlation": "Correlation IDs",
    "referer_hostname": "Referer host",
    "http_version": "HTTP version",
    "in_flight_meanwhile": "In flight meanwhile",
    "chain": "Chain",
    "content_type": "Content type",
    "bytes_on_wire": "Bytes on wire",
    "served_locally": "Served by the browser cache or a service worker",
    "may_be_in_flight_at_capture_end": "May have been in flight when the capture was saved",
    "over_duration_threshold": "Over the duration threshold",
    "timing_warnings": "Timing warnings",
    "duration_source": "Duration source",
}

OUTAGE_TITLE = (
    f"Repeated Endpoint Problems in This Capture "
    f"(no non-exempt 1xx-3xx, {OUTAGE_MIN_FAILURES}+ 5xx or browser problems)"
)
SLOWEST_ENDPOINTS_TITLE = "Slowest Endpoints by Wait (TTFB, non-5xx responses)"
DOMINANT_SIDE_NOTE = (
    "Most time in: Wait (TTFB) = time to first byte (network round trip + proxies + "
    "application); Receive = body transfer or a response streamed as it is produced; "
    "Network = DNS + connect + TLS; Queued = waiting in browser queue; "
    "Send = uploading the request. Count = measured non-5xx waits. Net includes "
    "receive where recorded."
)
DOMAIN_HEALTH_NOTE = (
    "Status describes the captured requests. Net errors include entries without an HTTP "
    "response or recorded cause. TCP connect median is observed setup time. "
    "Most time in: Wait (TTFB) = time to first byte (round trip + proxies + application), "
    "Network = DNS + connect + TLS + receive, Browser = browser queueing + send."
)
TIMEOUT_CLUSTER_NOTE = (
    "Similar durations grouped by host, evidence kind and timing basis. Wait is the "
    "recorded browser wait for a 5xx response. Total minus recorded queueing can still "
    "include setup, upload and download. Confirm any timeout with the applicable tier's logs."
)
ERROR_RUN_TITLE = (
    f"Error Runs ({HarAnalyzer.ERROR_BURST_MIN_ERRORS}+ network errors or 5xx, each within "
    f"{format_duration_ms(HarAnalyzer.ERROR_BURST_WINDOW_MS)} of the previous)"
)


# =============================================================================
# View model primitives
# =============================================================================


@dataclass(frozen=True, slots=True)
class CaptureVerdict:
    """Single canonical verdict and one-line summary for a capture."""

    status: Literal["ok", "warning", "critical"]
    badge: str
    conclusion: str
    capture_meta: str
    failed_count: int


@dataclass(frozen=True, slots=True)
class MetricTile:
    """One headline KPI figure."""

    key: str
    label: str
    value: str
    detail: str = ""
    tone: Tone = "neutral"


@dataclass(frozen=True, slots=True)
class PhaseShare:
    """One phase's share of summed request phase time."""

    name: str
    total_ms: float
    percentage: float


@dataclass(frozen=True, slots=True)
class FindingItem:
    """One synthesized finding with optional drill-down entry indexes."""

    severity: IssueSeverity
    category: str
    confidence: str
    summary: str
    interpretation: str
    recommendation: str
    guidance: str
    frontend: bool = False
    drill_entries: frozenset[int] = frozenset()
    drill_label: str = ""


@dataclass(frozen=True, slots=True)
class ColumnSpec:
    """Column specification shared across terminal, Markdown, and GUI tables."""

    title: str
    align: ColumnAlign = "left"
    priority: ColumnPriority = "core"


@dataclass(frozen=True, slots=True)
class TableRow:
    """One row of a ``TableBlock`` with optional visual tone and drill-down target."""

    cells: tuple[str, ...]
    tone: Tone = "neutral"
    drill_entries: frozenset[int] = frozenset()
    drill_label: str = ""
    drill_host: str = ""


@dataclass(frozen=True, slots=True)
class TableBlock:
    """A titled table with footnotes, evidence blocks, and interactive drill-down metadata."""

    id: str
    title: str
    tier: SectionTier
    note: str
    columns: tuple[ColumnSpec, ...]
    rows: tuple[TableRow, ...]
    footnotes: tuple[str, ...] = ()
    blocks: tuple[tuple[str, tuple[str, ...]], ...] = ()
    short_label: str = ""

    @property
    def headers(self) -> tuple[str, ...]:
        """Plain column titles."""
        return tuple(col.title for col in self.columns)

    @property
    def label(self) -> str:
        """Compact tab/pill label."""
        return self.short_label or self.title


@dataclass(frozen=True, slots=True)
class KeyValueGroup:
    """Structured key-value facts (summary, timing percentiles, status codes, infra)."""

    id: str
    title: str
    tier: SectionTier
    items: tuple[tuple[str, str], ...]
    notes: tuple[str, ...] = ()


@dataclass(frozen=True, slots=True)
class TimeAnnotation:
    """An event or threshold overlaid on time-series views (stalls, timeouts, bursts, sessions)."""

    kind: Literal["stall", "timeout", "burst", "session"]
    label: str
    detail: str
    start_ms: float = 0.0
    end_ms: float | None = None
    threshold_ms: float | None = None
    tone: Tone = "warning"
    drill_entries: frozenset[int] = frozenset()


@dataclass(frozen=True, slots=True)
class TimelineSlot:
    """One compact time-slice summary for CLI sparklines and quick triage."""

    start_ms: float
    end_ms: float
    label: str
    request_count: int
    error_count: int
    peak_in_flight: int
    max_wait_ms: float | None
    has_stall: bool


@dataclass(frozen=True, slots=True)
class ReportView:
    """Complete, renderer-agnostic representation of a HAR analysis report."""

    source_name: str
    capture_started: str
    timezone_label: str | None
    show_query: bool
    capture_tool: str
    single_date_banner: str | None
    verdict: CaptureVerdict
    tiles: tuple[MetricTile, ...]
    phase_shares: tuple[PhaseShare, ...]
    findings: tuple[FindingItem, ...]
    sections: tuple[TableBlock, ...]
    summary_kv: tuple[KeyValueGroup, ...]
    capture_notes: tuple[str, ...]
    availability_notes: tuple[str, ...]
    thresholds: tuple[str, ...]
    annotations: tuple[TimeAnnotation, ...]
    timeline_strip: tuple[TimelineSlot, ...]

    def sections_for(self, *tiers: SectionTier) -> tuple[TableBlock, ...]:
        """Return sections matching any of ``tiers``, preserving canonical order."""
        allowed = set(tiers)
        return tuple(section for section in self.sections if section.tier in allowed)

    def section_by_id(self, section_id: str) -> TableBlock | None:
        """Return the section with ``section_id``, or None."""
        return next((section for section in self.sections if section.id == section_id), None)

    @property
    def backend_findings(self) -> tuple[FindingItem, ...]:
        """Operational backend/network findings."""
        return tuple(finding for finding in self.findings if not finding.frontend)

    @property
    def frontend_findings(self) -> tuple[FindingItem, ...]:
        """Informational front-end findings."""
        return tuple(finding for finding in self.findings if finding.frontend)


# =============================================================================
# Shared formatting helpers
# =============================================================================


def ms_or_dash(value: float) -> str:
    """Millisecond table cell: ``-`` when not recorded, ``<1`` below one millisecond."""
    if value < 0:
        return "-"
    return "<1" if 0 < value < 1 else f"{value:,.0f}"


def seconds_range(low_ms: float, high_ms: float) -> str:
    """``1.51 s to 2 s``, or one value when both display the same."""
    if low_ms < 0 or high_ms < 0:
        return "-"
    low, high = format_duration_ms(low_ms), format_duration_ms(high_ms)
    return high if low == high else f"{low} to {high}"


def format_percentiles(stats: TimingStatistics) -> str:
    """Percentiles the sample size supports: p95 needs n >= 20, p99 needs n >= 100."""
    if stats.count == 0:
        return "no data (n=0)"
    parts = [f"p50 {format_duration_ms(known_ms(stats.p50))}"]
    if stats.count >= MIN_SAMPLES_FOR_TAIL_PERCENTILES:
        parts.append(f"p95 {format_duration_ms(known_ms(stats.p95))}")
    if stats.count >= MIN_SAMPLES_FOR_P99:
        parts.append(f"p99 {format_duration_ms(known_ms(stats.p99))}")
        return f"{' / '.join(parts)} (n={stats.count})"
    parts.append(f"max {format_duration_ms(known_ms(stats.max))}")
    needs = (
        f"p95 needs n≥{MIN_SAMPLES_FOR_TAIL_PERCENTILES}, p99 needs n≥{MIN_SAMPLES_FOR_P99}"
        if stats.count < MIN_SAMPLES_FOR_TAIL_PERCENTILES
        else f"p99 needs n≥{MIN_SAMPLES_FOR_P99}"
    )
    return f"{' / '.join(parts)} (n={stats.count}; {needs})"


def format_tail(stats: TimingStatistics) -> str:
    """Table cell for a tail latency: ``1.23 s (p95, n=40)`` or ``900 ms (max, n=3)``."""
    if stats.count == 0:
        return "-"
    return f"{format_duration_ms(tail_value(stats))} ({tail_label(stats)}, n={stats.count})"


def status_class_counts(status_codes: dict[int, int]) -> dict[str, int]:
    """Counts by ``2xx``..``5xx``; status 0 is reported as ``0 (no response)``."""
    counts: dict[str, int] = defaultdict(int)
    for code, count in status_codes.items():
        key = "0 (no response)" if code == 0 else f"{str(code)[0]}xx"
        counts[key] += count
    return dict(sorted(counts.items()))


def describe_thresholds(settings: AnalyzerSettings) -> list[str]:
    """Human-readable list of the thresholds and rules a report was produced with."""
    expected = ", ".join(f"`{rule}`" for rule in settings.expected_rules) or "none"
    lines = [
        (
            f"slow endpoint: wait for first byte > {format_duration_ms(settings.slow_endpoint_ms)} "
            "(p95; max when n<20; non-5xx responses)"
        ),
        f"request duration > {format_duration_ms(settings.duration_exceeded_ms)}",
        f"idle gap > {format_duration_ms(settings.idle_gap_ms)} with nothing in flight",
        f"client blocking > {format_duration_ms(settings.blocking_ms)}",
        f"large response > {format_bytes(settings.large_payload_bytes)} (decoded body)",
        f"large request body > {format_bytes(settings.large_request_body_bytes)}",
        f"redirect chain ≥ {settings.redirect_chain_min_hops} hops",
        (
            f"timeout cluster ≥ {settings.timeout_cluster_min_requests} requests with "
            f"durations within {settings.timeout_cluster_tolerance_pct:g}% of the shortest"
        ),
        f"expected responses: {expected}",
    ]
    if settings.profile != "compatibility":
        lines.append(f"{settings.profile} warning/high/critical waits (ms): {settings.limits('')}")
    lines.extend(
        f"{path} wait limits (ms): {value}" for path, value in settings.wait_overrides.items()
    )
    if settings.path_rules:
        lines.append(f"path rules: {', '.join(f'`{rule}`' for rule in settings.path_rules)}")
    return lines


def evidence_lines(report: HarAnalysisReport) -> list[str]:
    """Compact measurements shared by text and graphical reports."""
    lines: list[str] = []
    elapsed = report.elapsed
    if elapsed:
        lines.append(
            f"Known activity {format_duration_ms(elapsed.in_flight_ms)} "
            f"(including {format_duration_ms(elapsed.concurrent_ms)} concurrent), "
            f"confirmed idle {format_duration_ms(elapsed.idle_ms)}, "
            f"indeterminate {format_duration_ms(elapsed.indeterminate_ms)}."
        )
    for label, stats in (
        ("Network 2xx", report.successful_timings),
        ("Measured failures", report.failed_timings),
    ):
        if stats.count:
            maximum = (
                f", maximum {format_duration_ms(known_ms(stats.max))}"
                if stats.count >= MIN_SAMPLES_FOR_P99
                else ""
            )
            lines.append(f"{label} · {format_percentiles(stats)}{maximum}.")
    if report.background_candidates:
        lines.append(
            "Possible background activity (included): "
            + ", ".join(
                f"{kind} {count}" for kind, count in sorted(report.background_candidates.items())
            )
        )
    if report.dependencies:
        lines.append(
            "Linked HAR requests by observed span. Gaps may include user activity. "
            "Verify rendering impact in a browser trace."
        )
    for path in report.dependencies[:5]:
        route = " → ".join(f"#{index}" for index in path.requests[:10])
        if len(path.requests) > HarAnalyzer.SLOWEST_REQUESTS_LIMIT:
            route += " …"
        lines.append(
            f"{route} ({', '.join(sorted(set(path.links)))}) · "
            f"{format_duration_ms(path.span_ms)} span, "
            f"{format_duration_ms(path.active_ms)} active."
        )
    transfer = report.transfer_evidence
    for label, size, count in (
        ("Recorded transfer", transfer.recorded_bytes, transfer.recorded_count),
        ("Headers plus body", transfer.reconstructed_bytes, transfer.reconstructed_count),
        ("Body only lower bound", transfer.body_only_bytes, report.transfer_body_only_count),
        ("Response headers", transfer.headers_bytes, transfer.headers_count),
        ("Encoded body", transfer.encoded_bytes, transfer.encoded_count),
        ("Decoded body", transfer.decoded_bytes, transfer.decoded_count),
    ):
        if count:
            lines.append(f"{label} · {format_bytes(size)} (n={count}).")
    return lines


# =============================================================================
# Internal ReportView builder
# =============================================================================


class _ViewBuilder:
    """Assembles a single canonical ``ReportView`` from a ``HarAnalysisReport``."""

    def __init__(  # noqa: PLR0913
        self,
        report: HarAnalysisReport,
        source_name: str,
        *,
        records: list[RequestRecord] | None = None,
        timestamp_timezone: tzinfo | None = None,
        timestamp_timezone_label: str | None = None,
        show_query: bool = False,
        compact_table_times: bool = False,
    ) -> None:
        self.report = report
        self.source_name = source_name
        self.records = records or []
        self.tz = timestamp_timezone
        self.tz_label = timestamp_timezone_label
        self.show_query = show_query
        single_date = self._single_capture_date() if compact_table_times else None
        self._table_date = single_date[0] if single_date else None
        self._table_offset = single_date[1] if single_date else None
        self.single_date_banner = (
            f"Times in tables are on {single_date[0]} (UTC offset {single_date[1]}), browser clock."
            if single_date
            else None
        )

    def build(self) -> ReportView:
        """Assemble the complete view model."""
        report = self.report
        verdict = self._build_verdict()
        tiles = self._build_tiles(verdict.failed_count)
        phase_shares = tuple(
            PhaseShare(p.phase_name, p.total_ms, p.percentage_of_total)
            for p in report.phase_breakdown
            if p.total_ms > 0
        )
        findings = tuple(self._build_finding(item) for item in report.key_findings)
        sections = self._build_sections()
        summary_kv = self._build_summary_kv()
        annotations = self._build_annotations()
        timeline_strip = self._build_timeline_strip(annotations)
        capture_started = (
            self._format_timestamp(report.capture_start) if report.capture_start else ""
        )
        return ReportView(
            source_name=self.source_name,
            capture_started=capture_started,
            timezone_label=self.tz_label,
            show_query=self.show_query,
            capture_tool=report.capture_tool,
            single_date_banner=self.single_date_banner,
            verdict=verdict,
            tiles=tiles,
            phase_shares=phase_shares,
            findings=findings,
            sections=sections,
            summary_kv=summary_kv,
            capture_notes=tuple(self._capture_note_lines()),
            availability_notes=tuple(self._availability_lines()),
            thresholds=tuple(describe_thresholds(report.settings)),
            annotations=annotations,
            timeline_strip=timeline_strip,
        )

    # ------------------------------------------------------------------ time helpers

    def _format_timestamp(self, ts: datetime, *, timespec: str = "milliseconds") -> str:
        if self.tz is None:
            return ts.isoformat(timespec=timespec)
        return ts.astimezone(self.tz).isoformat(timespec=timespec)

    def _single_capture_date(self) -> tuple[str, str] | None:
        report = self.report
        if not report.capture_start or not report.capture_end:
            return None
        start = self._format_timestamp(report.capture_start)
        end = self._format_timestamp(report.capture_end)
        offset = re.search(r"(Z|[+-]\d{2}:\d{2})$", start)
        end_offset = re.search(r"(Z|[+-]\d{2}:\d{2})$", end)
        if start[:10] != end[:10] or not offset or not end_offset:
            return None
        if offset.group(1) != end_offset.group(1):
            return None
        return start[:10], offset.group(1)

    def _table_time(self, ts: datetime, *, timespec: str = "milliseconds") -> str:
        full = self._format_timestamp(ts, timespec=timespec)
        date_text, _, time_text = full.partition("T")
        if self._table_date is None or date_text != self._table_date:
            return full
        offset_match = re.search(r"(Z|[+-]\d{2}:\d{2})$", time_text)
        if not offset_match or offset_match.group(1) != self._table_offset:
            return full
        return time_text[: offset_match.start()]

    def _time_range(self, first: datetime, last: datetime) -> str:
        first_text = self._table_time(first)
        if first == last:
            return first_text
        return f"{first_text} → {self._table_time(last)}"

    def _extract_path(self, url: str) -> str:
        return redact_url(url, show_query=self.show_query)

    def _offset_ms(self, ts: datetime) -> float:
        if self.records:
            return (ts - self.records[0].started).total_seconds() * 1000
        if self.report.capture_start:
            return (ts - self.report.capture_start).total_seconds() * 1000
        return 0.0

    @staticmethod
    def _counts_text(counts: dict[str, int]) -> str:
        return ", ".join(f"{name} ({count})" for name, count in counts.items()) or "-"

    # ------------------------------------------------------------------ verdict & tiles

    def _build_verdict(self) -> CaptureVerdict:  # noqa: PLR0912
        report = self.report
        failed = sum(incident.failure_count for incident in report.incidents)
        if not report.total_requests:
            return CaptureVerdict(
                status="ok",
                badge="No requests to analyze",
                conclusion="No requests to analyze.",
                capture_meta="0 requests",
                failed_count=0,
            )
        findings = [f for f in report.key_findings if not f.frontend]
        worst = report.headline_severity
        if worst is not None:
            status = _SEVERITY_TO_STATUS[worst]
            count = len(findings)
            incident_count = len(report.incidents)
            if count == 0 and incident_count:
                noun = "incident" if incident_count == 1 else "incidents"
                summary_counts = f"{incident_count} {noun}"
            elif incident_count and all(
                SEVERITY_ORDER.index(f.severity) > SEVERITY_ORDER.index(worst) for f in findings
            ):
                f_noun = "finding" if count == 1 else "findings"
                i_noun = "incident" if incident_count == 1 else "incidents"
                summary_counts = f"{count} {f_noun}, {incident_count} {i_noun}"
            else:
                noun = "finding" if count == 1 else "findings"
                summary_counts = f"{count} {noun}"
            badge = f"{SEVERITY_BADGE[worst]}: {summary_counts}"
            conclusion_head = f"**{worst.value.upper()}: {summary_counts}.**"
        elif report.unavailable_duration_count or report.load_notes.skipped_entry_count:
            status = "warning"
            badge = "Insufficient evidence"
            conclusion_head = "**Insufficient evidence.**"
        else:
            status = "ok"
            badge = "✓ No problems found"
            conclusion_head = "**No problems found.**"

        conclusion = f"{conclusion_head} {report.total_requests:,} requests, {failed:,} failed."
        if report.elapsed:
            conclusion += (
                f" Requests were in progress for {format_duration_ms(report.elapsed.in_flight_ms)}"
                f" of the {format_duration_ms(report.elapsed.capture_ms)} capture."
            )
        if report.overall_timings.count:
            conclusion += (
                f" Typical response {format_duration_ms(known_ms(report.overall_timings.p50))}, "
                f"{tail_label(report.overall_timings)} "
                f"{format_duration_ms(tail_value(report.overall_timings))}."
            )

        meta_parts = [f"{report.total_requests:,} requests"]
        if report.capture_start and report.capture_end:
            length = (report.capture_end - report.capture_start).total_seconds() * 1000
            meta_parts[0] += f" in {format_duration_ms(length)}"
        if report.overall_timings.max is not None:
            meta_parts.append(f"longest {format_duration_ms(report.overall_timings.max)}")
        meta_parts.append(f"{format_bytes(report.total_bytes_transferred)} transferred")
        if report.phase_breakdown:
            top_phase = report.phase_breakdown[0]
            if top_phase.percentage_of_total >= 1.0:
                meta_parts.append(f"{top_phase.percentage_of_total:.0f}% {top_phase.phase_name}")
        if report.capture_tool:
            meta_parts.append(report.capture_tool)
        return CaptureVerdict(
            status=status,
            badge=badge,
            conclusion=conclusion,
            capture_meta="  ·  ".join(meta_parts),
            failed_count=failed,
        )

    def _build_tiles(self, failed_count: int) -> tuple[MetricTile, ...]:
        report = self.report
        total = report.total_requests
        streams = len(report.long_lived_connections)
        requests_detail = f"to {len(report.domains):,} hosts" + (
            f", +{streams:,} streams" if streams else ""
        )
        failed_detail = f"{failed_count / total * 100:.1f}% of requests" if total else ""
        if report.aborted_request_count:
            failed_detail += f", {report.aborted_request_count:,} cancelled"
        timings = report.overall_timings
        measured = f"median of {timings.count:,}" if timings.count else "nothing measured"
        tail_val = format_duration_ms(tail_value(timings) if timings.count else -1.0)
        tail_detail = (
            f"{tail_label(timings)}, max {format_duration_ms(known_ms(timings.max))}"
            if timings.count
            else "no timings"
        )
        if report.transfer_unknown_count:
            transfer_detail = f"{report.transfer_unknown_count:,} of unknown size"
        elif report.transfer_body_only_count:
            transfer_detail = f"{report.transfer_body_only_count:,} body bytes only"
        else:
            transfer_detail = "headers + bodies"
        if report.capture_start and report.capture_end:
            length = (report.capture_end - report.capture_start).total_seconds() * 1000
            duration_val = format_duration_ms(length)
            if report.elapsed:
                duration_detail = (
                    f"{format_duration_ms(report.elapsed.in_flight_ms)} in progress, "
                    f"{format_duration_ms(report.elapsed.idle_ms)} idle"
                )
            else:
                duration_detail = (
                    f"from {self._format_timestamp(report.capture_start, timespec='seconds')}"
                )
        else:
            duration_val = "-"
            duration_detail = ""
        return (
            MetricTile("requests", "Requests", f"{total:,}", requests_detail),
            MetricTile(
                "failed",
                "Failed",
                f"{failed_count:,}",
                failed_detail,
                tone="critical" if failed_count else "ok",
            ),
            MetricTile("typical", "Typical", format_duration_ms(known_ms(timings.p50)), measured),
            MetricTile("tail", "Tail latency", tail_val, tail_detail),
            MetricTile(
                "transferred",
                "Transferred",
                format_bytes(report.total_bytes_transferred),
                transfer_detail,
            ),
            MetricTile("duration", "Capture", duration_val, duration_detail),
        )

    def _build_finding(self, item: KeyFinding) -> FindingItem:
        drill: frozenset[int] = frozenset()
        label = item.summary
        cat = item.category.lower()
        if cat == "stall" and self.report.stall_events:
            drill = frozenset(idx for s in self.report.stall_events for idx in s.entry_indexes)
        elif "timeout" in cat and self.report.timeout_clusters:
            drill = frozenset(
                idx for c in self.report.timeout_clusters for idx in c.member_entry_indexes
            )
        elif cat in ("outage", "errors", "network", "error_burst", "retry") and self.records:
            drill = frozenset(r.entry_index for r in self.records if r.is_problem)
        elif cat == "session" and self.report.session_events:
            drill = frozenset(e.entry_index for e in self.report.session_events)
        elif (
            self.records
            and item.severity in (IssueSeverity.CRITICAL, IssueSeverity.HIGH)
            and ("slow" in cat or "wait" in cat or "bottleneck" in cat)
        ):
            slowest = sorted(
                (r for r in self.records if r.wait_ms >= 0 and not r.stream_kind),
                key=lambda r: -r.wait_ms,
            )[:15]
            drill = frozenset(r.entry_index for r in slowest)
        return FindingItem(
            severity=item.severity,
            category=item.category,
            confidence=item.confidence,
            summary=item.summary,
            interpretation=item.interpretation,
            recommendation=item.recommendation,
            guidance=item.guidance,
            frontend=item.frontend,
            drill_entries=drill,
            drill_label=label,
        )

    # ------------------------------------------------------------------ sections

    def _build_sections(self) -> tuple[TableBlock, ...]:
        candidates: list[TableBlock | None] = [
            # Triage tier (shown by default in CLI and primary GUI switcher)
            self._incidents_section(),
            self._stalls_section(),
            self._timeout_clusters_section(),
            self._error_origins_section(),
            self._elapsed_section(),
            self._slowest_endpoints_section(),
            self._domains_section(),
            self._backend_nodes_section(),
            self._session_events_section(),
            # Evidence tier (CLI --full, Markdown appendix, GUI Evidence switcher)
            self._investigations_section(),
            self._coverage_section(),
            self._outages_section(),
            self._service_health_section(),
            self._log_correlation_section(),
            self._slowest_requests_section(),
            self._server_timings_section(),
            self._error_bursts_section(),
            self._pages_section(),
            self._clock_offsets_section(),
            self._host_connections_section(),
            self._long_lived_section(),
            self._time_gaps_section(),
            self._large_request_bodies_section(),
            self._server_ips_section(),
            self._server_software_section(),
            self._referer_hostnames_section(),
            self._timeline_section(),
            self._issues_section(
                "perf_issues",
                "Detected Backend/API Performance Issues",
                "Perf Issues",
                self._filter_backend_perf_issues(self.report.issues),
            ),
            self._issues_section(
                "info_issues",
                "Informational (redirects, aborted requests)",
                "Info Issues",
                self._filter_informational_issues(self.report.issues),
            ),
            # Frontend tier
            self._compression_section(),
            self._cache_section(),
        ]
        return tuple(section for section in candidates if section is not None)

    def _incidents_section(self) -> TableBlock | None:
        report = self.report
        if not report.incidents:
            return None
        shown = report.incidents[:INCIDENT_TABLE_MAX_ROWS]
        rows: list[TableRow] = []
        blocks: list[tuple[str, tuple[str, ...]]] = []
        for number, incident in enumerate(shown, start=1):
            failed = f"{incident.failure_count} of {incident.endpoint_request_count}"
            request = f"{incident.method} {incident.domain}{incident.endpoint}"
            drill = (
                incident_entry_indexes(incident, self.records)
                if self.records
                else frozenset(incident.entry_indexes)
            )
            tone: Tone = (
                "critical"
                if incident.severity == IssueSeverity.CRITICAL
                else "warning"
                if incident.severity in (IssueSeverity.HIGH, IssueSeverity.MEDIUM)
                else "neutral"
            )
            rows.append(
                TableRow(
                    cells=(
                        str(number),
                        incident.severity.value.upper(),
                        failed,
                        request,
                        incident.signature,
                        self._time_range(incident.first_failure, incident.last_failure),
                        seconds_range(incident.min_wait_ms, incident.max_wait_ms),
                    ),
                    tone=tone,
                    drill_entries=drill,
                    drill_label=f"{incident.signature} from {incident.domain}{incident.endpoint}",
                )
            )
            blocks.append(self._incident_evidence_block(number, request, incident))
        hidden = report.incidents[INCIDENT_TABLE_MAX_ROWS:]
        footnotes = (
            (
                f"... and {len(hidden)} more incident(s) covering "
                f"{sum(i.failure_count for i in hidden)} failed request(s)",
            )
            if hidden
            else ()
        )
        return TableBlock(
            id="incidents",
            title="Incidents (failed requests grouped by endpoint and signature)",
            short_label=f"Incidents ({len(report.incidents)})",
            tier="triage",
            note=(
                "Every failed request is in exactly one row. Signature = HTTP status or "
                "browser error category. Observed window uses request ends when recorded. "
                "Wait = recorded browser wait for the first byte; - = unavailable."
            ),
            columns=(
                ColumnSpec("#", "right"),
                ColumnSpec("Severity", "left"),
                ColumnSpec("Failed", "right"),
                ColumnSpec("Request", "left"),
                ColumnSpec("Signature", "left"),
                ColumnSpec("Observed window", "left"),
                ColumnSpec("Wait", "right"),
            ),
            rows=tuple(rows),
            footnotes=footnotes,
            blocks=tuple(blocks),
        )

    def _incident_evidence_block(
        self, number: int, request: str, incident: Incident
    ) -> tuple[str, tuple[str, ...]]:
        search = "Correlate by request/trace ID when available. "
        search += (
            "Browser clock window "
            f"{self._format_timestamp(incident.first_sent, timespec='milliseconds')}"
            f" to {self._format_timestamp(incident.last_failure, timespec='milliseconds')}"
            if incident.first_sent is not None
            else "Browser send time unavailable; use the observed window above"
        )
        search += f" for {incident.method} {incident.endpoint}"
        if incident.signature.isdigit():
            search += f" (browser received {incident.signature})"
        keys: list[str] = []
        if incident.correlation_ids:
            keys.append("correlation " + ", ".join(incident.correlation_ids))
        if incident.server_ips:
            keys.append(f"browser peer IP {', '.join(incident.server_ips)}")
        if incident.nodes:
            keys.append(
                "routing/responder hints "
                + ", ".join(f"{name} ({count})" for name, count in incident.nodes.items())
            )
        more = incident.failure_count - len(incident.entry_indexes)
        keys.append(
            "HAR entries "
            + ", ".join(str(index) for index in incident.entry_indexes)
            + (f" (+{more} more)" if more > 0 else "")
        )
        lines = [
            *(
                f"Evidence: {redact_text_urls(item, show_query=self.show_query)}"
                for item in incident.evidence
            ),
            f"{search}; {'; '.join(keys)}",
            *(f"Next: {tip}" for tip in incident.where_to_look),
        ]
        return f"Incident {number}: {request} → {incident.signature}", tuple(lines)

    def _stalls_section(self) -> TableBlock | None:
        stalls = self.report.stall_events
        if not stalls:
            return None
        hidden = len(stalls) - DOMAIN_TABLE_MAX_ROWS
        rows = tuple(
            TableRow(
                cells=(
                    s.domain,
                    self._time_range(s.stall_start, s.release_time),
                    str(s.request_count),
                    str(s.endpoint_count),
                    seconds_range(s.min_wait_ms, s.max_wait_ms),
                    format_duration_ms(s.release_spread_ms),
                    str(s.connection_count) if s.connection_count else "not recorded",
                    ", ".join(str(index) for index in s.entry_indexes[:ISSUE_GROUP_ENTRY_LIMIT])
                    + (
                        f" (+{len(s.entry_indexes) - ISSUE_GROUP_ENTRY_LIMIT} more)"
                        if len(s.entry_indexes) > ISSUE_GROUP_ENTRY_LIMIT
                        else ""
                    ),
                ),
                tone="warning",
                drill_entries=frozenset(s.entry_indexes),
                drill_label=f"Stall on {s.domain} ({s.request_count} requests)",
            )
            for s in stalls[:DOMAIN_TABLE_MAX_ROWS]
        )
        return TableBlock(
            id="stalls",
            title="Host-wide Stalls (requests sent apart, answered together)",
            short_label=f"Stalls ({len(stalls)})",
            tier="triage",
            note=(
                "Window = first request sent → first delayed response (browser clock): compare "
                "with JVM GC logs, thread dumps, and proxy logs. The capture cannot prove what "
                "held the requests."
            ),
            columns=(
                ColumnSpec("Host", "left"),
                ColumnSpec("Window", "left"),
                ColumnSpec("Requests", "right"),
                ColumnSpec("Endpoints", "right"),
                ColumnSpec("Waited", "right"),
                ColumnSpec("Answered within", "right"),
                ColumnSpec("Connections", "right", priority="detail"),
                ColumnSpec("HAR entries", "left", priority="detail"),
            ),
            rows=rows,
            footnotes=(f"... and {hidden} more stall event(s)",) if hidden > 0 else (),
        )

    def _timeout_clusters_section(self) -> TableBlock | None:
        clusters = self.report.timeout_clusters
        if not clusters:
            return None
        rows: list[TableRow] = []
        blocks: list[tuple[str, tuple[str, ...]]] = []
        for cluster in clusters:
            statuses = ", ".join(f"{code} x{count}" for code, count in cluster.status_codes.items())
            items = list(cluster.endpoints.items())
            endpoints = ", ".join(
                f"{url} ({count})" for url, count in items[:TIMEOUT_CLUSTER_ENDPOINTS_LIMIT]
            )
            if len(items) > TIMEOUT_CLUSTER_ENDPOINTS_LIMIT:
                endpoints += f" (+{len(items) - TIMEOUT_CLUSTER_ENDPOINTS_LIMIT} more)"
            kind_label = TIMEOUT_CLUSTER_KINDS.get(cluster.kind, cluster.kind)
            rows.append(
                TableRow(
                    cells=(
                        f"~{format_duration_ms(cluster.median_ms)}",
                        cluster.basis,
                        kind_label,
                        str(cluster.request_count),
                        (
                            f"{format_duration_ms(cluster.min_ms)} to "
                            f"{format_duration_ms(cluster.max_ms)}"
                        ),
                        format_duration_ms(cluster.max_queued_ms),
                        statuses,
                        endpoints,
                    ),
                    tone="critical"
                    if cluster.kind in ("gateway", "proxy_502", "network")
                    else "warning",
                    drill_entries=frozenset(cluster.member_entry_indexes),
                    drill_label=f"Timeout cluster ~{format_duration_ms(cluster.median_ms)}",
                )
            )
            lines: list[str] = []
            if cluster.matching_settings:
                lines.append(
                    "Settings of the same length (whether they apply to these requests is "
                    "not verified): " + "; ".join(cluster.matching_settings)
                )
            elif self.report.config_facts_loaded:
                lines.append("No loaded configuration setting has this length")
            if cluster.proxy_reasons:
                lines.append(
                    "Error pages say: "
                    + ", ".join(f'"{r}" ({c})' for r, c in cluster.proxy_reasons.items())
                )
            if lines:
                blocks.append(
                    (
                        f"~{format_duration_ms(cluster.median_ms)} cluster "
                        f"({cluster.request_count}x, {kind_label})",
                        tuple(lines),
                    )
                )
        return TableBlock(
            id="timeout_clusters",
            title="Timeout Clusters",
            short_label=f"Timeouts ({len(clusters)})",
            tier="triage",
            note=TIMEOUT_CLUSTER_NOTE,
            columns=(
                ColumnSpec("Duration", "right"),
                ColumnSpec("Measured as", "left", priority="detail"),
                ColumnSpec("Kind", "left"),
                ColumnSpec("Requests", "right"),
                ColumnSpec("Range", "right"),
                ColumnSpec("Queued first (max)", "right", priority="detail"),
                ColumnSpec("Statuses", "left"),
                ColumnSpec("Endpoints", "left"),
            ),
            rows=tuple(rows),
            blocks=tuple(blocks),
        )

    def _error_origins_section(self) -> TableBlock | None:
        origins = self.report.error_origins
        if not origins:
            return None
        hints = {o.status: o.status_hint for o in origins if o.status_hint}
        blocks = tuple(
            (
                f"{o.domain} {o.status}",
                (
                    f"Reading: {o.reading}",
                    f"Compared with: {o.comparison_scope}",
                    *(
                        (f"Java exception: {self._counts_text(o.exceptions)}",)
                        if o.exceptions
                        else ()
                    ),
                ),
            )
            for o in origins
        )
        rows = tuple(
            TableRow(
                cells=(
                    o.domain,
                    str(o.status),
                    str(o.count),
                    format_duration_ms(o.median_active_ms) if o.median_active_ms >= 0 else "-",
                    self._counts_text(o.fingerprints),
                    self._counts_text(o.error_servers),
                    self._counts_text(o.success_servers),
                    self._counts_text(o.error_content_types),
                    str(o.via_count),
                ),
                tone="critical",
                drill_host=o.domain,
            )
            for o in origins
        )
        return TableBlock(
            id="error_origins",
            title="5xx Error Origin Clues",
            short_label=f"5xx Origins ({len(origins)})",
            tier="triage",
            note=(
                "Page fingerprints and headers suggest possible responders. "
                "Median wait uses recorded browser wait values."
            ),
            columns=(
                ColumnSpec("Host", "left"),
                ColumnSpec("Status", "right"),
                ColumnSpec("Count", "right"),
                ColumnSpec("Median wait", "right"),
                ColumnSpec("Error page / headers say", "left"),
                ColumnSpec("Server on errors", "left"),
                ColumnSpec("Server on successes", "left", priority="detail"),
                ColumnSpec("Content-Type on errors", "left", priority="detail"),
                ColumnSpec("With Via", "right", priority="detail"),
            ),
            rows=rows,
            footnotes=tuple(
                f"{status} is consistent with: {hint}" for status, hint in sorted(hints.items())
            ),
            blocks=blocks,
        )

    def _elapsed_section(self) -> TableBlock | None:
        elapsed = self.report.elapsed
        if elapsed is None:
            return None
        shown = [e for e in elapsed.endpoints if e.alone_ms > 0][:ELAPSED_TABLE_MAX_ROWS]
        if not shown:
            return None
        rows: list[TableRow] = []
        for item in shown:
            drill = frozenset(
                r.entry_index
                for r in self.records
                if not r.stream_kind
                and r.method == item.method.upper()
                and r.host == item.domain
                and r.path_template == item.endpoint
            )
            rows.append(
                TableRow(
                    cells=(
                        f"{item.method} {item.domain}{item.endpoint}",
                        f"{item.request_count:,}",
                        f"{item.failure_count:,}",
                        format_duration_ms(item.alone_ms),
                        format_duration_ms(item.in_flight_ms),
                    ),
                    tone="critical" if item.failure_count else "neutral",
                    drill_entries=drill,
                    drill_label=f"{item.method} {item.domain}{item.endpoint}",
                )
            )
        return TableBlock(
            id="elapsed",
            title="Where the Elapsed Time Went",
            short_label="Elapsed",
            tier="triage",
            note=(
                f"Requests were in progress for {format_duration_ms(elapsed.in_flight_ms)} of the "
                f"{format_duration_ms(elapsed.capture_ms)} capture. Overlapping requests count "
                "once. Alone = no other endpoint had a request in progress."
            ),
            columns=(
                ColumnSpec("Request", "left"),
                ColumnSpec("Requests", "right"),
                ColumnSpec("Failed", "right"),
                ColumnSpec("Alone", "right"),
                ColumnSpec("In progress", "right"),
            ),
            rows=tuple(rows),
        )

    @staticmethod
    def _dominant_side(endpoint: EndpointStats) -> str:
        phases = {
            "wait": endpoint.served_wait_timings.total_duration_ms,
            "receive": endpoint.served_receive_ms,
            "network": endpoint.served_network_timings.total_duration_ms
            - endpoint.served_receive_ms,
            "queued": endpoint.served_queue_ms,
            "send": endpoint.served_send_ms,
        }
        if not any(phases.values()):
            return "-"
        winner = max(phases, key=lambda key: phases[key])
        return BOTTLENECK_LABELS.get(winner, winner)

    def _slowest_endpoints_section(self) -> TableBlock | None:
        filtered = [e for e in self.report.endpoints if e.served_wait_timings.count]
        if not filtered:
            return None
        rows: list[TableRow] = []
        blocks: list[tuple[str, tuple[str, ...]]] = []
        for endpoint in filtered[:MARKDOWN_TOP_ENDPOINTS]:
            parts = urlsplit(endpoint.url_pattern)
            identity = f"{endpoint.method} {parts.netloc}{parts.path}"
            drill = endpoint_entry_indexes(endpoint.method, endpoint.url_pattern, self.records)
            rows.append(
                TableRow(
                    cells=(
                        identity,
                        str(endpoint.served_wait_timings.count),
                        format_tail(endpoint.served_total_timings),
                        format_tail(endpoint.served_wait_timings),
                        format_tail(endpoint.served_network_timings),
                        self._dominant_side(endpoint),
                    ),
                    drill_entries=drill,
                    drill_label=identity,
                )
            )
            if any(urlsplit(u).path != parts.path for u in endpoint.examples):
                examples = tuple(self._extract_path(u) for u in endpoint.examples)
                blocks.append((f"Examples for {identity}", examples))
        return TableBlock(
            id="slowest_endpoints",
            title=SLOWEST_ENDPOINTS_TITLE,
            short_label="Slow Endpoints",
            tier="triage",
            note=(
                "Tail = p95 when n ≥ 20, otherwise max. IDs in paths are templated "
                "({uuid}, {n}, {hex}). " + DOMINANT_SIDE_NOTE
            ),
            columns=(
                ColumnSpec("Endpoint Template", "left"),
                ColumnSpec("Count", "right"),
                ColumnSpec("Tail total", "right"),
                ColumnSpec("Tail wait (TTFB)", "right"),
                ColumnSpec("Tail net", "right"),
                ColumnSpec("Most time in", "center"),
            ),
            rows=tuple(rows),
            blocks=tuple(blocks),
        )

    def _domains_section(self) -> TableBlock | None:
        if not self.report.domains:
            return None
        rows = tuple(
            self._domain_row(domain) for domain in self.report.domains[:DOMAIN_TABLE_MAX_ROWS]
        )
        hidden = len(self.report.domains) - DOMAIN_TABLE_MAX_ROWS
        return TableBlock(
            id="domains",
            title="Host Health",
            short_label=f"Hosts ({len(self.report.domains)})",
            tier="triage",
            note=DOMAIN_HEALTH_NOTE,
            columns=(
                ColumnSpec("Host", "left"),
                ColumnSpec("Requests", "right"),
                ColumnSpec("Failures", "right"),
                ColumnSpec("Failure rate", "right"),
                ColumnSpec("5xx", "right"),
                ColumnSpec("Net errors", "right"),
                ColumnSpec("Expected", "right", priority="detail"),
                ColumnSpec("Cancelled/blocked", "right", priority="detail"),
                ColumnSpec("Tail total", "right"),
                ColumnSpec("TCP connect median", "right", priority="detail"),
                ColumnSpec("Most time in", "left"),
                ColumnSpec("Status", "right"),
            ),
            rows=rows,
            footnotes=(f"... and {hidden} more host(s)",) if hidden > 0 else (),
        )

    @staticmethod
    def _domain_row(domain: DomainAnalysis) -> TableRow:
        round_trip = (
            f"{format_duration_ms(domain.round_trip_estimate_ms)} "
            f"(n={domain.round_trip_sample_count})"
            if domain.round_trip_estimate_ms is not None
            else "-"
        )
        bottleneck = BOTTLENECK_LABELS.get(
            domain.dominant_bottleneck, domain.dominant_bottleneck or "-"
        )
        return TableRow(
            cells=(
                domain.domain,
                str(domain.total_requests),
                str(domain.failed_requests),
                f"{domain.failure_rate_pct:.1f}%",
                str(domain.server_error_count),
                str(domain.network_error_count),
                str(domain.expected_count),
                str(domain.aborted_count),
                format_tail(domain.timing_stats),
                round_trip,
                bottleneck,
                domain.health.value.upper(),
            ),
            tone=_HEALTH_TONE[domain.health],
            drill_host=domain.domain,
        )

    def _backend_nodes_section(self) -> TableBlock | None:
        if not self.report.backend_nodes:
            return None
        rows = tuple(
            TableRow(
                cells=(
                    n.domain,
                    n.node,
                    n.source,
                    str(n.request_count),
                    str(n.server_error_count),
                    str(n.network_error_count),
                    format_tail(n.timings),
                ),
                tone="critical" if (n.server_error_count or n.network_error_count) else "neutral",
                drill_entries=frozenset(
                    r.entry_index for r in self.records if r.host == n.domain and r.node == n.node
                ),
                drill_label=f"Node {n.node} on {n.domain}",
                drill_host=n.domain,
            )
            for n in self.report.backend_nodes
        )
        return TableBlock(
            id="backend_nodes",
            title="Response Responder Hints",
            short_label=f"Nodes ({len(self.report.backend_nodes)})",
            tier="triage",
            note=(
                "Counts group responses by X-Served-By or route cookie. A proxy or cache can set "
                "headers. Confirm the serving backend in deployment logs."
            ),
            columns=(
                ColumnSpec("Host", "left"),
                ColumnSpec("Hint", "left"),
                ColumnSpec("Source", "left"),
                ColumnSpec("Responses", "right"),
                ColumnSpec("5xx", "right"),
                ColumnSpec("Net errors", "right"),
                ColumnSpec("Tail total", "right"),
            ),
            rows=rows,
        )

    def _session_events_section(self) -> TableBlock | None:
        events = self.report.session_events
        if not events:
            return None
        kinds = {
            "login_redirect": "redirected to login",
            "route_changed": "session route changed",
            "reissued": "session cookie ID changed",
            "cookie_refreshed": "same session cookie set again",
        }
        hidden = len(events) - SESSION_EVENT_TABLE_MAX_ROWS
        rows = tuple(
            TableRow(
                cells=(
                    self._table_time(e.timestamp),
                    str(e.entry_index),
                    e.domain,
                    e.request,
                    kinds.get(e.kind, e.kind),
                    e.detail,
                    format_duration_ms(e.idle_seconds * 1000)
                    if e.idle_seconds is not None
                    else "-",
                ),
                tone="warning"
                if e.kind in ("route_changed", "reissued", "login_redirect")
                else "neutral",
                drill_entries=frozenset({e.entry_index}),
                drill_label=f"Session event #{e.entry_index}",
            )
            for e in events[:SESSION_EVENT_TABLE_MAX_ROWS]
        )
        return TableBlock(
            id="session_events",
            title="Session Events",
            short_label=f"Sessions ({len(events)})",
            tier="triage",
            note=(
                "Browser-visible login redirects and session cookie updates. Cookie updates are "
                "ordered by estimated response time. Host gap measures time since the previous "
                "captured request ended."
            ),
            columns=(
                ColumnSpec("Time", "left"),
                ColumnSpec("Entry", "right"),
                ColumnSpec("Host", "left"),
                ColumnSpec("Request", "left"),
                ColumnSpec("Event", "left"),
                ColumnSpec("Detail", "left"),
                ColumnSpec("Host gap", "right"),
            ),
            rows=rows,
            footnotes=(f"... and {hidden} more session event(s)",) if hidden > 0 else (),
        )

    # ------------------------------------------------------------------ evidence sections

    def _investigations_section(self) -> TableBlock | None:
        if not self.report.investigations:
            return None
        return TableBlock(
            id="investigations",
            title="Investigate by observed duration",
            short_label="Investigate",
            tier="evidence",
            note="Intervals can overlap. Verify dependencies before estimating savings.",
            columns=(
                ColumnSpec("Observation", "left"),
                ColumnSpec("Request", "left"),
                ColumnSpec("Duration", "right"),
            ),
            rows=tuple(TableRow(cells=row) for row in self.report.investigations),
        )

    def _coverage_section(self) -> TableBlock | None:
        lines = evidence_lines(self.report)
        if not lines:
            return None
        return TableBlock(
            id="coverage",
            title="Coverage and activity",
            short_label="Coverage",
            tier="evidence",
            note="Byte components have independent coverage. Do not add them to transfer totals.",
            columns=(ColumnSpec("Observed in this capture", "left"),),
            rows=tuple(TableRow(cells=(line,)) for line in lines),
        )

    def _outages_section(self) -> TableBlock | None:
        outages = [s for s in self.report.service_failures if s.is_outage]
        if not outages:
            return None
        hidden = len(outages) - OUTAGE_TABLE_MAX_ROWS
        rows = tuple(
            TableRow(
                cells=(
                    s.domain,
                    s.method,
                    s.path,
                    str(s.request_count),
                    str(s.network_error_count) if s.network_error_count else "-",
                    str(s.status_5xx_count) if s.status_5xx_count else "-",
                    str(s.status_4xx_count) if s.status_4xx_count else "-",
                    self._table_time(s.first_seen, timespec="milliseconds"),
                    self._table_time(s.last_seen, timespec="milliseconds"),
                ),
                tone="critical",
                drill_host=s.domain,
            )
            for s in outages[:OUTAGE_TABLE_MAX_ROWS]
        )
        return TableBlock(
            id="outages",
            title=OUTAGE_TITLE,
            short_label=f"Outages ({len(outages)})",
            tier="evidence",
            note="",
            columns=(
                ColumnSpec("Host", "left"),
                ColumnSpec("Method", "left"),
                ColumnSpec("Path", "left"),
                ColumnSpec("Req", "right"),
                ColumnSpec("Net errors", "right"),
                ColumnSpec("5xx", "right"),
                ColumnSpec("4xx", "right"),
                ColumnSpec("First Seen", "right"),
                ColumnSpec("Last Seen", "right"),
            ),
            rows=rows,
            footnotes=(f"... and {hidden} more outage endpoint(s)",) if hidden > 0 else (),
        )

    def _service_health_section(self) -> TableBlock | None:
        failing = [s for s in self.report.service_failures if s.problem_count > 0]
        if not failing:
            return None
        over_label = f">{format_duration_ms(self.report.settings.duration_exceeded_ms)}"
        hidden = len(failing) - SERVICE_TABLE_MAX_ROWS
        rows = tuple(self._service_row(s) for s in failing[:SERVICE_TABLE_MAX_ROWS])
        return TableBlock(
            id="service_health",
            title="Backend/API Service Health",
            short_label=f"Services ({len(failing)})",
            tier="evidence",
            note="Services with errors or requests exceeding the duration threshold.",
            columns=(
                ColumnSpec("Endpoint", "left"),
                ColumnSpec("Req", "right"),
                ColumnSpec("1xx-3xx", "right"),
                ColumnSpec("Expected", "right", priority="detail"),
                ColumnSpec("Cancelled/blocked", "right", priority="detail"),
                ColumnSpec("Net errors", "right"),
                ColumnSpec("5xx", "right"),
                ColumnSpec("4xx", "right"),
                ColumnSpec(over_label, "right"),
                ColumnSpec("Problem rate", "right"),
                ColumnSpec("Tail total", "right", priority="detail"),
                ColumnSpec("Tail wait (TTFB)", "right"),
                ColumnSpec("Tail net", "right", priority="detail"),
            ),
            rows=rows,
            footnotes=(f"... and {hidden} more failing services",) if hidden > 0 else (),
        )

    def _service_row(self, s: ServiceFailureStats) -> TableRow:
        drill = frozenset(
            r.entry_index
            for r in self.records
            if not r.stream_kind
            and r.method == s.method.upper()
            and r.host == s.domain
            and r.path_template == s.path
        )
        return TableRow(
            cells=(
                f"{s.method} {s.domain}{s.path}",
                str(s.request_count),
                str(s.success_count) if s.success_count else "-",
                str(s.expected_count) if s.expected_count else "-",
                str(s.aborted_count) if s.aborted_count else "-",
                str(s.network_error_count) if s.network_error_count else "-",
                str(s.status_5xx_count) if s.status_5xx_count else "-",
                str(s.status_4xx_count) if s.status_4xx_count else "-",
                str(s.duration_exceeded_count) if s.duration_exceeded_count else "-",
                f"{s.problem_rate * 100:.1f}%",
                format_tail(s.timings),
                format_tail(s.ttfb_timings),
                format_tail(s.network_total_timings),
            ),
            tone="critical" if (s.status_5xx_count or s.network_error_count) else "warning",
            drill_entries=drill,
            drill_label=f"{s.method} {s.domain}{s.path}",
        )

    def _log_correlation_section(self) -> TableBlock | None:
        if not self.report.log_correlation:
            return None
        rows = tuple(
            TableRow(
                cells=(
                    str(req.entry_index),
                    self._table_time(req.sent_at) if req.sent_at else "-",
                    self._table_time(req.headers_at) if req.headers_at else "-",
                    f"{req.method} {urlsplit(req.url).netloc}{self._extract_path(req.url)}",
                    f"{req.status}" + (f" {req.error_category}" if req.error_category else ""),
                    ms_or_dash(req.wait_ms),
                    ms_or_dash(req.total_ms),
                    ", ".join(part for part in (req.server_ip, req.node) if part) or "-",
                    ", ".join(f"{name}={value}" for name, value in sorted(req.correlation.items()))
                    or "-",
                ),
                drill_entries=frozenset({req.entry_index}),
                drill_label=f"Entry #{req.entry_index}",
            )
            for req in self.report.log_correlation
        )
        offsets = [
            f"{o.domain} {o.median_seconds:+.0f}s"
            for o in self.report.clock_offsets
            if abs(o.median_seconds) > HarAnalyzer.CLOCK_OFFSET_REPORT_S
        ]
        offset_note = (
            " Date headers differ from the browser clock by "
            + ", ".join(offsets)
            + ": widen the search window by that much."
            if offsets
            else ""
        )
        return TableBlock(
            id="log_correlation",
            title="Log Correlation (failed and slowest requests, in time order)",
            short_label="Log Correlation",
            tier="evidence",
            note=(
                "Use correlation IDs first. Times are browser-side estimates based on "
                "recorded phases. The browser-facing status can differ from the upstream "
                "status. Wait and Total in ms. Verify log time units, clock offsets and "
                "whether each log timestamps the request start or completion." + offset_note
            ),
            columns=(
                ColumnSpec("Entry", "right"),
                ColumnSpec("Browser send estimate", "left"),
                ColumnSpec("First byte", "left"),
                ColumnSpec("Request", "left"),
                ColumnSpec("Status", "left"),
                ColumnSpec("Wait", "right"),
                ColumnSpec("Total", "right"),
                ColumnSpec("Peer IP / routing hint", "left"),
                ColumnSpec("Correlation IDs", "left"),
            ),
            rows=rows,
        )

    def _slowest_requests_section(self) -> TableBlock | None:
        if not self.report.slowest_requests:
            return None
        connect_col = (
            "Connect excl. TLS"
            if "HTTP/3" in self.report.http_version_distribution
            else "TCP connect"
        )
        rows = tuple(
            TableRow(
                cells=(
                    self._table_time(req.started),
                    f"#{req.entry_index} {req.method} "
                    f"{urlsplit(req.url).netloc}{self._extract_path(req.url)}",
                    f"{req.status}" + (f" {req.error_category}" if req.error_category else ""),
                    ms_or_dash(req.total_ms),
                    ms_or_dash(req.blocked_ms),
                    ms_or_dash(req.dns_ms),
                    ms_or_dash(req.connect_excl_tls_ms),
                    ms_or_dash(req.tls_ms),
                    ms_or_dash(req.send_ms),
                    ms_or_dash(req.wait_ms),
                    ms_or_dash(req.receive_ms),
                    ", ".join(f"{name}={value}" for name, value in sorted(req.correlation.items()))
                    or "-",
                ),
                drill_entries=frozenset({req.entry_index}),
                drill_label=f"Entry #{req.entry_index}",
            )
            for req in self.report.slowest_requests
        )
        return TableBlock(
            id="slowest_requests",
            title="Slowest Individual Requests",
            short_label="Slow Requests",
            tier="evidence",
            note="Milliseconds; - = not recorded. Timestamps are the browser's clock.",
            columns=(
                ColumnSpec("Start", "left"),
                ColumnSpec("Request", "left"),
                ColumnSpec("Status", "left"),
                ColumnSpec("Total", "right"),
                ColumnSpec("Queued", "right"),
                ColumnSpec("DNS", "right"),
                ColumnSpec(connect_col, "right"),
                ColumnSpec("TLS", "right"),
                ColumnSpec("Send", "right"),
                ColumnSpec("Wait", "right"),
                ColumnSpec("Receive", "right"),
                ColumnSpec("Correlation IDs", "left"),
            ),
            rows=rows,
        )

    def _server_timings_section(self) -> TableBlock | None:
        rows: list[TableRow] = []
        for endpoint in self.report.endpoints:
            parts = urlsplit(endpoint.url_pattern)
            label = f"{endpoint.method} {parts.netloc}{parts.path}".strip()
            drill = endpoint_entry_indexes(endpoint.method, endpoint.url_pattern, self.records)
            for metric, stats in endpoint.server_timings.items():
                rows.append(
                    TableRow(
                        cells=(
                            label,
                            metric,
                            format_tail(stats),
                            format_duration_ms(known_ms(stats.p50)),
                            format_tail(endpoint.ttfb_timings),
                        ),
                        drill_entries=drill,
                        drill_label=label,
                    )
                )
        if not rows:
            return None
        hidden = len(rows) - SERVER_TIMING_MAX_ROWS
        return TableBlock(
            id="server_timings",
            title="Server-Reported Timing vs Wait (TTFB)",
            short_label="Server-Timing",
            tier="evidence",
            note=(
                "From Server-Timing, X-Response-Time and X-Runtime response headers. The "
                "metric scope depends on its producer. Compare individual requests and "
                "verify the measurement boundaries before attributing a difference to any tier."
            ),
            columns=(
                ColumnSpec("Endpoint Template", "left"),
                ColumnSpec("Metric", "left"),
                ColumnSpec("Tail", "right"),
                ColumnSpec("p50", "right"),
                ColumnSpec("Tail wait (TTFB)", "right"),
            ),
            rows=tuple(rows[:SERVER_TIMING_MAX_ROWS]),
            footnotes=(f"... and {hidden} more server-timing row(s)",) if hidden > 0 else (),
        )

    def _error_bursts_section(self) -> TableBlock | None:
        bursts = self.report.error_bursts
        if not bursts:
            return None
        hidden = len(bursts) - 10
        rows = tuple(
            TableRow(
                cells=(
                    self._table_time(b.start_time, timespec="milliseconds"),
                    self._table_time(b.end_time, timespec="milliseconds"),
                    str(b.error_count),
                    str(b.endpoint_count),
                    ", ".join(b.affected_domains),
                ),
                tone="critical",
            )
            for b in bursts[:10]
        )
        return TableBlock(
            id="error_bursts",
            title=ERROR_RUN_TITLE,
            short_label=f"Error Runs ({len(bursts)})",
            tier="evidence",
            note="Clustered network errors and 5xx responses.",
            columns=(
                ColumnSpec("First failure", "left"),
                ColumnSpec("Last failure", "left"),
                ColumnSpec("Errors", "right"),
                ColumnSpec("Endpoints", "right"),
                ColumnSpec("Affected hosts", "left"),
            ),
            rows=rows,
            footnotes=(f"... and {hidden} more error run(s)",) if hidden > 0 else (),
        )

    def _pages_section(self) -> TableBlock | None:
        pages = self.report.pages
        if not pages:
            return None
        hidden = len(pages) - DOMAIN_TABLE_MAX_ROWS
        rows = tuple(
            TableRow(
                cells=(
                    self._table_time(page.started) if page.started else "-",
                    self._display_detail(page.title or page.page_id),
                    format_duration_ms(page.dom_content_loaded_ms),
                    format_duration_ms(page.load_ms),
                    str(page.request_count),
                    str(page.failed_count) if page.failed_count else "-",
                    format_duration_ms(page.last_response_end_ms),
                ),
                tone="critical" if page.failed_count else "neutral",
            )
            for page in pages[:DOMAIN_TABLE_MAX_ROWS]
        )
        return TableBlock(
            id="pages",
            title="Pages",
            short_label=f"Pages ({len(pages)})",
            tier="evidence",
            note=(
                "Milestones are measured from each page's start (browser clock). Requests "
                "are those the capture assigned to the page. Some producers (Playwright) "
                "record one page for a whole session."
            ),
            columns=(
                ColumnSpec("Started", "left"),
                ColumnSpec("Page", "left"),
                ColumnSpec("DOMContentLoaded", "right"),
                ColumnSpec("Load", "right"),
                ColumnSpec("Requests", "right"),
                ColumnSpec("Failed", "right"),
                ColumnSpec("Last request done", "right"),
            ),
            rows=rows,
            footnotes=(f"... and {hidden} more pages",) if hidden > 0 else (),
        )

    def _clock_offsets_section(self) -> TableBlock | None:
        if not self.report.clock_offsets:
            return None
        return TableBlock(
            id="clock_offsets",
            title="Date Header Differences (uncertain; not clock corrections)",
            short_label="Clock Offsets",
            tier="evidence",
            note=(
                "Date minus browser header-arrival time. This is the clock of whichever tier "
                "set the Date header, not necessarily the application server: nginx replaces "
                "the backend's Date by default. Do not use it to correct log timestamps."
            ),
            columns=(
                ColumnSpec("Host", "left"),
                ColumnSpec("Offset", "right"),
                ColumnSpec("Samples", "right"),
                ColumnSpec("Server header on sampled responses", "left"),
            ),
            rows=tuple(
                TableRow(
                    cells=(
                        o.domain,
                        f"{o.median_seconds:+.1f}s",
                        str(o.sample_count),
                        self._counts_text(o.date_servers),
                    ),
                    drill_host=o.domain,
                )
                for o in self.report.clock_offsets
            ),
        )

    def _host_connections_section(self) -> TableBlock | None:
        stats = self.report.host_connection_stats
        if not stats:
            return None
        hidden = len(stats) - DOMAIN_TABLE_MAX_ROWS
        return TableBlock(
            id="host_connections",
            title="Connections per Host",
            short_label="Connections",
            tier="evidence",
            note=(
                "Positive connect time is evidence of connection setup. Browser limits and "
                "multiplexing vary; missing connect timing does not prove reuse."
            ),
            columns=(
                ColumnSpec("Host", "left"),
                ColumnSpec("Network requests", "right"),
                ColumnSpec("Opened a new connection", "right"),
                ColumnSpec("Connection: close responses", "right"),
            ),
            rows=tuple(
                TableRow(
                    cells=(
                        h.domain,
                        str(h.network_request_count),
                        f"{h.new_connection_count} ({h.new_connection_ratio * 100:.0f}%)",
                        str(h.connection_close_count),
                    ),
                    drill_host=h.domain,
                )
                for h in stats[:DOMAIN_TABLE_MAX_ROWS]
            ),
            footnotes=(f"... and {hidden} more host(s)",) if hidden > 0 else (),
        )

    def _long_lived_section(self) -> TableBlock | None:
        streams = self.report.long_lived_connections
        if not streams:
            return None
        hidden = len(streams) - DOMAIN_TABLE_MAX_ROWS
        return TableBlock(
            id="long_lived",
            title="Long-lived Connections (WebSocket / event stream)",
            short_label=f"Streams ({len(streams)})",
            tier="evidence",
            note=(
                "Open by design: their duration is the connection lifetime, so they are "
                "excluded from every count, latency statistic and duration rule."
            ),
            columns=(
                ColumnSpec("Kind", "left"),
                ColumnSpec("Request", "left"),
                ColumnSpec("Status", "right"),
                ColumnSpec("Started", "left"),
                ColumnSpec("Open for", "right"),
            ),
            rows=tuple(
                TableRow(
                    cells=(
                        c.kind,
                        self._extract_path(c.url),
                        str(c.status),
                        self._table_time(c.started),
                        format_duration(timedelta(milliseconds=c.duration_ms)),
                    )
                )
                for c in streams[:DOMAIN_TABLE_MAX_ROWS]
            ),
            footnotes=(f"... and {hidden} more long-lived connection(s)",) if hidden > 0 else (),
        )

    def _time_gaps_section(self) -> TableBlock | None:
        report = self.report
        if not report.time_gaps and not report.idle_gap_unknown_count:
            return None
        total_gaps = max(report.time_gap_total_count, len(report.time_gaps))
        hidden = total_gaps - TIME_GAP_TABLE_MAX_ROWS
        footnotes: list[str] = []
        if hidden > 0:
            footnotes.append(f"... and {hidden} more")
        if report.idle_gap_unknown_count:
            footnotes.append(
                f"{report.idle_gap_unknown_count} possible idle period(s) were not judged: a "
                "request of unknown duration started before them and may still have been running"
            )
        return TableBlock(
            id="time_gaps",
            title=(
                f"Idle Periods (>{format_duration_ms(report.settings.idle_gap_ms)} "
                "with no request in flight)"
            ),
            short_label="Idle Gaps",
            tier="evidence",
            note="Idle from = when the last running request ended; the next request ended the gap.",
            columns=(
                ColumnSpec("Idle", "right"),
                ColumnSpec("Idle from", "left"),
                ColumnSpec("Next request", "left"),
                ColumnSpec("Next request started", "left"),
            ),
            rows=tuple(
                TableRow(
                    cells=(
                        format_duration_ms(gap.gap_duration_ms),
                        self._table_time(gap.before_timestamp, timespec="milliseconds"),
                        self._extract_path(gap.after_url)[:PATH_TRUNCATE_LONG],
                        self._table_time(gap.after_timestamp, timespec="milliseconds"),
                    )
                )
                for gap in report.time_gaps[:TIME_GAP_TABLE_MAX_ROWS]
            ),
            footnotes=tuple(footnotes),
        )

    def _large_request_bodies_section(self) -> TableBlock | None:
        bodies = self.report.large_request_bodies
        if not bodies:
            return None
        total_bodies = max(self.report.large_request_body_total_count, len(bodies))
        hidden = total_bodies - LARGE_REQUEST_BODY_TABLE_MAX_ROWS
        return TableBlock(
            id="large_request_bodies",
            title=(
                "Large Request Bodies "
                f"(>{format_bytes(self.report.settings.large_request_body_bytes)})"
            ),
            short_label="Large Bodies",
            tier="evidence",
            note="",
            columns=(
                ColumnSpec("Size", "right"),
                ColumnSpec("Method", "left"),
                ColumnSpec("Path", "left"),
                ColumnSpec("Content-Type", "left"),
                ColumnSpec("Status", "right"),
                ColumnSpec("Note", "left"),
            ),
            rows=tuple(
                TableRow(
                    cells=(
                        format_bytes(body.body_size_bytes),
                        body.method,
                        self._extract_path(body.url)[:PATH_TRUNCATE_MEDIUM],
                        body.content_type[:40] if body.content_type else "-",
                        str(body.status),
                        body.note or "-",
                    ),
                    tone="warning" if body.status >= 400 else "neutral",  # noqa: PLR2004
                )
                for body in bodies[:LARGE_REQUEST_BODY_TABLE_MAX_ROWS]
            ),
            footnotes=(f"... and {hidden} more",) if hidden > 0 else (),
        )

    def _server_ips_section(self) -> TableBlock | None:
        ips_map = self.report.server_ips_by_domain
        if not ips_map:
            return None
        items = list(ips_map.items())
        hidden = len(items) - SERVER_IPS_TABLE_MAX_ROWS
        return TableBlock(
            id="server_ips",
            title="Server IP Addresses by Host",
            short_label="Server IPs",
            tier="evidence",
            note="",
            columns=(ColumnSpec("Host", "left"), ColumnSpec("Server IPs", "left")),
            rows=tuple(
                TableRow(cells=(domain, ", ".join(ips)), drill_host=domain)
                for domain, ips in items[:SERVER_IPS_TABLE_MAX_ROWS]
            ),
            footnotes=(f"... and {hidden} more host(s)",) if hidden > 0 else (),
        )

    def _server_software_section(self) -> TableBlock | None:
        sw_map = self.report.server_software_by_domain
        if not sw_map:
            return None
        items = list(sw_map.items())
        hidden = len(items) - SERVER_SOFTWARE_MAX_DOMAINS
        return TableBlock(
            id="server_software",
            title="Server Software by Host",
            short_label="Servers",
            tier="evidence",
            note="",
            columns=(ColumnSpec("Host", "left"), ColumnSpec("Server Software", "left")),
            rows=tuple(
                TableRow(
                    cells=(domain, ", ".join(f"{s} ({c})" for s, c in servers.items())),
                    drill_host=domain,
                )
                for domain, servers in items[:SERVER_SOFTWARE_MAX_DOMAINS]
            ),
            footnotes=(f"... and {hidden} more host(s)",) if hidden > 0 else (),
        )

    def _referer_hostnames_section(self) -> TableBlock | None:
        refs = self.report.referer_hostnames
        if not refs:
            return None
        return TableBlock(
            id="referer_hostnames",
            title="Referer Hostnames",
            short_label="Referers",
            tier="evidence",
            note="",
            columns=(ColumnSpec("Referer Hostname", "left"), ColumnSpec("Requests", "right")),
            rows=tuple(
                TableRow(cells=(host, f"{count:,}")) for host, count in list(refs.items())[:10]
            ),
        )

    def _timeline_section(self) -> TableBlock | None:
        if not self.report.timeline:
            return None
        return TableBlock(
            id="timeline",
            title=(
                f"Timeline ({format_bucket(self.report.timeline_bucket_seconds)} buckets, "
                "by request start)"
            ),
            short_label="Timeline",
            tier="evidence",
            note=(
                "Busiest hosts only; buckets without requests are left out. Wait = "
                "time to first byte of requests answered over the network."
            ),
            columns=(
                ColumnSpec("Host", "left"),
                ColumnSpec("From", "left"),
                ColumnSpec("Requests", "right"),
                ColumnSpec("5xx", "right"),
                ColumnSpec("Net errors", "right"),
                ColumnSpec("4xx", "right"),
                ColumnSpec("Wait p50", "right"),
                ColumnSpec("Wait max", "right"),
            ),
            rows=tuple(
                TableRow(
                    cells=(
                        b.domain,
                        self._table_time(b.start, timespec="milliseconds"),
                        str(b.request_count),
                        str(b.server_error_count) if b.server_error_count else "-",
                        str(b.network_error_count) if b.network_error_count else "-",
                        str(b.client_error_count) if b.client_error_count else "-",
                        format_duration_ms(b.wait_p50_ms) if b.wait_p50_ms is not None else "-",
                        format_duration_ms(b.wait_max_ms) if b.wait_max_ms is not None else "-",
                    ),
                    tone="critical"
                    if (b.server_error_count or b.network_error_count)
                    else "neutral",
                    drill_host=b.domain,
                )
                for b in self.report.timeline
            ),
        )

    @staticmethod
    def _filter_backend_perf_issues(issues: list[DetectedIssue]) -> list[DetectedIssue]:
        perf_types = {
            IssueType.DURATION_EXCEEDED,
            IssueType.SLOW_ENDPOINT,
            IssueType.BLOCKING,
            IssueType.LARGE_PAYLOAD,
            IssueType.REDIRECT_LOOP,
        }
        return [i for i in issues if i.issue_type in perf_types]

    @staticmethod
    def _filter_informational_issues(issues: list[DetectedIssue]) -> list[DetectedIssue]:
        info_types = {IssueType.REQUEST_ABORTED, IssueType.REDIRECT_CHAIN}
        return [i for i in issues if i.issue_type in info_types]

    @staticmethod
    def _issue_groups(issues: list[DetectedIssue]) -> list[list[DetectedIssue]]:
        groups: dict[tuple[object, ...], list[DetectedIssue]] = {}
        for issue in issues:
            key = (
                issue.issue_type,
                issue.severity,
                issue.domain,
                issue.details.get("method"),
                issue.details.get("endpoint") or issue.url,
                issue.details.get("group_label") or issue.message,
            )
            groups.setdefault(key, []).append(issue)
        return sorted(
            groups.values(),
            key=lambda g: (SEVERITY_ORDER.index(g[0].severity), -len(g), g[0].domain),
        )

    def _group_headline(self, group: list[DetectedIssue]) -> tuple[str, str]:
        first = group[0]
        method = first.details.get("method")
        method_text = f"{method} " if method else ""
        if len(group) == 1:
            return (
                redact_text_urls(first.message, show_query=self.show_query),
                f"{method_text}{self._extract_path(first.url)}",
            )
        label = redact_text_urls(
            str(first.details.get("group_label") or first.message), show_query=self.show_query
        )
        endpoint = str(first.details.get("endpoint") or self._extract_path(first.url))
        return f"{len(group)}x {label}", f"{method_text}{endpoint}"

    def _group_detail_lines(self, group: list[DetectedIssue]) -> list[str]:
        lines: list[str] = []
        durations = [issue.duration_ms for issue in group if issue.duration_ms is not None]
        if durations:
            lines.append(f"Duration: {seconds_range(min(durations), max(durations))}")
        indexes = sorted(
            int(index) for issue in group if (index := issue.details.get("entry_index"))
        )
        if indexes:
            shown = ", ".join(str(index) for index in indexes[:ISSUE_GROUP_ENTRY_LIMIT])
            more = len(indexes) - ISSUE_GROUP_ENTRY_LIMIT
            lines.append(f"HAR entries: {shown}" + (f" (+{more} more)" if more > 0 else ""))
        sent = [issue.details["sent_at"] for issue in group if "sent_at" in issue.details]
        if sent:
            lines.append("Browser send estimate: " + self._time_range(min(sent), max(sent)))
        for key, label in DETAIL_LABELS.items():
            seen: set[str] = set()
            values: list[str] = []
            total_distinct = 0
            for issue in group:
                value = issue.details.get(key)
                if (
                    value is None
                    or value == ""
                    or value is False
                    or (key == "duration_source" and value == "recorded")
                ):
                    continue
                if key == "bytes_on_wire":
                    if not isinstance(value, int | float) or value < 0:
                        continue
                    text = format_bytes(value)
                else:
                    text = "yes" if value is True else self._display_detail(value)
                if text not in seen:
                    seen.add(text)
                    total_distinct += 1
                    if len(values) < ISSUE_GROUP_VALUE_LIMIT:
                        values.append(text)
            if not values:
                continue
            more = total_distinct - len(values)
            lines.append(f"{label}: {'; '.join(values)}" + (f" (+{more} more)" if more > 0 else ""))
        return lines

    def _issues_section(
        self, section_id: str, title: str, short_label: str, issues: list[DetectedIssue]
    ) -> TableBlock | None:
        if not issues:
            return None
        groups = self._issue_groups(issues)
        rows: list[TableRow] = []
        blocks: list[tuple[str, tuple[str, ...]]] = []
        for group in groups[:MARKDOWN_MAX_ISSUES_PER_SEVERITY]:
            what, request = self._group_headline(group)
            when = self._time_range(
                min(i.timestamp for i in group), max(i.timestamp for i in group)
            )
            detail_lines = self._group_detail_lines(group)
            entries = frozenset(int(idx) for i in group if (idx := i.details.get("entry_index")))
            sev = group[0].severity
            tone: Tone = (
                "critical"
                if sev == IssueSeverity.CRITICAL
                else "warning"
                if sev in (IssueSeverity.HIGH, IssueSeverity.MEDIUM)
                else "muted"
            )
            rows.append(
                TableRow(
                    cells=(sev.value.upper(), group[0].domain, what, request, when),
                    tone=tone,
                    drill_entries=entries,
                    drill_label=f"{what}: {request}",
                    drill_host=group[0].domain,
                )
            )
            if detail_lines:
                blocks.append((f"{what} — {group[0].domain} {request}", tuple(detail_lines)))
        hidden = groups[MARKDOWN_MAX_ISSUES_PER_SEVERITY:]
        footnotes = (
            (
                f"... and {len(hidden)} more group(s) covering "
                f"{sum(len(g) for g in hidden)} issue(s)",
            )
            if hidden
            else ()
        )
        return TableBlock(
            id=section_id,
            title=title,
            short_label=f"{short_label} ({len(issues)})",
            tier="evidence",
            note=f"{len(issues)} issue(s) in {len(groups)} group(s).",
            columns=(
                ColumnSpec("Severity", "left"),
                ColumnSpec("Host", "left"),
                ColumnSpec("Issue", "left"),
                ColumnSpec("Request", "left"),
                ColumnSpec("When", "left"),
            ),
            rows=tuple(rows),
            footnotes=footnotes,
            blocks=tuple(blocks),
        )

    # ------------------------------------------------------------------ frontend sections

    def _compression_section(self) -> TableBlock | None:
        comp = self.report.compression_analysis
        if not comp:
            return None
        rows = tuple(
            TableRow(
                cells=(
                    encoding,
                    f"{count:,}",
                    f"{count / comp.total_responses_analyzed * 100:.1f}%"
                    if comp.total_responses_analyzed
                    else "0.0%",
                )
            )
            for encoding, count in comp.encoding_distribution.items()
        )
        footnote = (
            f"Compression opportunities: {comp.compressible_uncompressed_count} compressible "
            "response(s) sent without compression "
            f"({format_bytes(comp.compressible_uncompressed_bytes)})"
            if comp.compressible_uncompressed_count > 0
            else "Compression opportunities: None detected"
        )
        return TableBlock(
            id="compression",
            title="Compression Analysis",
            short_label="Compression",
            tier="frontend",
            note="Response Content-Encoding distribution.",
            columns=(
                ColumnSpec("Encoding", "left"),
                ColumnSpec("Responses", "right"),
                ColumnSpec("Share", "right"),
            ),
            rows=rows,
            footnotes=(footnote,),
        )

    @staticmethod
    def _cache_summary_notes(cache: CacheAnalysis) -> tuple[str, ...]:
        lines = [
            f"Served without a body download: {cache.served_without_download_ratio * 100:.1f}% "
            f"of {cache.cacheable_get_count:,} GET responses (200 or 304); "
            "this is an observed fraction, not a cache eligibility rate",
            f"Browser cache hits (memory/disk): {cache.browser_cache_hit_count:,}",
            f"304 Not Modified: {cache.not_modified_count:,}",
            f"Downloaded over the network (200): {cache.network_download_count:,}",
            f"Cache/network source unknown (200): {cache.unknown_cache_count:,}",
            f"Repeated network downloads: {cache.repeated_download_request_count:,} requests "
            f"across {cache.repeated_url_count} URL(s) fetched more than once "
            "with no cache hit or 304",
        ]
        if cache.missing_cache_control_count > 0:
            lines.append(
                f"Missing Cache-Control: {cache.missing_cache_control_count} static asset URL(s)"
            )
        return tuple(lines)

    def _cache_section(self) -> TableBlock | None:
        cache = self.report.cache_analysis
        if not cache:
            return None
        rows = tuple(
            TableRow(
                cells=(
                    self._extract_path(str(item["url"]))[:PATH_TRUNCATE_MEDIUM],
                    str(item["count"]),
                    format_bytes(int(item["total_bytes"])),
                )
            )
            for item in cache.repeated_downloads[:20]
        )
        return TableBlock(
            id="cache",
            title="Cache Analysis",
            short_label="Cache",
            tier="frontend",
            note="Repeated network downloads without cache hit or 304.",
            columns=(
                ColumnSpec("URL", "left"),
                ColumnSpec("Downloads", "right"),
                ColumnSpec("Total Size", "right"),
            ),
            rows=rows,
            footnotes=self._cache_summary_notes(cache),
        )

    # ------------------------------------------------------------------ summary KV & notes

    def _ttfb_label(self) -> str:
        report = self.report
        measured = report.latency_population.measured_count if report.latency_population else 0
        missing = measured - report.ttfb_timings.count
        if missing > 0:
            return (
                "Wait (TTFB: network round trip + proxies + application; "
                f"{missing} of {measured} had none recorded)"
            )
        return "Wait (TTFB: network round trip + proxies + application)"

    def _response_class_lines(self) -> list[str]:
        report = self.report
        lines = [
            f"{status_class}: {count:,}"
            for status_class, count in status_class_counts(report.status_codes).items()
        ]
        if report.expected_response_count:
            lines.append(
                f"expected (matched rules, not failures): {report.expected_response_count:,}"
            )
        lines.extend(
            f"{INFORMATIONAL_LABELS.get(category, category)} (informational): {count:,}"
            for category, count in report.informational_by_category.items()
        )
        if report.network_errors_by_category:
            by_type = ", ".join(
                f"{category} {count}"
                for category, count in report.network_errors_by_category.items()
            )
            lines.append(f"network errors: {by_type}")
        return lines

    def _build_summary_kv(self) -> tuple[KeyValueGroup, ...]:
        report = self.report
        connect_label = (
            "Connect excl. TLS" if "HTTP/3" in report.http_version_distribution else "TCP connect"
        )
        summary_items: list[tuple[str, str]] = [
            ("Total Requests", f"{report.total_requests:,}"),
            ("Total Duration (sum of request times)", format_duration_ms(report.total_duration_ms)),
        ]
        if report.capture_start and report.capture_end:
            summary_items.append(
                (
                    "Capture Window",
                    f"{self._format_timestamp(report.capture_start, timespec='milliseconds')} → "
                    f"{self._format_timestamp(report.capture_end, timespec='milliseconds')}",
                )
            )
            summary_items.append(
                ("Capture Duration", format_duration(report.capture_end - report.capture_start))
            )
        summary_items.append(
            ("Total transferred (best effort)", format_bytes(report.total_bytes_transferred))
        )
        if report.request_rate_stats:
            rr = report.request_rate_stats
            summary_items.append(
                (
                    "Observed browser request rate",
                    f"{rr.overall_requests_per_second:.2f} req/s "
                    f"(peak: {rr.peak_requests_per_second:.0f} req/s)",
                )
            )
        hostnames = sorted(
            {
                f"{parsed.scheme}://{parsed.netloc}"
                for endpoint in report.endpoints
                if (parsed := urlparse(endpoint.url_pattern)).netloc
            }
        )
        if hostnames:
            summary_items.append(("Hostnames", ", ".join(hostnames)))

        timing_items = (
            ("Overall", format_percentiles(report.overall_timings)),
            ("Queued (in the browser)", format_percentiles(report.blocked_timings)),
            ("DNS", format_percentiles(report.dns_timings)),
            (connect_label, format_percentiles(report.connect_timings)),
            ("TLS", format_percentiles(report.ssl_timings)),
            ("Send", format_percentiles(report.send_timings)),
            (self._ttfb_label(), format_percentiles(report.ttfb_timings)),
            ("Receive", format_percentiles(report.receive_timings)),
        )
        total_status = sum(report.status_codes.values()) or 1
        status_items = tuple(
            (str(code), f"{count:,} ({100 * count / total_status:.1f}%)")
            for code, count in sorted(report.status_codes.items())
        )
        infra_items: list[tuple[str, str]] = []
        for version, count in report.http_version_distribution.items():
            pct = 100 * count / report.total_requests if report.total_requests else 0.0
            infra_items.append((f"HTTP {version}", f"{count:,} ({pct:.1f}%)"))
        if report.connection_reuse_stats:
            stats = report.connection_reuse_stats
            infra_items.append(
                (
                    "Connection Reuse",
                    f"{stats.unique_connections:,} unique ({stats.reuse_ratio:.1f} req/conn)",
                )
            )
        elif report.total_requests:
            infra_items.append(("Connection Reuse", CONNECTION_REUSE_UNAVAILABLE_MSG))

        groups = [
            KeyValueGroup("summary", "Summary", "evidence", tuple(summary_items)),
            KeyValueGroup(
                "timings",
                "Timing Percentiles",
                "evidence",
                timing_items,
                notes=(self._latency_population_line(),) if self._latency_population_line() else (),
            ),
            KeyValueGroup(
                "responses",
                "Responses",
                "evidence",
                tuple(("Response class", line) for line in self._response_class_lines()),
            ),
            KeyValueGroup("status_codes", "Status Codes", "evidence", status_items),
            KeyValueGroup(
                "infrastructure",
                "Infrastructure Details",
                "evidence",
                tuple(infra_items),
                notes=tuple(self._availability_lines()),
            ),
        ]
        return tuple(g for g in groups if g.items or g.notes)

    def _latency_population_line(self) -> str:
        population = self.report.latency_population
        if population is None:
            return ""
        excluded = [
            f"{count:,} {label}"
            for count, label in (
                (population.browser_cache_hit_count, "served by the browser cache"),
                (population.service_worker_count, "served by a service worker"),
                (population.aborted_count, "cancelled, blocked or not sent"),
                (population.network_error_count, "network error(s)"),
                (population.timing_unavailable_count, "without a recorded total time"),
                (population.cache_source_unknown_count, "cache or network source unknown"),
            )
            if count
        ]
        return f"Percentiles cover the {population.measured_count:,} request(s) answered over " + (
            f"the network; not included: {'; '.join(excluded)}" if excluded else "the network"
        )

    def _availability_lines(self) -> list[str]:
        report = self.report
        lines: list[str] = []
        if not report.backend_nodes:
            lines.append(
                "Responder hints: no usable X-Served-By response header in the capture. "
                "Cookie routes, when available, indicate affinity."
            )
        if not report.clock_offsets:
            lines.append(
                "Clock offset: not available (fewer than "
                f"{HarAnalyzer.CLOCK_OFFSET_MIN_SAMPLES} usable Date response headers per host)"
            )
        if report.cookie_header_request_count == 0:
            lines.append(
                "Session cookie evidence (session re-issue, route change): not available "
                "(no Cookie or Set-Cookie headers in the capture; a sanitized export removes "
                "them). Redirects to a login page are still detected."
            )
        if report.error_response_count and report.error_body_count == 0:
            lines.append(
                "Error page text: not available (the capture kept no body for any of the "
                f"{report.error_response_count} 4xx/5xx responses), so the tier that wrote an "
                "error can only be inferred from headers"
            )
        return lines

    def _capture_note_lines(self) -> list[str]:
        report = self.report
        notes = report.load_notes
        lines: list[str] = [
            "Scope: observations from this browser capture, not service-wide health or throughput. "
            "HAR alone cannot establish GC pauses, thread exhaustion or database contention."
        ]
        if latency_note := self._latency_population_line():
            lines.append(latency_note)
        if report.unavailable_duration_count:
            lines.append(
                "Unknown end times limit the observed window. Later idle and exclusive "
                "times cannot be confirmed."
            )
        if "HTTP/3" in report.http_version_distribution:
            lines.append(
                "HTTP/3 uses QUIC. Connection setup excludes recorded TLS. TCP medians omit HTTP/3."
            )
        if report.timing_warning_count:
            lines.append(
                f"WARNING: timing quality warnings on {report.timing_warning_count} request(s): "
                + "; ".join(report.timing_warning_examples)
            )
        if report.derived_duration_count or report.unavailable_duration_count:
            lines.append(
                f"Total timing: {report.derived_duration_count} derived from phases; "
                f"{report.unavailable_duration_count} unavailable and excluded from duration "
                "statistics. Capture duration and request rate may be incomplete; an idle period "
                "that follows a request of unknown duration is not judged."
            )
        lines.append(
            f"Transfer evidence: {report.transfer_unknown_count} request(s) with unknown bytes; "
            f"{report.transfer_body_only_count} with body bytes only (headers excluded). "
            "Best-effort transfer totals are a lower bound when evidence is incomplete."
        )
        if report.backend_unknown_request_count:
            failures = report.backend_unknown_failure_count
            lines.append(
                "Routing evidence unavailable for "
                f"{report.backend_unknown_request_count} request(s)"
                + (f", including {failures} 5xx/network failure(s)." if failures else ".")
            )
        if report.backend_ambiguous_request_count:
            lines.append(
                f"{report.backend_ambiguous_request_count} request(s) carried session cookies "
                "naming several different routes (one cookie per application path); no routing "
                "hint was assigned to them."
            )
        if notes.skipped_entry_count:
            reasons = "; ".join(notes.skipped_entry_reasons)
            lines.append(
                f"WARNING: {notes.skipped_entry_count} malformed entr"
                f"{'y was' if notes.skipped_entry_count == 1 else 'ies were'} skipped and "
                f"are not in any figure below ({reasons})"
            )
        if notes.non_http_entry_count:
            lines.append(
                f"{notes.non_http_entry_count} non-network entries (data:, blob:, "
                f"browser-extension URLs) were left out"
            )
        if report.assumed_utc_timestamp_count:
            lines.append(
                f"{report.assumed_utc_timestamp_count} timestamp(s) had no UTC offset and "
                "were read as UTC"
            )
        if report.long_lived_connections:
            lines.append(
                f"{len(report.long_lived_connections)} long-lived connection(s) (WebSocket / "
                "event stream) are listed separately and excluded from all figures"
            )
        return lines

    def _display_detail(self, value: object) -> str:  # noqa: PLR0911
        if isinstance(value, datetime):
            return self._format_timestamp(value, timespec="milliseconds")
        if isinstance(value, float):
            return f"{value:.0f}"
        if isinstance(value, list):
            items = [self._display_detail(item) for item in cast("list[object]", value)]
            return " → ".join(items)
        text = str(value)
        status, _, maybe_url = text.partition(" ")
        if (
            maybe_url
            and status.isdigit()
            and not any(ch.isspace() for ch in maybe_url)
            and ("://" in maybe_url or maybe_url.startswith("/"))
        ):
            if "://" in maybe_url:
                try:
                    parts = urlsplit(maybe_url)
                except ValueError:
                    return f"{status} {REDACTED}"
                target_host = (
                    host_port(parts) if (parts.username or parts.password) else parts.netloc
                )
                return f"{status} {target_host}{self._extract_path(maybe_url)}"
            return f"{status} {self._extract_path(maybe_url)}"
        if not any(ch.isspace() for ch in text) and (
            "://" in text or (text.startswith("/") and ("?" in text or "#" in text))
        ):
            return self._extract_path(text)
        return redact_text_urls(text, show_query=self.show_query)

    # ------------------------------------------------------------------ annotations & strip

    def _build_annotations(self) -> tuple[TimeAnnotation, ...]:
        report = self.report
        items: list[TimeAnnotation] = []
        for stall in report.stall_events:
            start_ms = max(self._offset_ms(stall.stall_start), 0.0)
            end_ms = max(self._offset_ms(stall.release_time), start_ms)
            items.append(
                TimeAnnotation(
                    kind="stall",
                    label=f"Stall {stall.domain} ({stall.request_count} reqs)",
                    detail=(
                        f"{stall.request_count} requests across {stall.endpoint_count} endpoints "
                        f"waited {seconds_range(stall.min_wait_ms, stall.max_wait_ms)}, "
                        f"released within {format_duration_ms(stall.release_spread_ms)}"
                    ),
                    start_ms=start_ms,
                    end_ms=end_ms,
                    tone="warning",
                    drill_entries=frozenset(stall.entry_indexes),
                )
            )
        for cluster in report.timeout_clusters:
            match = f" · {cluster.matching_settings[0]}" if cluster.matching_settings else ""
            items.append(
                TimeAnnotation(
                    kind="timeout",
                    label=(
                        f"Timeout ~{format_duration_ms(cluster.median_ms)} "
                        f"({cluster.request_count}x){match}"
                    ),
                    detail=(
                        f"{TIMEOUT_CLUSTER_KINDS.get(cluster.kind, cluster.kind)}; "
                        f"range {format_duration_ms(cluster.min_ms)} to "
                        f"{format_duration_ms(cluster.max_ms)}"
                    ),
                    start_ms=max(self._offset_ms(cluster.first_seen), 0.0),
                    end_ms=max(self._offset_ms(cluster.last_seen), 0.0),
                    threshold_ms=cluster.median_ms,
                    tone="critical",
                    drill_entries=frozenset(cluster.member_entry_indexes),
                )
            )
        for burst in report.error_bursts:
            start_ms = max(self._offset_ms(burst.start_time), 0.0)
            end_ms = max(self._offset_ms(burst.end_time), start_ms)
            items.append(
                TimeAnnotation(
                    kind="burst",
                    label=f"Error burst ({burst.error_count} errors)",
                    detail=f"{burst.error_count} errors across {', '.join(burst.affected_domains)}",
                    start_ms=start_ms,
                    end_ms=end_ms,
                    tone="critical",
                )
            )
        items.extend(
            TimeAnnotation(
                kind="session",
                label=f"Session {event.kind.replace('_', ' ')} ({event.domain})",
                detail=f"#{event.entry_index} {event.request}: {event.detail}",
                start_ms=max(self._offset_ms(event.timestamp), 0.0),
                tone="warning",
                drill_entries=frozenset({event.entry_index}),
            )
            for event in report.session_events[:SESSION_EVENT_TABLE_MAX_ROWS]
            if event.kind in ("route_changed", "reissued", "login_redirect")
        )
        return tuple(items)

    def _build_timeline_strip(
        self, annotations: tuple[TimeAnnotation, ...]
    ) -> tuple[TimelineSlot, ...]:
        non_stream = [r for r in self.records if not r.stream_kind]
        if non_stream:
            return self._strip_from_records(non_stream, annotations)
        if not self.report.timeline:
            return ()
        stalls = [a for a in annotations if a.kind == "stall"]
        width_ms = max(self.report.timeline_bucket_seconds * 1000.0, 1000.0)
        by_start: dict[datetime, list[int]] = {}
        waits_by_start: dict[datetime, list[float]] = defaultdict(list)
        for bucket in self.report.timeline:
            counts = by_start.setdefault(bucket.start, [0, 0])
            counts[0] += bucket.request_count
            counts[1] += (
                bucket.server_error_count + bucket.network_error_count + bucket.client_error_count
            )
            if bucket.wait_max_ms is not None:
                waits_by_start[bucket.start].append(bucket.wait_max_ms)
        slots: list[TimelineSlot] = []
        for start_dt, (req_count, err_count) in sorted(by_start.items())[:TIMELINE_STRIP_SLOTS]:
            start_ms = max(self._offset_ms(start_dt), 0.0)
            end_ms = start_ms + width_ms
            has_stall = any(
                (a.end_ms if a.end_ms is not None else a.start_ms) >= start_ms
                and a.start_ms <= end_ms
                for a in stalls
            )
            waits = waits_by_start.get(start_dt)
            slots.append(
                TimelineSlot(
                    start_ms=start_ms,
                    end_ms=end_ms,
                    label=self._table_time(start_dt, timespec="seconds"),
                    request_count=req_count,
                    error_count=err_count,
                    peak_in_flight=req_count,
                    max_wait_ms=max(waits) if waits else None,
                    has_stall=has_stall,
                )
            )
        return tuple(slots)

    def _strip_from_records(
        self, records: list[RequestRecord], annotations: tuple[TimeAnnotation, ...]
    ) -> tuple[TimelineSlot, ...]:
        start = min(r.offset_ms for r in records)
        end = max(r.end_ms for r in records)
        span = max(end - start, 1.0)
        slot_count = min(TIMELINE_STRIP_SLOTS, max(1, len(records)))
        width = span / slot_count
        stalls = [a for a in annotations if a.kind == "stall"]
        concurrency = concurrency_series(records)
        grouped: dict[int, list[RequestRecord]] = defaultdict(list)
        for record in records:
            slot_idx = min(int((record.offset_ms - start) // width), slot_count - 1)
            grouped[slot_idx].append(record)
        capture_t0 = records[0].started
        slots: list[TimelineSlot] = []
        for idx in range(slot_count):
            s_ms = start + idx * width
            e_ms = s_ms + width
            members = grouped.get(idx, [])
            peak = max(
                (pt.in_flight for pt in concurrency if s_ms <= pt.offset_ms <= e_ms),
                default=len(members),
            )
            waits = [r.wait_ms for r in members if r.wait_ms >= 0]
            has_stall = any(
                (a.end_ms if a.end_ms is not None else a.start_ms) >= s_ms and a.start_ms <= e_ms
                for a in stalls
            )
            slot_dt = capture_t0 + timedelta(milliseconds=s_ms)
            slots.append(
                TimelineSlot(
                    start_ms=s_ms,
                    end_ms=e_ms,
                    label=self._table_time(slot_dt, timespec="seconds"),
                    request_count=len(members),
                    error_count=sum(r.is_problem for r in members),
                    peak_in_flight=peak,
                    max_wait_ms=max(waits) if waits else None,
                    has_stall=has_stall,
                )
            )
        return tuple(slots)


def build_report_view(  # noqa: PLR0913
    report: HarAnalysisReport,
    source_name: str = "",
    *,
    records: list[RequestRecord] | None = None,
    timestamp_timezone: tzinfo | None = None,
    timestamp_timezone_label: str | None = None,
    show_query: bool = False,
    compact_table_times: bool = False,
) -> ReportView:
    """Build the single canonical ``ReportView`` for CLI, Markdown, Brief, and GUI."""
    return _ViewBuilder(
        report,
        source_name,
        records=records,
        timestamp_timezone=timestamp_timezone,
        timestamp_timezone_label=timestamp_timezone_label,
        show_query=show_query,
        compact_table_times=compact_table_times,
    ).build()
