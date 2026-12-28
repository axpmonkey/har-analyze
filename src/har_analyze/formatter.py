"""Terminal, Markdown, brief, JSON, and event-stream report formatters."""

from __future__ import annotations

import hashlib
import json
import os
import re
import tempfile
from collections import defaultdict
from collections.abc import Callable
from dataclasses import dataclass, replace
from datetime import UTC, datetime, timedelta, tzinfo
from pathlib import Path
from typing import Any, cast
from urllib.parse import urlparse, urlsplit

from rich.console import Console
from rich.markdown import Markdown
from rich.markup import escape as rich_escape
from rich.panel import Panel
from rich.table import Table
from rich.tree import Tree

from ._version import __version__
from .analyzer import HarAnalyzer
from .evidence import (
    INFORMATIONAL_LABELS,
    classify_network_error,
    correlation_headers,
    error_fingerprint,
    long_lived_kind,
    parse_server_timings,
    request_sent_time,
)
from .formatting import (
    REDACTED,
    format_bucket,
    format_bytes,
    format_duration,
    format_duration_ms,
    host_port,
    md_cell,
    md_code,
    md_table,
    redact_text_urls,
    redact_url,
)
from .models import (
    MIN_SAMPLES_FOR_P99,
    MIN_SAMPLES_FOR_TAIL_PERCENTILES,
    OUTAGE_MIN_FAILURES,
    PROBLEM_OUTCOMES,
    AnalyzerSettings,
    CacheAnalysis,
    DetectedIssue,
    DomainAnalysis,
    DomainHealth,
    EndpointStats,
    Har,
    HarAnalysisReport,
    HarEntry,
    IssueSeverity,
    IssueType,
    KeyFinding,
    RequestOutcome,
    ServiceFailureStats,
    TimingStatistics,
    known_ms,
    tail_label,
    tail_value,
)

__all__ = [
    "BRIEF_MAX_BYTES",
    "BRIEF_PATH_MAX_CHARS",
    "CONNECTION_REUSE_UNAVAILABLE_MSG",
    "DOMAIN_TABLE_MAX_ROWS",
    "ELAPSED_TABLE_MAX_ROWS",
    "INCIDENT_TABLE_MAX_ROWS",
    "ISSUES_BY_DOMAIN_MAX_DOMAINS",
    "ISSUES_BY_DOMAIN_MAX_ISSUES",
    "ISSUE_GROUP_ENTRY_LIMIT",
    "ISSUE_GROUP_VALUE_LIMIT",
    "JSON_SCHEMA_VERSION",
    "LARGE_REQUEST_BODY_TABLE_MAX_ROWS",
    "MARKDOWN_MAX_ISSUES_PER_SEVERITY",
    "MARKDOWN_TOP_ENDPOINTS",
    "OUTAGE_TABLE_MAX_ROWS",
    "PATH_TRUNCATE_LONG",
    "PATH_TRUNCATE_MEDIUM",
    "SERVER_IPS_TABLE_MAX_ROWS",
    "SERVER_SOFTWARE_MAX_DOMAINS",
    "SERVICE_TABLE_MAX_ROWS",
    "SESSION_EVENT_TABLE_MAX_ROWS",
    "TERMINAL_SHORT_CELL_CHARS",
    "TIME_GAP_TABLE_MAX_ROWS",
    "OutputFormatter",
    "ReportSection",
    "build_events",
    "console",
    "describe_thresholds",
    "format_percentiles",
    "format_tail",
    "generate_brief_report",
    "generate_json_report",
    "status_class_counts",
    "write_events",
]

console = Console()

DOMAIN_TABLE_MAX_ROWS = 20
OUTAGE_TABLE_MAX_ROWS = 25
SERVICE_TABLE_MAX_ROWS = 25
ISSUES_BY_DOMAIN_MAX_DOMAINS = 15
ISSUES_BY_DOMAIN_MAX_ISSUES = 8
MARKDOWN_MAX_ISSUES_PER_SEVERITY = 50
INCIDENT_TABLE_MAX_ROWS = 15
SESSION_EVENT_TABLE_MAX_ROWS = 20
ISSUE_GROUP_VALUE_LIMIT = 3
TERMINAL_SHORT_CELL_CHARS = 16
ISSUE_GROUP_ENTRY_LIMIT = 8
MARKDOWN_TOP_ENDPOINTS = 10

# Infrastructure diagnostics display limits
SERVER_IPS_TABLE_MAX_ROWS = 15
TIME_GAP_TABLE_MAX_ROWS = 10
LARGE_REQUEST_BODY_TABLE_MAX_ROWS = 10
SERVER_SOFTWARE_MAX_DOMAINS = 10

# Path truncation limits for display
PATH_TRUNCATE_LONG = 80
PATH_TRUNCATE_MEDIUM = 60


CONNECTION_REUSE_UNAVAILABLE_MSG = "Not available: HAR has no connection IDs"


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


ELAPSED_TABLE_MAX_ROWS = 5


@dataclass(frozen=True)
class ReportSection:
    """A titled table shared by the terminal and Markdown reports."""

    title: str
    note: str
    headers: tuple[str, ...]
    rows: list[tuple[str, ...]]
    footnotes: tuple[str, ...] = ()
    # (heading, lines) printed in full under the table: evidence too long for a cell.
    blocks: tuple[tuple[str, tuple[str, ...]], ...] = ()


def format_tail(stats: TimingStatistics) -> str:
    """Table cell for a tail latency: ``1234ms (p95, n=40)`` or ``900ms (max, n=3)``."""
    if stats.count == 0:
        return "-"
    return f"{format_duration_ms(tail_value(stats))} ({tail_label(stats)}, n={stats.count})"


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


def status_class_counts(status_codes: dict[int, int]) -> dict[str, int]:
    """Counts by ``2xx``..``5xx``; status 0 is reported as ``0 (no response)``."""
    counts: dict[str, int] = defaultdict(int)
    for code, count in status_codes.items():
        key = "0 (no response)" if code == 0 else f"{str(code)[0]}xx"
        counts[key] += count
    return dict(sorted(counts.items()))


class OutputFormatter:
    """Format analysis results for terminal output and markdown exports."""

    def __init__(
        self,
        *,
        timestamp_timezone: tzinfo | None = None,
        timestamp_timezone_label: str | None = None,
        show_query: bool = False,
    ) -> None:
        """Create a formatter; query values are redacted unless ``show_query``."""
        self._timestamp_timezone = timestamp_timezone
        self._timestamp_timezone_label = timestamp_timezone_label
        self._show_query = show_query
        # Set while printing to a terminal when the whole capture falls on one date:
        # table cells then show the time only, and the date is stated once.
        self._table_date: str | None = None
        self._table_offset: str | None = None

    @staticmethod
    def _print_table(table: Table) -> None:
        """Print a table without cutting cell text short: long values wrap instead."""
        for column in table.columns:
            column.overflow = "fold"
        console.print(table)

    def _table_time(self, ts: datetime, *, timespec: str = "milliseconds") -> str:
        """Timestamp for a table cell: time only when the date and offset match the banner."""
        full = self._format_timestamp(ts, timespec=timespec)
        date_text, _, time_text = full.partition("T")
        if self._table_date is None or date_text != self._table_date:
            return full
        offset_match = re.search(r"(Z|[+-]\d{2}:\d{2})$", time_text)
        if not offset_match or offset_match.group(1) != self._table_offset:
            return full
        return time_text[: offset_match.start()]

    def _single_capture_date(self, report: HarAnalysisReport) -> tuple[str, str] | None:
        """(date, UTC offset) when the capture starts and ends on one date and offset."""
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

    def print_report(self, report: HarAnalysisReport) -> None:
        """Print a backend/network-focused report to the terminal."""
        single_date = self._single_capture_date(report)
        self._table_date = single_date[0] if single_date else None
        self._table_offset = single_date[1] if single_date else None
        try:
            self._print_report_sections(report)
        finally:
            self._table_date = None
            self._table_offset = None

    def _print_report_sections(self, report: HarAnalysisReport) -> None:
        single_date = self._single_capture_date(report)
        if single_date:
            console.print(
                f"[dim]Times in tables are on {single_date[0]} (UTC offset {single_date[1]}), "
                "browser clock.[/dim]"
            )
        console.print(rich_escape(self._conclusion(report).replace("**", "")))
        backend_findings = [f for f in report.key_findings if not f.frontend]
        if backend_findings:
            self._print_findings_panel(backend_findings, "Key Findings", "yellow")
            console.print()

        for section in (
            self._incident_section(report),
            self._elapsed_section(report),
            *self._impact_sections(report),
        ):
            if section:
                self._print_section(section)
                console.print()

        # SECTION 1: METADATA & INFRASTRUCTURE
        self._print_summary(report)
        console.print()

        self._print_infrastructure_details(report)
        console.print()

        if report.server_ips_by_domain:
            self._print_server_ips_table(report)
            console.print()

        for section in (
            self._pages_section(report),
            *self._infrastructure_sections(report),
            self._time_gap_section(report),
            self._large_request_body_section(report),
        ):
            if section:
                self._print_section(section)
                console.print()

        if report.referer_hostnames:
            self._print_referer_hostnames(report)
            console.print()

        self._print_problem_sections(report)
        self._print_frontend_section(report)

    def _print_section(self, section: ReportSection) -> None:
        # Columns with nothing recorded in any row are named once instead of printed,
        # and short columns keep their natural width so long ones get the space.
        empty = [
            index
            for index in range(len(section.headers))
            if section.rows and all(row[index] == "-" for row in section.rows)
        ]
        table = Table(title=section.title, caption=section.note or None)
        for index, header in enumerate(section.headers):
            if index in empty:
                continue
            widest = max((len(row[index]) for row in section.rows), default=0)
            table.add_column(header, no_wrap=max(widest, len(header)) <= TERMINAL_SHORT_CELL_CHARS)
        for row in section.rows:
            table.add_row(
                *(rich_escape(cell) for index, cell in enumerate(row) if index not in empty)
            )
        self._print_table(table)
        if empty:
            names = ", ".join(section.headers[index] for index in empty)
            console.print(f"[dim]Not recorded for any row: {rich_escape(names)}[/dim]")
        for footnote in section.footnotes:
            console.print(f"[dim]{rich_escape(footnote)}[/dim]")
        for heading, block_lines in section.blocks:
            console.print(f"[bold]{rich_escape(heading)}[/bold]")
            for line in block_lines:
                console.print(f"  • {rich_escape(line)}", soft_wrap=False)

    @staticmethod
    def _md_section(section: ReportSection, heading: str = "##") -> list[str]:
        lines = [f"{heading} {section.title}", ""]
        if section.note:
            lines.extend([section.note, ""])
        lines.extend(md_table(section.headers, section.rows))
        lines.append("")
        if section.footnotes:
            lines.extend(f"- {footnote}" for footnote in section.footnotes)
            lines.append("")
        return [*lines, *OutputFormatter._md_blocks(section)]

    @staticmethod
    def _md_blocks(section: ReportSection) -> list[str]:
        lines: list[str] = []
        for block_heading, block_lines in section.blocks:
            lines.extend([f"**{block_heading.replace(chr(13), ' ').replace(chr(10), ' ')}**", ""])
            lines.extend(
                f"- {line.replace(chr(13), ' ').replace(chr(10), ' ')}" for line in block_lines
            )
            lines.append("")
        return lines

    def _print_problem_sections(self, report: HarAnalysisReport) -> None:
        """SECTION 2: problem analysis (backend first)."""
        if report.timeout_clusters:
            self._print_timeout_clusters(report)
            console.print()

        if report.domains:
            self._print_domain_health(report)
            console.print()

        if report.service_failures:
            self._print_outages(report.service_failures, max_rows=OUTAGE_TABLE_MAX_ROWS)
            console.print()
            self._print_service_failures(report, max_rows=SERVICE_TABLE_MAX_ROWS)
            console.print()

        for section in (
            *self._error_evidence_sections(report),
            *self._runtime_evidence_sections(report),
        ):
            self._print_section(section)
            console.print()

        backend_perf_issues = self._filter_backend_perf_issues(report.issues)
        if backend_perf_issues:
            self._print_issues_by_domain(
                backend_perf_issues, title="Backend/API Performance Issues by Host"
            )
            console.print()

        info_issues = self._filter_informational_issues(report.issues)
        if info_issues:
            self._print_issues_by_domain(info_issues, title="Informational (redirects, aborts)")
            console.print()

        self._print_top_endpoints(report)

        slowest = self._slowest_requests_section(report)
        if slowest:
            console.print()
            self._print_section(slowest)

        if self._has_server_timings(report):
            console.print()
            self._print_server_timings(report)

        if report.error_bursts:
            console.print()
            self._print_error_bursts(report)

    # -------------------------------------------------------------------------
    # Evidence sections shared by terminal and Markdown
    # -------------------------------------------------------------------------

    @staticmethod
    def evidence_lines(report: HarAnalysisReport) -> list[str]:
        """Compact measurements shared by the text and graphical reports."""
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
                    f"{kind} {count}"
                    for kind, count in sorted(report.background_candidates.items())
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

    def _impact_sections(self, report: HarAnalysisReport) -> list[ReportSection]:
        sections: list[ReportSection] = []
        if rows := report.investigations:
            sections.append(
                ReportSection(
                    title="Investigate by observed duration",
                    note="Intervals can overlap. Verify dependencies before estimating savings.",
                    headers=("Observation", "Request", "Duration"),
                    rows=rows,
                )
            )
        if evidence := self.evidence_lines(report):
            sections.append(
                ReportSection(
                    title="Coverage and activity",
                    note=(
                        "Byte components have independent coverage. Do not add them to "
                        "transfer totals."
                    ),
                    headers=("Observed in this capture",),
                    rows=[(line,) for line in evidence],
                )
            )
        return sections

    def _elapsed_section(self, report: HarAnalysisReport) -> ReportSection | None:
        elapsed = report.elapsed
        if elapsed is None:
            return None
        shown = [e for e in elapsed.endpoints if e.alone_ms > 0][:ELAPSED_TABLE_MAX_ROWS]
        if not shown:
            return None
        return ReportSection(
            title="Where the Elapsed Time Went",
            note=(
                f"Requests were in progress for {format_duration_ms(elapsed.in_flight_ms)} of the "
                f"{format_duration_ms(elapsed.capture_ms)} capture. Overlapping requests count "
                "once. Alone = no other endpoint had a request in progress."
            ),
            headers=("Request", "Requests", "Failed", "Alone", "In progress"),
            rows=[
                (
                    f"{e.method} {e.domain}{e.endpoint}",
                    f"{e.request_count:,}",
                    f"{e.failure_count:,}",
                    format_duration_ms(e.alone_ms),
                    format_duration_ms(e.in_flight_ms),
                )
                for e in shown
            ],
        )

    def _slowest_requests_section(self, report: HarAnalysisReport) -> ReportSection | None:
        if not report.slowest_requests:
            return None
        rows = [
            (
                self._table_time(req.started),
                f"#{req.entry_index} {req.method} "
                f"{urlsplit(req.url).netloc}{self._extract_path(req.url)}",
                f"{req.status}" + (f" {req.error_category}" if req.error_category else ""),
                _ms_or_dash(req.total_ms),
                _ms_or_dash(req.blocked_ms),
                _ms_or_dash(req.dns_ms),
                _ms_or_dash(req.connect_excl_tls_ms),
                _ms_or_dash(req.tls_ms),
                _ms_or_dash(req.send_ms),
                _ms_or_dash(req.wait_ms),
                _ms_or_dash(req.receive_ms),
                ", ".join(f"{name}={value}" for name, value in sorted(req.correlation.items()))
                or "-",
            )
            for req in report.slowest_requests
        ]
        return ReportSection(
            title="Slowest Individual Requests",
            note="Milliseconds; - = not recorded. Timestamps are the browser's clock.",
            headers=(
                "Start",
                "Request",
                "Status",
                "Total",
                "Queued",
                "DNS",
                "Connect excl. TLS",
                "TLS",
                "Send",
                "Wait",
                "Receive",
                "Correlation IDs",
            ),
            rows=rows,
        )

    @staticmethod
    def _counts_text(counts: dict[str, int]) -> str:
        return ", ".join(f"{name} ({count})" for name, count in counts.items()) or "-"

    # -------------------------------------------------------------------------
    # Incidents, log correlation, sessions, stalls, timeline
    # -------------------------------------------------------------------------

    def _time_range(self, first: datetime, last: datetime) -> str:
        first_text = self._table_time(first)
        if first == last:
            return first_text
        return f"{first_text} → {self._table_time(last)}"

    @staticmethod
    def seconds_range(low_ms: float, high_ms: float) -> str:
        """``1.51 s to 2 s``, or one value when both display the same."""
        if low_ms < 0 or high_ms < 0:
            return "-"
        low, high = format_duration_ms(low_ms), format_duration_ms(high_ms)
        return high if low == high else f"{low} to {high}"

    def _incident_section(self, report: HarAnalysisReport) -> ReportSection | None:
        """Failures grouped by endpoint and signature, each with evidence and next steps."""
        if not report.incidents:
            return None
        shown = report.incidents[:INCIDENT_TABLE_MAX_ROWS]
        rows: list[tuple[str, ...]] = []
        blocks: list[tuple[str, tuple[str, ...]]] = []
        for number, incident in enumerate(shown, start=1):
            failed = f"{incident.failure_count} of {incident.endpoint_request_count}"
            request = f"{incident.method} {incident.domain}{incident.endpoint}"
            rows.append(
                (
                    str(number),
                    incident.severity.value.upper(),
                    failed,
                    request,
                    incident.signature,
                    self._time_range(incident.first_failure, incident.last_failure),
                    self.seconds_range(incident.min_wait_ms, incident.max_wait_ms),
                )
            )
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
                    f"Evidence: {redact_text_urls(item, show_query=self._show_query)}"
                    for item in incident.evidence
                ),
                f"{search}; {'; '.join(keys)}",
                *(f"Next: {tip}" for tip in incident.where_to_look),
            ]
            blocks.append((f"Incident {number}: {request} → {incident.signature}", tuple(lines)))
        hidden = report.incidents[INCIDENT_TABLE_MAX_ROWS:]
        footnotes = (
            (
                f"... and {len(hidden)} more incident(s) covering "
                f"{sum(i.failure_count for i in hidden)} failed request(s)",
            )
            if hidden
            else ()
        )
        return ReportSection(
            title="Incidents (failed requests grouped by endpoint and signature)",
            note=(
                "Every failed request is in exactly one row. Signature = HTTP status or "
                "browser error category. Observed window uses request ends when recorded. "
                "Wait = recorded browser wait for the first byte; - = unavailable."
            ),
            headers=(
                "#",
                "Severity",
                "Failed",
                "Request",
                "Signature",
                "Observed window",
                "Wait",
            ),
            rows=rows,
            footnotes=footnotes,
            blocks=tuple(blocks),
        )

    def _log_correlation_section(self, report: HarAnalysisReport) -> ReportSection | None:
        if not report.log_correlation:
            return None
        rows: list[tuple[str, ...]] = []
        for req in report.log_correlation:
            server = ", ".join(part for part in (req.server_ip, req.node) if part) or "-"
            rows.append(
                (
                    str(req.entry_index),
                    self._table_time(req.sent_at) if req.sent_at else "-",
                    self._table_time(req.headers_at) if req.headers_at else "-",
                    f"{req.method} {urlsplit(req.url).netloc}{self._extract_path(req.url)}",
                    f"{req.status}" + (f" {req.error_category}" if req.error_category else ""),
                    _ms_or_dash(req.wait_ms),
                    _ms_or_dash(req.total_ms),
                    server,
                    ", ".join(f"{name}={value}" for name, value in sorted(req.correlation.items()))
                    or "-",
                )
            )
        offsets = [
            f"{o.domain} {o.median_seconds:+.0f}s"
            for o in report.clock_offsets
            if abs(o.median_seconds) > HarAnalyzer.CLOCK_OFFSET_REPORT_S
        ]
        offset_note = (
            " Date headers differ from the browser clock by "
            + ", ".join(offsets)
            + ": widen the search window by that much."
            if offsets
            else ""
        )
        return ReportSection(
            title="Log Correlation (failed and slowest requests, in time order)",
            note=(
                "Use correlation IDs first. Times are browser-side estimates based on "
                "recorded phases. The browser-facing status can differ from the upstream "
                "status. Wait and Total in ms. Verify log time units, clock offsets and "
                "whether each log timestamps the request start or completion." + offset_note
            ),
            headers=(
                "Entry",
                "Browser send estimate",
                "First byte",
                "Request",
                "Status",
                "Wait",
                "Total",
                "Peer IP / routing hint",
                "Correlation IDs",
            ),
            rows=rows,
        )

    def _runtime_evidence_sections(self, report: HarAnalysisReport) -> list[ReportSection]:
        """Host-wide stalls, session events, the timeline and log-correlation times."""
        sections: list[ReportSection] = []
        if report.stall_events:
            hidden_stalls = len(report.stall_events) - DOMAIN_TABLE_MAX_ROWS
            sections.append(
                ReportSection(
                    title="Host-wide Stalls (requests sent apart, answered together)",
                    note=(
                        "Window = first of the requests sent → first delayed response "
                        "(browser clock): compare with runtime and proxy logs. "
                        "The capture cannot say what held the requests."
                    ),
                    headers=(
                        "Host",
                        "Window",
                        "Requests",
                        "Endpoints",
                        "Waited",
                        "Answered within",
                        "Connections",
                        "HAR entries",
                    ),
                    rows=[
                        (
                            s.domain,
                            self._time_range(s.stall_start, s.release_time),
                            str(s.request_count),
                            str(s.endpoint_count),
                            self.seconds_range(s.min_wait_ms, s.max_wait_ms),
                            f"{format_duration_ms(s.release_spread_ms)}",
                            str(s.connection_count) if s.connection_count else "not recorded",
                            ", ".join(
                                str(index) for index in s.entry_indexes[:ISSUE_GROUP_ENTRY_LIMIT]
                            )
                            + (
                                f" (+{len(s.entry_indexes) - ISSUE_GROUP_ENTRY_LIMIT} more)"
                                if len(s.entry_indexes) > ISSUE_GROUP_ENTRY_LIMIT
                                else ""
                            ),
                        )
                        for s in report.stall_events[:DOMAIN_TABLE_MAX_ROWS]
                    ],
                    footnotes=(f"... and {hidden_stalls} more stall event(s)",)
                    if hidden_stalls > 0
                    else (),
                )
            )
        if report.session_events:
            kinds = {
                "login_redirect": "redirected to login",
                "route_changed": "session route changed",
                "reissued": "session cookie ID changed",
                "cookie_refreshed": "same session cookie set again",
            }
            hidden = len(report.session_events) - SESSION_EVENT_TABLE_MAX_ROWS
            sections.append(
                ReportSection(
                    title="Session Events",
                    note=(
                        "Browser-visible login redirects and session cookie updates. "
                        "Cookie updates are ordered by estimated response time. Host gap "
                        "measures time since the previous captured request ended."
                    ),
                    headers=("Time", "Entry", "Host", "Request", "Event", "Detail", "Host gap"),
                    rows=[
                        (
                            self._table_time(e.timestamp),
                            str(e.entry_index),
                            e.domain,
                            e.request,
                            kinds.get(e.kind, e.kind),
                            e.detail,
                            format_duration_ms(e.idle_seconds * 1000)
                            if e.idle_seconds is not None
                            else "-",
                        )
                        for e in report.session_events[:SESSION_EVENT_TABLE_MAX_ROWS]
                    ],
                    footnotes=(f"... and {hidden} more session event(s)",) if hidden > 0 else (),
                )
            )
        if report.timeline:
            sections.append(
                ReportSection(
                    title=(
                        f"Timeline ({format_bucket(report.timeline_bucket_seconds)} buckets, "
                        "by request start)"
                    ),
                    note=(
                        "Busiest hosts only; buckets without requests are left out. Wait = "
                        "time to first byte of requests answered over the network."
                    ),
                    headers=(
                        "Host",
                        "From",
                        "Requests",
                        "5xx",
                        "Net errors",
                        "4xx",
                        "Wait p50",
                        "Wait max",
                    ),
                    rows=[
                        (
                            b.domain,
                            self._table_time(b.start, timespec="milliseconds"),
                            str(b.request_count),
                            str(b.server_error_count) if b.server_error_count else "-",
                            str(b.network_error_count) if b.network_error_count else "-",
                            str(b.client_error_count) if b.client_error_count else "-",
                            f"{format_duration_ms(b.wait_p50_ms)}"
                            if b.wait_p50_ms is not None
                            else "-",
                            f"{format_duration_ms(b.wait_max_ms)}"
                            if b.wait_max_ms is not None
                            else "-",
                        )
                        for b in report.timeline
                    ],
                )
            )
        log_correlation = self._log_correlation_section(report)
        if log_correlation:
            sections.append(log_correlation)
        return sections

    def _pages_section(self, report: HarAnalysisReport) -> ReportSection | None:
        if not report.pages:
            return None
        rows = [
            (
                self._table_time(page.started) if page.started else "-",
                self._display_detail(page.title or page.page_id),
                format_duration_ms(page.dom_content_loaded_ms),
                format_duration_ms(page.load_ms),
                str(page.request_count),
                str(page.failed_count) if page.failed_count else "-",
                format_duration_ms(page.last_response_end_ms),
            )
            for page in report.pages[:DOMAIN_TABLE_MAX_ROWS]
        ]
        hidden = len(report.pages) - DOMAIN_TABLE_MAX_ROWS
        return ReportSection(
            title="Pages",
            note=(
                "Milestones are measured from each page's start (browser clock). Requests "
                "are those the capture assigned to the page. Some producers (Playwright) "
                "record one page for a whole session."
            ),
            headers=(
                "Started",
                "Page",
                "DOMContentLoaded",
                "Load",
                "Requests",
                "Failed",
                "Last request done",
            ),
            rows=rows,
            footnotes=(f"... and {hidden} more pages",) if hidden > 0 else (),
        )

    def _time_gap_section(self, report: HarAnalysisReport) -> ReportSection | None:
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
                "request of unknown duration started before them and may still have been "
                "running"
            )
        return ReportSection(
            title=(
                f"Idle Periods (>{format_duration_ms(report.settings.idle_gap_ms)} "
                "with no request in flight)"
            ),
            note="Idle from = when the last running request ended; the next request ended the gap.",
            headers=("Idle", "Idle from", "Next request", "Next request started"),
            rows=[
                (
                    f"{format_duration_ms(gap.gap_duration_ms)}",
                    self._table_time(gap.before_timestamp, timespec="milliseconds"),
                    self._extract_path(gap.after_url)[:PATH_TRUNCATE_LONG],
                    self._table_time(gap.after_timestamp, timespec="milliseconds"),
                )
                for gap in report.time_gaps[:TIME_GAP_TABLE_MAX_ROWS]
            ],
            footnotes=tuple(footnotes),
        )

    def _large_request_body_section(self, report: HarAnalysisReport) -> ReportSection | None:
        if not report.large_request_bodies:
            return None
        total_bodies = max(report.large_request_body_total_count, len(report.large_request_bodies))
        hidden = total_bodies - LARGE_REQUEST_BODY_TABLE_MAX_ROWS
        return ReportSection(
            title=(
                f"Large Request Bodies (>{format_bytes(report.settings.large_request_body_bytes)})"
            ),
            note="",
            headers=("Size", "Method", "Path", "Content-Type", "Status", "Note"),
            rows=[
                (
                    format_bytes(body.body_size_bytes),
                    body.method,
                    self._extract_path(body.url)[:PATH_TRUNCATE_MEDIUM],
                    body.content_type[:40] if body.content_type else "-",
                    str(body.status),
                    body.note or "-",
                )
                for body in report.large_request_bodies[:LARGE_REQUEST_BODY_TABLE_MAX_ROWS]
            ],
            footnotes=(f"... and {hidden} more",) if hidden > 0 else (),
        )

    def _error_evidence_sections(self, report: HarAnalysisReport) -> list[ReportSection]:
        """5xx error origin and per-backend-node tables (only when there is data)."""
        sections: list[ReportSection] = []
        if report.error_origins:
            hints = {o.status: o.status_hint for o in report.error_origins if o.status_hint}
            readings = tuple(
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
                for o in report.error_origins
            )
            sections.append(
                ReportSection(
                    title="5xx Error Origin Clues",
                    note=(
                        "Page fingerprints and headers suggest possible responders. "
                        "Median wait uses recorded browser wait values."
                    ),
                    headers=(
                        "Host",
                        "Status",
                        "Count",
                        "Median wait",
                        "Error page / headers say",
                        "Server on errors",
                        "Server on successes",
                        "Content-Type on errors",
                        "With Via",
                    ),
                    rows=[
                        (
                            o.domain,
                            str(o.status),
                            str(o.count),
                            f"{format_duration_ms(o.median_active_ms)}"
                            if o.median_active_ms >= 0
                            else "-",
                            self._counts_text(o.fingerprints),
                            self._counts_text(o.error_servers),
                            self._counts_text(o.success_servers),
                            self._counts_text(o.error_content_types),
                            str(o.via_count),
                        )
                        for o in report.error_origins
                    ],
                    footnotes=tuple(
                        f"{status} is consistent with: {hint}"
                        for status, hint in sorted(hints.items())
                    ),
                    blocks=readings,
                )
            )
        if report.backend_nodes:
            sections.append(
                ReportSection(
                    title="Response Responder Hints",
                    note=(
                        "Counts group responses by X-Served-By. A proxy or cache can set this "
                        "header. Confirm the serving backend in deployment logs."
                    ),
                    headers=(
                        "Host",
                        "Hint",
                        "Source",
                        "Responses",
                        "5xx",
                        "Net errors",
                        "Tail total",
                    ),
                    rows=[
                        (
                            n.domain,
                            n.node,
                            n.source,
                            str(n.request_count),
                            str(n.server_error_count),
                            str(n.network_error_count),
                            format_tail(n.timings),
                        )
                        for n in report.backend_nodes
                    ],
                )
            )
        return sections

    def _infrastructure_sections(self, report: HarAnalysisReport) -> list[ReportSection]:
        """Clock offset, per-host connections and long-lived connections."""
        sections: list[ReportSection] = []
        if report.clock_offsets:
            sections.append(
                ReportSection(
                    title="Date Header Differences (uncertain; not clock corrections)",
                    note=(
                        "Date minus browser header-arrival time. This is the clock of "
                        "whichever tier set the Date header, not necessarily the application "
                        "server: nginx replaces the backend's Date by default. Do not use it "
                        "to correct log timestamps."
                    ),
                    headers=("Host", "Offset", "Samples", "Server header on sampled responses"),
                    rows=[
                        (
                            o.domain,
                            f"{o.median_seconds:+.1f}s",
                            str(o.sample_count),
                            self._counts_text(o.date_servers),
                        )
                        for o in report.clock_offsets
                    ],
                )
            )
        if report.host_connection_stats:
            hidden_hosts = len(report.host_connection_stats) - DOMAIN_TABLE_MAX_ROWS
            sections.append(
                ReportSection(
                    title="Connections per Host",
                    note=(
                        "Positive connect time is evidence of connection setup. Browser limits and "
                        "multiplexing vary; missing connect timing does not prove reuse."
                    ),
                    headers=(
                        "Host",
                        "Network requests",
                        "Opened a new connection",
                        "Connection: close responses",
                    ),
                    rows=[
                        (
                            h.domain,
                            str(h.network_request_count),
                            f"{h.new_connection_count} ({h.new_connection_ratio * 100:.0f}%)",
                            str(h.connection_close_count),
                        )
                        for h in report.host_connection_stats[:DOMAIN_TABLE_MAX_ROWS]
                    ],
                    footnotes=(f"... and {hidden_hosts} more host(s)",) if hidden_hosts > 0 else (),
                )
            )
        if report.long_lived_connections:
            hidden_streams = len(report.long_lived_connections) - DOMAIN_TABLE_MAX_ROWS
            sections.append(
                ReportSection(
                    title="Long-lived Connections (WebSocket / event stream)",
                    note=(
                        "Open by design: their duration is the connection lifetime, so they "
                        "are excluded from every count, latency statistic and duration rule."
                    ),
                    headers=("Kind", "Request", "Status", "Started", "Open for"),
                    rows=[
                        (
                            c.kind,
                            self._extract_path(c.url),
                            str(c.status),
                            self._table_time(c.started),
                            format_duration(timedelta(milliseconds=c.duration_ms)),
                        )
                        for c in report.long_lived_connections[:DOMAIN_TABLE_MAX_ROWS]
                    ],
                    footnotes=(f"... and {hidden_streams} more long-lived connection(s)",)
                    if hidden_streams > 0
                    else (),
                )
            )
        return sections

    @staticmethod
    def _availability_lines(report: HarAnalysisReport) -> list[str]:
        """State plainly which evidence the capture does not contain."""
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

    def _capture_note_lines(self, report: HarAnalysisReport) -> list[str]:
        """What was left out of or assumed about the capture (empty when nothing)."""
        notes = report.load_notes
        lines: list[str] = [
            "Scope: observations from this browser capture, not service-wide health or throughput. "
            "HAR alone cannot establish GC pauses, thread exhaustion or database contention."
        ]
        if latency_note := self._latency_population_line(report):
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
                f"{report.unavailable_duration_count} unavailable "
                "and excluded from duration statistics. "
                "Capture duration and request rate may be incomplete; "
                "an idle period that follows a request of unknown duration is not judged."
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
                f"were read as UTC"
            )
        if report.long_lived_connections:
            lines.append(
                f"{len(report.long_lived_connections)} long-lived connection(s) (WebSocket / "
                f"event stream) are listed separately and excluded from all figures"
            )
        return lines

    @staticmethod
    def _latency_population_line(report: HarAnalysisReport) -> str:
        population = report.latency_population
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

    def _print_frontend_section(self, report: HarAnalysisReport) -> None:
        """SECTION 3: generic front-end advice, kept apart from backend findings."""
        frontend_findings = [f for f in report.key_findings if f.frontend]
        if frontend_findings or report.compression_analysis or report.cache_analysis:
            console.print()
            console.rule("[bold]Informational (front-end)[/bold]")
        if frontend_findings:
            self._print_findings_panel(frontend_findings, "Front-end Suggestions", "blue")

        if report.compression_analysis:
            console.print()
            self._print_compression_analysis(report)

        if report.cache_analysis:
            console.print()
            self._print_cache_analysis(report)

    def _print_findings_panel(self, findings: list[KeyFinding], title: str, border: str) -> None:
        """Print a panel of findings."""
        severity_colors = {
            IssueSeverity.CRITICAL: "red",
            IssueSeverity.HIGH: "orange1",
            IssueSeverity.MEDIUM: "yellow",
            IssueSeverity.LOW: "blue",
        }
        lines: list[str] = []
        for finding in findings:
            color = severity_colors[finding.severity]
            label = finding.severity.value.upper()
            lines.append(
                f"[{color}][bold]\\[{label}][/bold] {rich_escape(finding.summary)}[/{color}]"
            )
            lines.append(f"  [dim]{rich_escape(finding.guidance)}[/dim]")
        console.print(
            Panel(
                "\n".join(lines),
                title=f"[bold {border}]{title}[/bold {border}]",
                border_style=border,
            )
        )

    def generate_markdown_report(self, report: HarAnalysisReport, har_filename: str) -> str:
        """Generate the report: the conclusion first, then the evidence as an appendix."""
        lines: list[str] = []
        lines.extend(self._md_header(har_filename, report))
        lines.extend(["## Conclusion", "", self._conclusion(report), ""])
        lines.extend(self._md_key_findings([f for f in report.key_findings if not f.frontend]))
        incidents = self._incident_section(report)
        if incidents:
            lines.extend(self._md_section(replace(incidents, blocks=())))
        elapsed = self._elapsed_section(report)
        if elapsed:
            lines.extend(self._md_section(elapsed))
        lines.extend(["---", "", "# Appendix: the evidence", ""])
        for section in self._impact_sections(report):
            lines.extend(self._md_section(section))
        if incidents:
            lines.extend(["## Incident Evidence and Next Steps", ""])
            lines.extend(self._md_blocks(incidents))
        lines.extend(self._md_basis(report))
        lines.extend(self._md_summary(report))
        lines.extend(self._md_infrastructure_details(report))
        lines.extend(self._md_timeout_clusters(report))
        lines.extend(self._md_domain_health(report))
        lines.extend(self._md_outages(report))
        lines.extend(self._md_service_health(report))
        for section in (
            *self._error_evidence_sections(report),
            *self._runtime_evidence_sections(report),
        ):
            lines.extend(self._md_section(section))
        lines.extend(
            self._md_issue_group(
                title="Detected Backend/API Performance Issues",
                issues=self._filter_backend_perf_issues(report.issues),
            )
        )
        lines.extend(
            self._md_issue_group(
                title="Informational (redirects, aborted requests)",
                issues=self._filter_informational_issues(report.issues),
            )
        )
        lines.extend(self._md_top_endpoints(report))
        slowest = self._slowest_requests_section(report)
        if slowest:
            lines.extend(self._md_section(slowest))
        lines.extend(self._md_server_timings(report))
        lines.extend(self._md_error_bursts(report))
        frontend_findings = [f for f in report.key_findings if f.frontend]
        frontend_lines = [
            *self._md_findings_list(frontend_findings),
            *self._md_compression_analysis(report),
            *self._md_cache_analysis(report),
        ]
        if frontend_lines:
            lines.extend(["## Informational (front-end)", "", *frontend_lines])
        return "\n".join(lines)

    def print_sections(self, title: str, summary: str, sections: list[ReportSection]) -> None:
        """Print a titled list of tables to the terminal."""
        console.print(f"[bold]{rich_escape(title)}[/bold]\n{rich_escape(summary)}\n")
        for section in sections:
            self._print_section(section)
            console.print()

    def markdown_sections(self, title: str, summary: str, sections: list[ReportSection]) -> str:
        """The same as Markdown."""
        lines = [f"# {title}", "", summary, ""]
        for section in sections:
            lines.extend(self._md_section(section))
        return "\n".join(lines)

    def _md_header(self, har_filename: str, report: HarAnalysisReport) -> list[str]:
        lines = [f"# HAR Analysis Report: {har_filename}", ""]
        if report.capture_start:
            lines.append(f"**Capture started:** {self._format_timestamp(report.capture_start)}")
        if self._timestamp_timezone_label:
            lines.append(f"**Timestamp Timezone:** {self._timestamp_timezone_label}")
        query_note = "shown (--show-query)" if self._show_query else "values redacted"
        lines.append(f"**Query strings:** {query_note}")
        if report.capture_tool:
            lines.append(f"**Captured with:** {report.capture_tool}")
        lines.append("")
        return lines

    @staticmethod
    def _conclusion(report: HarAnalysisReport) -> str:
        """The state of the capture in one paragraph."""
        if not report.total_requests:
            return "No requests to analyze."
        findings = [f for f in report.key_findings if not f.frontend]
        worst = report.headline_severity
        if worst:
            severity_order = list(IssueSeverity)
            incidents = report.incidents
            if not findings and incidents:
                summary_counts = f"{len(incidents)} incident(s)"
            elif incidents and all(
                severity_order.index(f.severity) > severity_order.index(worst) for f in findings
            ):
                summary_counts = f"{len(findings)} finding(s), {len(incidents)} incident(s)"
            else:
                summary_counts = f"{len(findings)} finding(s)"
            verdict = f"**{worst.value.upper()}: {summary_counts}.**"
        elif report.unavailable_duration_count or report.load_notes.skipped_entry_count:
            verdict = "**Insufficient evidence.**"
        else:
            verdict = "**No problems found.**"
        failed = sum(incident.failure_count for incident in report.incidents)
        text = f"{verdict} {report.total_requests:,} requests, {failed:,} failed."
        if report.elapsed:
            text += (
                f" Requests were in progress for {format_duration_ms(report.elapsed.in_flight_ms)}"
                f" of the {format_duration_ms(report.elapsed.capture_ms)} capture."
            )
        if report.overall_timings.count:
            text += (
                f" Typical response {format_duration_ms(known_ms(report.overall_timings.p50))}, "
                f"{tail_label(report.overall_timings)} "
                f"{format_duration_ms(tail_value(report.overall_timings))}."
            )
        return text

    def _md_basis(self, report: HarAnalysisReport) -> list[str]:
        """What the figures cover, and the limits they were judged by."""
        lines: list[str] = []
        capture_notes = self._capture_note_lines(report)
        if capture_notes:
            lines.extend(["**Capture notes:**", ""])
            lines.extend([*(f"- {note}" for note in capture_notes), ""])
        lines.extend(["**Thresholds used:**", ""])
        lines.extend([*(f"- {line}" for line in describe_thresholds(report.settings)), ""])
        return lines

    def _md_findings_list(self, findings: list[KeyFinding]) -> list[str]:
        lines: list[str] = []
        for finding in findings:
            severity_label = finding.severity.value.upper()
            lines.append(f"- **[{severity_label}]** {finding.summary} — *{finding.guidance}*")
        if lines:
            lines.append("")
        return lines

    def _md_key_findings(self, findings: list[KeyFinding]) -> list[str]:
        if not findings:
            return []
        return ["## Key Findings", "", *self._md_findings_list(findings)]

    def _timing_rows(self, report: HarAnalysisReport) -> list[tuple[str, TimingStatistics]]:
        return [
            ("Overall", report.overall_timings),
            ("Queued (in the browser)", report.blocked_timings),
            ("DNS", report.dns_timings),
            ("Connect excl. TLS", report.connect_timings),
            ("TLS", report.ssl_timings),
            ("Send", report.send_timings),
            (self._ttfb_label(report), report.ttfb_timings),
            ("Receive", report.receive_timings),
        ]

    def _response_class_lines(self, report: HarAnalysisReport) -> list[str]:
        """Status-class counts plus expected / aborted / network error breakdown."""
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

    def _md_summary(self, report: HarAnalysisReport) -> list[str]:
        total_status = sum(report.status_codes.values()) or 1

        lines = ["## Summary", ""]
        lines.append(f"- **Total Requests:** {report.total_requests:,}")
        lines.append(
            "- **Total Duration (sum of request times):** "
            f"{format_duration_ms(report.total_duration_ms)}"
        )
        if report.capture_start and report.capture_end:
            lines.append(
                "- **Capture Window:** "
                f"{self._format_timestamp(report.capture_start, timespec='milliseconds')} → "
                f"{self._format_timestamp(report.capture_end, timespec='milliseconds')}"
            )
            lines.append(
                f"- **Capture Duration:** "
                f"{format_duration(report.capture_end - report.capture_start)}"
            )
        lines.append(
            f"- **Total transferred (best effort):** {format_bytes(report.total_bytes_transferred)}"
        )
        lines.extend(["", "### Timing Percentiles", "", self._latency_population_line(report), ""])
        lines.extend(
            f"- **{label}:** {format_percentiles(stats)}"
            for label, stats in self._timing_rows(report)
        )
        lines.extend(["", "### Responses", ""])
        lines.extend(f"- {line}" for line in self._response_class_lines(report))
        lines.extend(["", "### Status Codes", ""])
        lines.extend(
            [
                f"- **{code}:** {count:,} ({100 * count / total_status:.1f}%)"
                for code, count in sorted(report.status_codes.items())
            ]
        )
        lines.append("")
        if report.request_rate_stats:
            rr = report.request_rate_stats
            lines.append(
                f"- **Request Rate:** {rr.overall_requests_per_second:.2f} req/s "
                f"(peak: {rr.peak_requests_per_second:.0f} req/s)"
            )
            lines.append("")
        if report.phase_breakdown:
            lines.append("### Phase Breakdown (share of summed phase time)")
            lines.append("")
            lines.extend(
                f"- **{phase.phase_name}:** {phase.percentage_of_total:.0f}% "
                f"({format_duration_ms(phase.total_ms)})"
                for phase in report.phase_breakdown
                if phase.percentage_of_total >= 1.0
            )
            lines.append("")
        if report.referer_hostnames:
            lines.extend(self._md_referer_hostnames(report))
        return lines

    def _md_referer_hostnames(self, report: HarAnalysisReport) -> list[str]:
        lines = ["### Referer Hostnames", ""]
        for hostname, count in list(report.referer_hostnames.items())[:10]:
            lines.append(f"- `{hostname}`: {count:,}")
        lines.append("")
        return lines

    DOMAIN_HEALTH_HEADERS = (
        "Host",
        "Requests",
        "Failures",
        "Failure rate",
        "5xx",
        "Net errors",
        "Expected",
        "Cancelled/blocked",
        "Tail total",
        "TCP connect median",
        "Most time in",
        "Status",
    )
    DOMAIN_HEALTH_TERMINAL_HIDDEN = frozenset(
        {"Expected", "Cancelled/blocked", "TCP connect median"}
    )
    DOMAIN_HEALTH_NOTE = (
        "Status describes the captured requests. Net errors include entries without an HTTP "
        "response or recorded cause. TCP connect median is observed setup time. "
        "Most time in: "
        "wait = time to first byte (round trip + proxies + application), network = DNS + "
        "connect + TLS + receive, client = browser queueing + send."
    )

    @staticmethod
    def _domain_health_cells(domain: DomainAnalysis) -> tuple[str, ...]:
        round_trip = (
            f"{format_duration_ms(domain.round_trip_estimate_ms)} "
            f"(n={domain.round_trip_sample_count})"
            if domain.round_trip_estimate_ms is not None
            else "-"
        )
        return (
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
            domain.dominant_bottleneck or "-",
            domain.health.value.upper(),
        )

    def _md_domain_health(self, report: HarAnalysisReport) -> list[str]:
        if not report.domains:
            return []
        return self._md_section(
            ReportSection(
                title="Host Health",
                note=self.DOMAIN_HEALTH_NOTE,
                headers=self.DOMAIN_HEALTH_HEADERS,
                rows=[self._domain_health_cells(domain) for domain in report.domains],
            )
        )

    def _md_service_health(self, report: HarAnalysisReport) -> list[str]:
        failing = self._failing_services(report.service_failures)
        if not failing:
            return []
        over_label = f">{format_duration_ms(report.settings.duration_exceeded_ms)}"
        lines = ["## Backend/API Service Health", ""]
        lines.append(
            "| Host | Method | Path | Req | 1xx-3xx | Expected | Cancelled/blocked | Net errors "
            f"| 5xx | 4xx | {over_label} | Problem rate | Tail total | Tail wait (TTFB) "
            "| Tail net |"
        )
        lines.append(
            "|--------|--------|------|-----|----|----------|---------|--------|-----|-----|------|"
            "------------|------------|-----------|----------|"
        )
        lines.extend([self._md_service_row(s) for s in failing])
        lines.append("")
        return lines

    def _md_outages(self, report: HarAnalysisReport) -> list[str]:
        outages = self._outages(report.service_failures)
        if not outages:
            return []
        lines = [f"## {self.OUTAGE_TITLE}", ""]
        lines.append(
            "| Host | Method | Path | Req | Net errors | 5xx | 4xx | First Seen | Last Seen |"
        )
        lines.append("|--------|--------|------|-----|--------|-----|-----|-----------|----------|")
        lines.extend(
            [
                (
                    f"| `{s.domain}` | `{s.method}` | `{md_cell(s.path)}` | {s.request_count} | "
                    f"{s.network_error_count} | {s.status_5xx_count} | {s.status_4xx_count} | "
                    f"`{self._format_timestamp(s.first_seen)}` | "
                    f"`{self._format_timestamp(s.last_seen)}` |"
                )
                for s in outages
            ]
        )
        lines.append("")
        return lines

    # Issue details shown to the reader, with the label each is printed under. Anything
    # not listed is internal (already in the headline, or a grouping key).
    DETAIL_LABELS: dict[str, str] = {  # noqa: RUF012 - read-only lookup table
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

    def _issue_groups(self, issues: list[DetectedIssue]) -> list[list[DetectedIssue]]:
        """Group issues that say the same thing about the same endpoint (order kept).

        The groups partition ``issues``: their sizes add up to ``len(issues)``.
        """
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
        return list(groups.values())

    def _group_headline(self, group: list[DetectedIssue]) -> tuple[str, str]:
        """(what happened, which request) for a group of identical issues."""
        first = group[0]
        method = first.details.get("method")
        method_text = f"{method} " if method else ""
        if len(group) == 1:
            return (
                redact_text_urls(first.message, show_query=self._show_query),
                f"{method_text}{self._extract_path(first.url)}",
            )
        label = redact_text_urls(
            str(first.details.get("group_label") or first.message), show_query=self._show_query
        )
        endpoint = str(first.details.get("endpoint") or self._extract_path(first.url))
        return f"{len(group)}x {label}", f"{method_text}{endpoint}"

    def _group_when(self, group: list[DetectedIssue]) -> str:
        timestamps = [issue.timestamp for issue in group]
        return self._time_range(min(timestamps), max(timestamps))

    @staticmethod
    def _group_entries(group: list[DetectedIssue]) -> str:
        indexes = sorted(
            int(index) for issue in group if (index := issue.details.get("entry_index"))
        )
        if not indexes:
            return ""
        shown = ", ".join(str(index) for index in indexes[:ISSUE_GROUP_ENTRY_LIMIT])
        more = len(indexes) - ISSUE_GROUP_ENTRY_LIMIT
        return shown + (f" (+{more} more)" if more > 0 else "")

    def _group_detail_lines(self, group: list[DetectedIssue]) -> list[str]:
        """Labelled details; values that differ within the group are listed (first few)."""
        lines: list[str] = []
        durations = [issue.duration_ms for issue in group if issue.duration_ms is not None]
        if durations:
            low, high = min(durations), max(durations)
            lines.append(f"Duration: {self.seconds_range(low, high)}")
        entries = self._group_entries(group)
        if entries:
            lines.append(f"HAR entries: {entries}")
        sent = [issue.details["sent_at"] for issue in group if "sent_at" in issue.details]
        if sent:
            lines.append("Browser send estimate: " + self._time_range(min(sent), max(sent)))
        for key, label in self.DETAIL_LABELS.items():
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
            shown = "; ".join(values)
            lines.append(f"{label}: {shown}" + (f" (+{more} more)" if more > 0 else ""))
        return lines

    def _md_issue_group(self, title: str, issues: list[DetectedIssue]) -> list[str]:
        if not issues:
            return []
        lines = [f"## {title}", ""]
        for severity in (
            IssueSeverity.CRITICAL,
            IssueSeverity.HIGH,
            IssueSeverity.MEDIUM,
            IssueSeverity.LOW,
        ):
            severity_issues = [i for i in issues if i.severity == severity]
            if not severity_issues:
                continue
            groups = self._issue_groups(severity_issues)
            lines.append(
                f"### {severity.value.upper()} ({len(severity_issues)} in {len(groups)} group(s))"
            )
            lines.append("")
            for group in groups[:MARKDOWN_MAX_ISSUES_PER_SEVERITY]:
                lines.extend(self._md_issue_detail(group))
            if len(groups) > MARKDOWN_MAX_ISSUES_PER_SEVERITY:
                hidden = groups[MARKDOWN_MAX_ISSUES_PER_SEVERITY:]
                lines.append(
                    f"*... and {len(hidden)} more group(s) covering "
                    f"{sum(len(g) for g in hidden)} issue(s) in this severity*"
                )
                lines.append("")
        return lines

    def _md_issue_detail(self, group: list[DetectedIssue]) -> list[str]:
        what, request = self._group_headline(group)
        lines = [
            f"- **{what}**",
            f"  - Request: `{request}`",
            f"  - Host: `{group[0].domain}`",
            f"  - When (request start): `{self._group_when(group)}`",
        ]
        lines.extend(f"  - {line}" for line in self._group_detail_lines(group))
        lines.append("")
        return lines

    def _md_top_endpoints(self, report: HarAnalysisReport) -> list[str]:
        filtered_endpoints = [e for e in report.endpoints if e.served_wait_timings.count]
        if not filtered_endpoints:
            return []
        lines = [f"## {self.SLOWEST_ENDPOINTS_TITLE}", ""]
        lines.append(
            "Tail = p95 when n ≥ 20, otherwise max. IDs in paths are templated "
            "(`{uuid}`, `{n}`, `{hex}`). " + self.DOMINANT_SIDE_NOTE
        )
        lines.append("")
        lines.append(
            "| Endpoint Template | Count | Tail total | Tail wait (TTFB) | Tail net "
            "| Most time in |"
        )
        lines.append(
            "|-------------------|-------|------------|------------------|----------|----------|"
        )
        for endpoint in filtered_endpoints[:MARKDOWN_TOP_ENDPOINTS]:
            path = urlsplit(endpoint.url_pattern).path
            identity = f"{endpoint.method} {urlsplit(endpoint.url_pattern).netloc}{path}"
            lines.append(
                f"| {md_code(identity)} | {endpoint.served_wait_timings.count} | "
                f"{format_tail(endpoint.served_total_timings)} | "
                f"{format_tail(endpoint.served_wait_timings)} | "
                f"{format_tail(endpoint.served_network_timings)} | "
                f"**{self._dominant_side(endpoint)}** |"
            )
            if self._is_templated(endpoint):
                examples = ", ".join(md_code(self._extract_path(u)) for u in endpoint.examples)
                lines.append(f"| ↳ e.g. {examples} | | | | | |")
        lines.append("")
        return lines

    @staticmethod
    def _is_templated(endpoint: EndpointStats) -> bool:
        """True when the template differs from the concrete example paths."""
        template = urlsplit(endpoint.url_pattern).path
        return any(urlsplit(url).path != template for url in endpoint.examples)

    SLOWEST_ENDPOINTS_TITLE = "Slowest Endpoints by Wait (TTFB, non-5xx responses)"
    DOMINANT_SIDE_NOTE = (
        "Most time in: wait = time to first byte (network round trip + proxies + "
        "application); receive = body transfer or a response streamed as it is produced; "
        "network = DNS + connect + TLS; queued = waiting in browser queue; "
        "send = uploading the request. Count = measured non-5xx waits. Net includes "
        "receive where recorded."
    )

    @staticmethod
    def _dominant_side(endpoint: EndpointStats) -> str:
        """Where the endpoint's summed time went: ``wait``, ``receive``, ``network``, ``-``."""
        phases = {
            "wait": endpoint.served_wait_timings.total_duration_ms,
            "receive": endpoint.served_receive_ms,
            "network": endpoint.served_network_timings.total_duration_ms
            - endpoint.served_receive_ms,
            "queued": endpoint.served_queue_ms,
            "send": endpoint.served_send_ms,
        }
        return max(phases, key=lambda key: phases[key]) if any(phases.values()) else "-"

    def _extract_hostnames(self, report: HarAnalysisReport) -> list[str]:
        hostnames: set[str] = set()
        for endpoint in report.endpoints:
            parsed = urlparse(endpoint.url_pattern)
            if parsed.netloc:
                hostnames.add(f"{parsed.scheme}://{parsed.netloc}")
        return sorted(hostnames)

    def _extract_path(self, url: str) -> str:
        """Path plus query with values redacted (unless --show-query)."""
        return redact_url(url, show_query=self._show_query)

    def _display_detail(self, value: object) -> str:  # noqa: PLR0911 - dispatches by value shape
        """Render an issue detail value, redacting any URLs it contains."""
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
        return redact_text_urls(text, show_query=self._show_query)

    def _print_summary(self, report: HarAnalysisReport) -> None:
        hostnames = self._extract_hostnames(report)

        summary_lines: list[str] = ["**Hostnames:**", *[f"- {h}" for h in hostnames], ""]
        if report.capture_tool:
            summary_lines.extend([f"**Captured with:** {report.capture_tool}", ""])
        capture_notes = self._capture_note_lines(report)
        if capture_notes:
            summary_lines.append("**Capture notes:**")
            summary_lines.extend(f"- {note}" for note in capture_notes)
            summary_lines.append("")
        summary_lines.append(f"**Total Requests:** {report.total_requests:,}")
        summary_lines.append("")
        summary_lines.append(
            "**Total Duration (sum of request times):** "
            f"{format_duration_ms(report.total_duration_ms)}"
        )
        summary_lines.append("")
        if report.capture_start and report.capture_end:
            summary_lines.append(
                "**Capture Window:** "
                f"{self._format_timestamp(report.capture_start, timespec='milliseconds')} → "
                f"{self._format_timestamp(report.capture_end, timespec='milliseconds')}"
            )
            summary_lines.append("")
            summary_lines.append(
                f"**Capture Duration:** "
                f"{format_duration(report.capture_end - report.capture_start)}"
            )
            summary_lines.append("")
        if self._timestamp_timezone_label:
            summary_lines.append(f"**Timestamp Timezone:** {self._timestamp_timezone_label}")
            summary_lines.append("")
        summary_lines.append(
            f"**Total transferred (best effort):** {format_bytes(report.total_bytes_transferred)}"
        )
        summary_lines.extend(
            ["", "**Timing Percentiles:**", "", self._latency_population_line(report), ""]
        )
        summary_lines.extend(
            self._format_timing_line(label, stats) for label, stats in self._timing_rows(report)
        )
        summary_lines.extend(["", "**Responses:**"])
        summary_lines.extend(f"- {line}" for line in self._response_class_lines(report))
        summary_lines.extend(
            ["", "**Status Codes:**", self._format_status_codes(report.status_codes)]
        )

        if report.request_rate_stats:
            summary_lines.append("")
            rr = report.request_rate_stats
            summary_lines.append(
                f"**Observed browser request rate:** {rr.overall_requests_per_second:.2f} req/s "
                f"(peak: {rr.peak_requests_per_second:.0f} req/s)"
            )

        if report.phase_breakdown:
            summary_lines.append("")
            summary_lines.append("**Phase Breakdown (share of summed phase time):**")
            summary_lines.extend(
                f"- {phase.phase_name}: {phase.percentage_of_total:.0f}% "
                f"({format_duration_ms(phase.total_ms)})"
                for phase in report.phase_breakdown
                if phase.percentage_of_total >= 1.0
            )

        query_note = "shown (--show-query)" if self._show_query else "values redacted"
        summary_lines.extend(["", f"**Query strings:** {query_note}", "", "**Thresholds used:**"])
        summary_lines.extend(f"- {line}" for line in describe_thresholds(report.settings))

        console.print(
            Panel(
                Markdown("\n".join(summary_lines)),
                title="[bold green]HAR Analysis Summary[/bold green]",
                border_style="green",
            )
        )

    @property
    def show_query(self) -> bool:
        """True when query strings are printed unredacted."""
        return self._show_query

    def capture_note_lines(self, report: HarAnalysisReport) -> list[str]:
        """What was left out of or assumed about the capture."""
        return self._capture_note_lines(report)

    def format_timestamp(self, ts: datetime, *, timespec: str = "milliseconds") -> str:
        """Format a timestamp in the configured display timezone."""
        return self._format_timestamp(ts, timespec=timespec)

    def extract_path(self, url: str) -> str:
        """Path with query values redacted (unless --show-query)."""
        return self._extract_path(url)

    def response_class_lines(self, report: HarAnalysisReport) -> list[str]:
        """Status-class counts plus expected / aborted / network error breakdown."""
        return self._response_class_lines(report)

    def _format_timestamp(self, ts: datetime, *, timespec: str = "milliseconds") -> str:
        if self._timestamp_timezone is None:
            return ts.isoformat(timespec=timespec)
        return ts.astimezone(self._timestamp_timezone).isoformat(timespec=timespec)

    def _ttfb_label(self, report: HarAnalysisReport) -> str:
        """Label wait time honestly: it is not server time alone."""
        measured = report.latency_population.measured_count if report.latency_population else 0
        missing_ttfb_count = measured - report.ttfb_timings.count
        if missing_ttfb_count > 0:
            return (
                "Wait (TTFB: network round trip + proxies + application; "
                f"{missing_ttfb_count} of {measured} had none recorded)"
            )
        return "Wait (TTFB: network round trip + proxies + application)"

    def _format_timing_line(self, label: str, timing: TimingStatistics) -> str:
        return f"- {label}: {format_percentiles(timing)}"

    def _format_status_codes(self, status_codes: dict[int, int]) -> str:
        total = sum(status_codes.values()) or 1
        lines: list[str] = []
        for code, count in sorted(status_codes.items()):
            pct = 100 * count / total
            lines.append(f"- {code}: {count:,} ({pct:.1f}%)")
        return "\n".join(lines)

    def _print_domain_health(self, report: HarAnalysisReport) -> None:
        caption = self.DOMAIN_HEALTH_NOTE
        if len(report.domains) > DOMAIN_TABLE_MAX_ROWS:
            caption += f" ... and {len(report.domains) - DOMAIN_TABLE_MAX_ROWS} more hosts"
        # The terminal leaves out the columns that are zero in most captures and the
        # connect median; the Markdown report has all of them.
        hidden = [
            index
            for index, header in enumerate(self.DOMAIN_HEALTH_HEADERS)
            if header in self.DOMAIN_HEALTH_TERMINAL_HIDDEN
        ]
        caption += (
            " Expected, Cancelled/blocked and TCP connect median are in the Markdown report (-o)."
        )
        table = Table(title="Host Health", caption=caption)
        for index, header in enumerate(self.DOMAIN_HEALTH_HEADERS):
            if index not in hidden:
                table.add_column(header, justify="left" if header == "Host" else "right")
        health_styles = {
            DomainHealth.CRITICAL: "bold red",
            DomainHealth.DEGRADED: "yellow",
            DomainHealth.HEALTHY: "green",
        }
        for domain in report.domains[:DOMAIN_TABLE_MAX_ROWS]:
            *cells, status_text = self._domain_health_cells(domain)
            style = health_styles[domain.health]
            table.add_row(
                *(rich_escape(cell) for index, cell in enumerate(cells) if index not in hidden),
                f"[{style}]{status_text}[/{style}]",
            )
        self._print_table(table)

    OUTAGE_TITLE = (
        f"Repeated Endpoint Problems in This Capture "
        f"(no non-exempt 1xx-3xx, {OUTAGE_MIN_FAILURES}+ 5xx or browser problems)"
    )

    def _outages(self, services: list[ServiceFailureStats]) -> list[ServiceFailureStats]:
        return [s for s in services if s.is_outage]

    def _failing_services(self, services: list[ServiceFailureStats]) -> list[ServiceFailureStats]:
        return [s for s in services if s.problem_count > 0]

    def _print_outages(self, services: list[ServiceFailureStats], max_rows: int) -> None:
        outages = self._outages(services)
        if not outages:
            return

        table = Table(title=self.OUTAGE_TITLE)
        table.add_column("Host", style="cyan", no_wrap=False)
        table.add_column("Method", style="cyan", no_wrap=True)
        table.add_column("Path", style="cyan", no_wrap=False)
        table.add_column("Req", justify="right")
        table.add_column("Net errors", justify="right", style="red")
        table.add_column("5xx", justify="right", style="red")
        table.add_column("4xx", justify="right", style="yellow")
        table.add_column("First Seen", justify="right")
        table.add_column("Last Seen", justify="right")

        for s in outages[:max_rows]:
            table.add_row(
                rich_escape(s.domain),
                rich_escape(s.method),
                rich_escape(s.path),
                str(s.request_count),
                str(s.network_error_count) if s.network_error_count else "-",
                str(s.status_5xx_count) if s.status_5xx_count else "-",
                str(s.status_4xx_count) if s.status_4xx_count else "-",
                self._table_time(s.first_seen, timespec="milliseconds"),
                self._table_time(s.last_seen, timespec="milliseconds"),
            )

        self._print_table(table)
        if len(outages) > max_rows:
            console.print(f"[dim]... and {len(outages) - max_rows} more outage endpoint(s)[/dim]")

    def _print_service_failures(self, report: HarAnalysisReport, max_rows: int) -> None:
        failing = self._failing_services(report.service_failures)
        if not failing:
            return

        # One Endpoint column and the counts that decide where to look; Expected,
        # Aborted, total and network tails are in the Markdown report.
        table = Table(
            title="Backend/API Service Health",
            caption=(
                "Expected, Cancelled/blocked, Tail total and Tail net are in the Markdown "
                "report (-o)."
            ),
        )
        table.add_column("Endpoint", style="cyan", no_wrap=False)
        table.add_column("Req", justify="right")
        table.add_column("1xx-3xx", justify="right", style="green")
        table.add_column("Net errors", justify="right", style="red")
        table.add_column("5xx", justify="right", style="red")
        table.add_column("4xx", justify="right", style="yellow")
        table.add_column(
            f">{format_duration_ms(report.settings.duration_exceeded_ms)}",
            justify="right",
            style="red",
        )
        table.add_column("Problem rate", justify="right", style="bold")
        table.add_column("Tail wait (TTFB)", justify="right")

        for s in failing[:max_rows]:
            table.add_row(
                rich_escape(f"{s.method} {s.domain}{s.path}"),
                str(s.request_count),
                str(s.success_count) if s.success_count else "-",
                str(s.network_error_count) if s.network_error_count else "-",
                str(s.status_5xx_count) if s.status_5xx_count else "-",
                str(s.status_4xx_count) if s.status_4xx_count else "-",
                str(s.duration_exceeded_count) if s.duration_exceeded_count else "-",
                f"{s.problem_rate * 100:.1f}%",
                format_tail(s.ttfb_timings),
            )

        self._print_table(table)
        if len(failing) > max_rows:
            console.print(f"[dim]... and {len(failing) - max_rows} more failing services[/dim]")

    def _print_issues_by_domain(self, issues: list[DetectedIssue], title: str) -> None:
        issues_by_domain: dict[str, list[DetectedIssue]] = defaultdict(list)
        for issue in issues:
            issues_by_domain[issue.domain].append(issue)

        def domain_sort_key(domain_issues: tuple[str, list[DetectedIssue]]) -> tuple[int, int]:
            _, domain_issue_list = domain_issues
            worst = min(
                (i.severity for i in domain_issue_list),
                key=lambda s: list(IssueSeverity).index(s),
            )
            return (list(IssueSeverity).index(worst), -len(domain_issue_list))

        sorted_domains = sorted(issues_by_domain.items(), key=domain_sort_key)

        tree = Tree(f"[bold]{title}[/bold]")
        severity_colors = {
            IssueSeverity.CRITICAL: "red",
            IssueSeverity.HIGH: "orange1",
            IssueSeverity.MEDIUM: "yellow",
            IssueSeverity.LOW: "blue",
        }

        for domain, domain_issues in sorted_domains[:ISSUES_BY_DOMAIN_MAX_DOMAINS]:
            worst = min(domain_issues, key=lambda i: list(IssueSeverity).index(i.severity)).severity
            domain_color = severity_colors[worst]

            type_counts: dict[IssueType, int] = defaultdict(int)
            for issue in domain_issues:
                type_counts[issue.issue_type] += 1
            type_summary = ", ".join(
                f"{count} {issue_type.value}"
                for issue_type, count in sorted(type_counts.items(), key=lambda x: x[0].value)
            )

            domain_branch = tree.add(
                f"[{domain_color}]{rich_escape(domain)}[/{domain_color}] "
                f"({len(domain_issues)} issues: {type_summary})"
            )

            groups = self._issue_groups(domain_issues)
            for group in groups[:ISSUES_BY_DOMAIN_MAX_ISSUES]:
                color = severity_colors[group[0].severity]
                what, request = self._group_headline(group)
                branch = domain_branch.add(
                    f"[{color}]{rich_escape(what)}[/{color}]: {rich_escape(request)} "
                    f"[bold magenta]@ {self._group_when(group)}[/bold magenta]"
                )
                for line in self._group_detail_lines(group):
                    branch.add(f"[dim]{rich_escape(line)}[/dim]")

            if len(groups) > ISSUES_BY_DOMAIN_MAX_ISSUES:
                hidden = groups[ISSUES_BY_DOMAIN_MAX_ISSUES:]
                domain_branch.add(
                    f"[dim]... and {len(hidden)} more group(s) covering "
                    f"{sum(len(g) for g in hidden)} issue(s)[/dim]"
                )

        if len(sorted_domains) > ISSUES_BY_DOMAIN_MAX_DOMAINS:
            remaining_domains = len(sorted_domains) - ISSUES_BY_DOMAIN_MAX_DOMAINS
            tree.add(f"[dim]... and {remaining_domains} more hosts[/dim]")

        console.print(tree)

    def _print_top_endpoints(self, report: HarAnalysisReport) -> None:
        filtered = [e for e in report.endpoints if e.served_wait_timings.count]
        if not filtered:
            return

        table = Table(
            title=self.SLOWEST_ENDPOINTS_TITLE,
            caption=f"Tail = p95 when n ≥ 20, otherwise max. {self.DOMINANT_SIDE_NOTE}",
        )
        table.add_column("Endpoint Template", style="cyan", no_wrap=False)
        table.add_column("Count", justify="right")
        table.add_column("Tail total", justify="right", style="yellow")
        table.add_column("Tail wait (TTFB)", justify="right", style="red")
        table.add_column("Tail net", justify="right")
        table.add_column("Most time in", justify="center")

        for endpoint in filtered[:MARKDOWN_TOP_ENDPOINTS]:
            table.add_row(
                rich_escape(
                    f"{endpoint.method} {urlsplit(endpoint.url_pattern).netloc}"
                    f"{urlsplit(endpoint.url_pattern).path}"
                ),
                str(endpoint.served_wait_timings.count),
                format_tail(endpoint.served_total_timings),
                format_tail(endpoint.served_wait_timings),
                format_tail(endpoint.served_network_timings),
                self._dominant_side(endpoint),
            )

        self._print_table(table)

    def _print_referer_hostnames(self, report: HarAnalysisReport) -> None:
        table = Table(title="Referer Hostnames")
        table.add_column("Referer Hostname", style="cyan", no_wrap=False)
        table.add_column("Requests", justify="right")

        for hostname, count in list(report.referer_hostnames.items())[:10]:
            table.add_row(rich_escape(hostname), str(count))

        self._print_table(table)

    def _md_service_row(self, s: ServiceFailureStats) -> str:
        return (
            f"| {md_code(s.domain)} | {md_code(s.method)} | {md_code(s.path)} "
            f"| {s.request_count} | "
            f"{s.success_count} | {s.expected_count} | {s.aborted_count} | "
            f"{s.network_error_count} | {s.status_5xx_count} | "
            f"{s.status_4xx_count} | {s.duration_exceeded_count} | {s.problem_rate * 100:.1f}% | "
            f"{format_tail(s.timings)} | {format_tail(s.ttfb_timings)} | "
            f"{format_tail(s.network_total_timings)} |"
        )

    def _filter_backend_perf_issues(self, issues: list[DetectedIssue]) -> list[DetectedIssue]:
        perf_types = {
            IssueType.DURATION_EXCEEDED,
            IssueType.SLOW_ENDPOINT,
            IssueType.BLOCKING,
            IssueType.LARGE_PAYLOAD,
            IssueType.REDIRECT_LOOP,
        }
        return [i for i in issues if i.issue_type in perf_types]

    def _filter_informational_issues(self, issues: list[DetectedIssue]) -> list[DetectedIssue]:
        info_types = {IssueType.REQUEST_ABORTED, IssueType.REDIRECT_CHAIN}
        return [i for i in issues if i.issue_type in info_types]

    # -------------------------------------------------------------------------
    # Compression Analysis (Terminal)
    # -------------------------------------------------------------------------

    def _print_compression_analysis(self, report: HarAnalysisReport) -> None:
        """Print compression analysis panel."""
        comp = report.compression_analysis
        if not comp:
            return

        lines: list[str] = ["**Encoding Distribution:**"]
        for encoding, count in comp.encoding_distribution.items():
            pct = (
                count / comp.total_responses_analyzed * 100 if comp.total_responses_analyzed else 0
            )
            lines.append(f"- {encoding}: {count:,} ({pct:.1f}%)")
        lines.append("")

        if comp.compressible_uncompressed_count > 0:
            lines.append(
                f"**Compression Opportunities:** {comp.compressible_uncompressed_count} "
                "compressible response(s) sent without compression "
                f"({format_bytes(comp.compressible_uncompressed_bytes)})"
            )
        else:
            lines.append("**Compression Opportunities:** None detected")

        console.print(
            Panel(
                Markdown("\n".join(lines)),
                title="[bold magenta]Compression Analysis[/bold magenta]",
                border_style="magenta",
            )
        )

    # -------------------------------------------------------------------------
    # Cache Analysis (Terminal)
    # -------------------------------------------------------------------------

    @staticmethod
    def _cache_summary_lines(cache: CacheAnalysis) -> list[str]:
        return [
            f"**Served without a body download:** {cache.served_without_download_ratio * 100:.1f}% "
            f"of {cache.cacheable_get_count:,} GET responses (200 or 304); "
            "this is an observed fraction, not a cache eligibility rate",
            f"**Browser Cache Hits (memory/disk):** {cache.browser_cache_hit_count:,}",
            f"**304 Not Modified:** {cache.not_modified_count:,}",
            f"**Downloaded over the network (200):** {cache.network_download_count:,}",
            f"**Cache/network source unknown (200):** {cache.unknown_cache_count:,}",
            f"**Repeated Network Downloads:** {cache.repeated_download_request_count:,} "
            f"requests across {cache.repeated_url_count} URL(s) fetched more than once "
            f"with no cache hit or 304",
        ]

    def _print_cache_analysis(self, report: HarAnalysisReport) -> None:
        """Print cache analysis panel."""
        cache = report.cache_analysis
        if not cache:
            return

        lines: list[str] = [f"- {line}" for line in self._cache_summary_lines(cache)]
        if cache.missing_cache_control_count > 0:
            lines.append(
                f"- **Missing Cache-Control:** {cache.missing_cache_control_count} "
                f"static asset URL(s) without Cache-Control header"
            )
        lines.append("")

        if cache.repeated_downloads:
            lines.append("**Top Repeated Downloads:**")
            for item in cache.repeated_downloads[:10]:
                path = self._extract_path(str(item["url"]))
                total = format_bytes(int(item["total_bytes"]))
                lines.append(f"- `{path}` x{item['count']} ({total})")

        console.print(
            Panel(
                Markdown("\n".join(lines)),
                title="[bold blue]Cache Analysis[/bold blue]",
                border_style="blue",
            )
        )

    # -------------------------------------------------------------------------
    # Timeout Clusters and Server Timing
    # -------------------------------------------------------------------------

    TIMEOUT_CLUSTER_HEADERS = (
        "Duration",
        "Measured as",
        "Kind",
        "Requests",
        "Range",
        "Queued first (max)",
        "Statuses",
        "Endpoints",
    )
    TIMEOUT_CLUSTER_KINDS = {  # noqa: RUF012 - read-only lookup table
        "gateway": "504 gateway timeout evidence",
        "proxy_502": "502 with similar durations",
        "failure": "failure duration cluster (cause unknown)",
        "network": "browser timeout error",
        "client_cancel": "cancelled by browser",
    }
    TIMEOUT_CLUSTER_NOTE = (
        "Similar durations grouped by host, evidence kind and timing basis. Wait is the "
        "recorded browser wait for a 5xx response. Total minus recorded queueing can still "
        "include setup, upload and download. Confirm any timeout with the applicable tier's logs."
    )

    TIMEOUT_CLUSTER_ENDPOINTS_LIMIT = 5

    def _timeout_cluster_rows(self, report: HarAnalysisReport) -> list[tuple[str, ...]]:
        rows: list[tuple[str, ...]] = []
        for cluster in report.timeout_clusters:
            statuses = ", ".join(f"{code} x{count}" for code, count in cluster.status_codes.items())
            items = list(cluster.endpoints.items())
            endpoints = ", ".join(
                f"{url} ({count})" for url, count in items[: self.TIMEOUT_CLUSTER_ENDPOINTS_LIMIT]
            )
            if len(items) > self.TIMEOUT_CLUSTER_ENDPOINTS_LIMIT:
                endpoints += f" (+{len(items) - self.TIMEOUT_CLUSTER_ENDPOINTS_LIMIT} more)"
            rows.append(
                (
                    f"~{format_duration_ms(cluster.median_ms)}",
                    cluster.basis,
                    self.TIMEOUT_CLUSTER_KINDS[cluster.kind],
                    str(cluster.request_count),
                    f"{format_duration_ms(cluster.min_ms)} to {format_duration_ms(cluster.max_ms)}",
                    f"{format_duration_ms(cluster.max_queued_ms)}",
                    statuses,
                    endpoints,
                )
            )
        return rows

    def _timeout_cluster_blocks(
        self, report: HarAnalysisReport
    ) -> tuple[tuple[str, tuple[str, ...]], ...]:
        blocks: list[tuple[str, tuple[str, ...]]] = []
        for cluster in report.timeout_clusters:
            lines: list[str] = []
            if cluster.matching_settings:
                lines.append(
                    "Settings of the same length (whether they apply to these requests is "
                    "not verified): " + "; ".join(cluster.matching_settings)
                )
            elif report.config_facts_loaded:
                lines.append("No loaded configuration setting has this length")
            if cluster.proxy_reasons:
                lines.append(
                    "Error pages say: "
                    + ", ".join(f'"{r}" ({c})' for r, c in cluster.proxy_reasons.items())
                )
            if lines:
                kind_label = self.TIMEOUT_CLUSTER_KINDS.get(cluster.kind, cluster.kind)
                blocks.append(
                    (
                        f"~{format_duration_ms(cluster.median_ms)} cluster "
                        f"({cluster.request_count}x, {kind_label})",
                        tuple(lines),
                    )
                )
        return tuple(blocks)

    def _timeout_cluster_section(self, report: HarAnalysisReport) -> ReportSection:
        return ReportSection(
            title="Timeout Clusters",
            note=self.TIMEOUT_CLUSTER_NOTE,
            headers=self.TIMEOUT_CLUSTER_HEADERS,
            rows=self._timeout_cluster_rows(report),
            blocks=self._timeout_cluster_blocks(report),
        )

    def _print_timeout_clusters(self, report: HarAnalysisReport) -> None:
        self._print_section(self._timeout_cluster_section(report))

    def _md_timeout_clusters(self, report: HarAnalysisReport) -> list[str]:
        if not report.timeout_clusters:
            return []
        return self._md_section(self._timeout_cluster_section(report))

    @staticmethod
    def _has_server_timings(report: HarAnalysisReport) -> bool:
        return any(e.server_timings for e in report.endpoints)

    def _server_timing_rows(self, report: HarAnalysisReport) -> list[tuple[str, ...]]:
        rows: list[tuple[str, ...]] = []
        for endpoint in report.endpoints:
            parts = urlsplit(endpoint.url_pattern)
            label = f"{endpoint.method} {parts.netloc}{parts.path}".strip()
            for metric, stats in endpoint.server_timings.items():
                rows.append(
                    (
                        label,
                        metric,
                        format_tail(stats),
                        f"{format_duration_ms(known_ms(stats.p50))}",
                        format_tail(endpoint.ttfb_timings),
                    )
                )
        return rows

    SERVER_TIMING_MAX_ROWS = 30

    def _server_timing_section(self, report: HarAnalysisReport) -> ReportSection:
        rows = self._server_timing_rows(report)
        hidden = len(rows) - self.SERVER_TIMING_MAX_ROWS
        return ReportSection(
            title="Server-Reported Timing vs Wait (TTFB)",
            note=(
                "From Server-Timing, X-Response-Time and X-Runtime response headers. The "
                "metric scope depends on its producer. Compare individual requests and "
                "verify the measurement boundaries before attributing a difference to any tier."
            ),
            headers=("Endpoint Template", "Metric", "Tail", "p50", "Tail wait (TTFB)"),
            rows=rows[: self.SERVER_TIMING_MAX_ROWS],
            footnotes=(f"... and {hidden} more server-timing row(s)",) if hidden > 0 else (),
        )

    def _print_server_timings(self, report: HarAnalysisReport) -> None:
        self._print_section(self._server_timing_section(report))

    def _md_server_timings(self, report: HarAnalysisReport) -> list[str]:
        if not self._has_server_timings(report):
            return []
        return self._md_section(self._server_timing_section(report))

    # -------------------------------------------------------------------------
    # Error Bursts (Terminal)
    # -------------------------------------------------------------------------

    ERROR_RUN_TITLE = (
        f"Error Runs ({HarAnalyzer.ERROR_BURST_MIN_ERRORS}+ network errors or 5xx, each within "
        f"{format_duration_ms(HarAnalyzer.ERROR_BURST_WINDOW_MS)} of the previous)"
    )

    def _print_error_bursts(self, report: HarAnalysisReport) -> None:
        """Print error burst detection results."""
        if not report.error_bursts:
            return

        table = Table(title=self.ERROR_RUN_TITLE)
        table.add_column("First failure", style="dim")
        table.add_column("Last failure", style="dim")
        table.add_column("Errors", justify="right", style="red")
        table.add_column("Endpoints", justify="right")
        table.add_column("Affected hosts", style="cyan", no_wrap=False)

        for burst in report.error_bursts[:10]:
            table.add_row(
                self._table_time(burst.start_time, timespec="milliseconds"),
                self._table_time(burst.end_time, timespec="milliseconds"),
                str(burst.error_count),
                str(burst.endpoint_count),
                rich_escape(", ".join(burst.affected_domains)),
            )

        self._print_table(table)
        if len(report.error_bursts) > 10:  # noqa: PLR2004
            console.print(f"[dim]... and {len(report.error_bursts) - 10} more error run(s)[/dim]")

    # -------------------------------------------------------------------------
    # Infrastructure Details (Terminal)
    # -------------------------------------------------------------------------

    def _print_infrastructure_details(self, report: HarAnalysisReport) -> None:
        """Print infrastructure and metadata details panel."""
        lines: list[str] = []

        # HTTP Version Distribution
        if report.http_version_distribution:
            lines.append("**HTTP Versions:**")
            for version, count in report.http_version_distribution.items():
                pct = 100 * count / report.total_requests if report.total_requests else 0
                lines.append(f"- {version}: {count:,} ({pct:.1f}%)")
            lines.append("")

        # Server Software (condensed)
        if report.server_software_by_domain:
            lines.append("**Server Software:**")
            for domain, servers in list(report.server_software_by_domain.items())[
                :SERVER_SOFTWARE_MAX_DOMAINS
            ]:
                server_str = ", ".join(f"{s} ({c})" for s, c in servers.items())
                lines.append(f"- `{domain}`: {server_str}")
            if len(report.server_software_by_domain) > SERVER_SOFTWARE_MAX_DOMAINS:
                remaining = len(report.server_software_by_domain) - SERVER_SOFTWARE_MAX_DOMAINS
                lines.append(f"- *... and {remaining} more hosts*")
            lines.append("")

        # Connection Reuse
        if report.connection_reuse_stats:
            stats = report.connection_reuse_stats
            lines.append("**Connection Reuse:**")
            lines.append(f"- Unique connections: {stats.unique_connections:,}")
            lines.append(f"- Requests per connection: {stats.reuse_ratio:.1f}")
            lines.append("")
        elif report.total_requests:
            lines.append("**Connection Reuse:**")
            lines.append(f"- {CONNECTION_REUSE_UNAVAILABLE_MSG}")
            lines.append("")

        availability = self._availability_lines(report)
        if availability:
            lines.append("**Not available in this capture:**")
            lines.extend(f"- {line}" for line in availability)
            lines.append("")

        if lines:
            console.print(
                Panel(
                    Markdown("\n".join(lines)),
                    title="[bold cyan]Infrastructure Details[/bold cyan]",
                    border_style="cyan",
                )
            )

    def _print_server_ips_table(self, report: HarAnalysisReport) -> None:
        """Print server IPs by domain as a table."""
        if not report.server_ips_by_domain:
            return

        table = Table(title="Server IP Addresses by Host")
        table.add_column("Host", style="cyan", no_wrap=False)
        table.add_column("Server IPs", style="green", no_wrap=False)

        for domain, ips in list(report.server_ips_by_domain.items())[:SERVER_IPS_TABLE_MAX_ROWS]:
            table.add_row(rich_escape(domain), rich_escape(", ".join(ips)))

        if len(report.server_ips_by_domain) > SERVER_IPS_TABLE_MAX_ROWS:
            remaining = len(report.server_ips_by_domain) - SERVER_IPS_TABLE_MAX_ROWS
            table.add_row(f"... and {remaining} more", "", style="dim")

        self._print_table(table)

    # -------------------------------------------------------------------------
    # Infrastructure Details (Markdown)
    # -------------------------------------------------------------------------

    def _md_infrastructure_details(  # noqa: PLR0912 - sequential report subsections
        self, report: HarAnalysisReport
    ) -> list[str]:
        """Generate markdown for infrastructure details section."""
        lines: list[str] = ["## Infrastructure Details", ""]

        # HTTP Version Distribution
        if report.http_version_distribution:
            lines.append("### HTTP Versions")
            lines.append("")
            for version, count in report.http_version_distribution.items():
                pct = 100 * count / report.total_requests if report.total_requests else 0
                lines.append(f"- **{version}:** {count:,} ({pct:.1f}%)")
            lines.append("")

        # Server Software by Domain
        if report.server_software_by_domain:
            lines.append("### Server Software by Host")
            lines.append("")
            lines.append("| Host | Server Software |")
            lines.append("|--------|-----------------|")
            for domain, servers in list(report.server_software_by_domain.items())[
                :SERVER_SOFTWARE_MAX_DOMAINS
            ]:
                server_str = ", ".join(f"{s} ({c})" for s, c in servers.items())
                lines.append(f"| {md_code(domain)} | {md_cell(server_str)} |")
            if len(report.server_software_by_domain) > SERVER_SOFTWARE_MAX_DOMAINS:
                remaining = len(report.server_software_by_domain) - SERVER_SOFTWARE_MAX_DOMAINS
                lines.append(f"| *... and {remaining} more hosts* | |")
            lines.append("")

        # Server IPs by Domain
        if report.server_ips_by_domain:
            lines.append("### Server IP Addresses by Host")
            lines.append("")
            lines.append("| Host | IPs |")
            lines.append("|--------|-----|")
            for domain, ips in list(report.server_ips_by_domain.items())[
                :SERVER_IPS_TABLE_MAX_ROWS
            ]:
                lines.append(f"| {md_code(domain)} | {md_cell(', '.join(ips))} |")
            if len(report.server_ips_by_domain) > SERVER_IPS_TABLE_MAX_ROWS:
                remaining = len(report.server_ips_by_domain) - SERVER_IPS_TABLE_MAX_ROWS
                lines.append(f"| *... and {remaining} more hosts* | |")
            lines.append("")

        # Connection Reuse Stats
        if report.connection_reuse_stats:
            stats = report.connection_reuse_stats
            lines.append("### Connection Reuse")
            lines.append("")
            lines.append(f"- **Unique connections:** {stats.unique_connections:,}")
            lines.append(f"- **Requests per connection:** {stats.reuse_ratio:.1f}")
            lines.append("")
        elif report.total_requests:
            lines.append("### Connection Reuse")
            lines.append("")
            lines.append(f"- {CONNECTION_REUSE_UNAVAILABLE_MSG}")
            lines.append("")

        availability = self._availability_lines(report)
        if availability:
            lines.extend(["### Not available in this capture", ""])
            lines.extend(f"- {line}" for line in availability)
            lines.append("")

        for section in self._infrastructure_sections(report):
            lines.extend(self._md_section(section, heading="###"))

        for section in (
            self._pages_section(report),
            self._time_gap_section(report),
            self._large_request_body_section(report),
        ):
            if section:
                lines.extend(self._md_section(section, heading="###"))

        return lines

    # -------------------------------------------------------------------------
    # Advanced Analysis (Markdown)
    # -------------------------------------------------------------------------

    def _md_compression_analysis(self, report: HarAnalysisReport) -> list[str]:
        """Generate markdown for compression analysis."""
        comp = report.compression_analysis
        if not comp:
            return []

        lines: list[str] = ["## Compression Analysis", ""]
        lines.append("### Encoding Distribution")
        lines.append("")
        for encoding, count in comp.encoding_distribution.items():
            pct = (
                count / comp.total_responses_analyzed * 100 if comp.total_responses_analyzed else 0
            )
            lines.append(f"- **{encoding}:** {count:,} ({pct:.1f}%)")
        lines.append("")

        if comp.compressible_uncompressed_count > 0:
            lines.append(
                f"**Compression Opportunities:** {comp.compressible_uncompressed_count} "
                "compressible response(s) sent without compression "
                f"({format_bytes(comp.compressible_uncompressed_bytes)})"
            )
            lines.append("")

        return lines

    def _md_cache_analysis(self, report: HarAnalysisReport) -> list[str]:
        """Generate markdown for cache analysis."""
        cache = report.cache_analysis
        if not cache:
            return []

        lines: list[str] = ["## Cache Analysis", ""]
        lines.extend(f"- {line}" for line in self._cache_summary_lines(cache))
        if cache.missing_cache_control_count > 0:
            lines.append(
                f"- **Missing Cache-Control:** {cache.missing_cache_control_count} "
                f"static asset URL(s)"
            )
        lines.append("")

        if cache.repeated_downloads:
            lines.append("### Repeated Network Downloads")
            lines.append("")
            lines.append("| URL | Downloads | Total Size |")
            lines.append("|-----|-----------|------------|")
            for item in cache.repeated_downloads[:20]:
                path = self._extract_path(str(item["url"]))
                truncated = (
                    path[:PATH_TRUNCATE_MEDIUM] if len(path) > PATH_TRUNCATE_MEDIUM else path
                )
                total = format_bytes(int(item["total_bytes"]))
                lines.append(f"| `{md_cell(truncated)}` | {item['count']} | {total} |")
            lines.append("")

        return lines

    def _md_error_bursts(self, report: HarAnalysisReport) -> list[str]:
        """Generate markdown for error burst detection."""
        if not report.error_bursts:
            return []

        lines: list[str] = [f"## {self.ERROR_RUN_TITLE}", ""]
        lines.append("| First failure | Last failure | Errors | Endpoints | Affected hosts |")
        lines.append("|-------|-----|--------|-----------|------------------|")
        for burst in report.error_bursts[:10]:
            start = self._format_timestamp(burst.start_time, timespec="milliseconds")
            end = self._format_timestamp(burst.end_time, timespec="milliseconds")
            domains = md_cell(", ".join(burst.affected_domains))
            lines.append(
                f"| `{start}` | `{end}` | {burst.error_count} | {burst.endpoint_count} | "
                f"{domains} |"
            )
        if len(report.error_bursts) > 10:  # noqa: PLR2004
            lines.append("")
            lines.append(f"- ... and {len(report.error_bursts) - 10} more error run(s)")
        lines.append("")
        return lines


# =============================================================================
# Event Export (shared events.jsonl format, see sas-casefile 00-architecture.md)
# =============================================================================

_TEMPLATE_PLACEHOLDER_RE = re.compile(r"\{[^/{}]+\}")


def _utc_millis(entry: HarEntry) -> tuple[str, str]:
    """Return (UTC ISO-8601 with ms and ``Z``, tz_source) for an entry start time."""
    utc_ts = entry.started_date_time.astimezone(UTC)
    tz_source = "assumed:UTC" if entry.timestamp_assumed_utc else "in-line"
    return utc_ts.strftime("%Y-%m-%dT%H:%M:%S.") + f"{utc_ts.microsecond // 1000:03d}Z", tz_source


def _template_hash(template: str) -> str:
    """First 12 hex chars of sha1(template), as in the shared signature format."""
    return hashlib.sha1(template.encode("utf-8"), usedforsecurity=False).hexdigest()[:12]


def _request_event_level(
    entry: HarEntry, outcome: RequestOutcome, category: str | None, slow_threshold_ms: float
) -> str:
    if category == "no_response" or outcome == RequestOutcome.CLIENT_ERROR:
        return "WARN"
    if outcome in PROBLEM_OUTCOMES:
        return "ERROR"
    if (
        outcome == RequestOutcome.SUCCESS
        and entry.timings.wait > slow_threshold_ms
        and long_lived_kind(entry) is None
    ):
        return "WARN"
    return "INFO"


def build_events(har: Har, analyzer: HarAnalyzer, source_file: str) -> list[dict[str, Any]]:
    """One event per request, in the shared ``events.jsonl`` format.

    ``level`` is ERROR for unexpected 5xx/network errors and WARN for unexpected 4xx
    or slow successful requests (long-lived connections excepted). Expected responses
    and browser cancellations are INFO, matching report classification.
    Paths are templated and carry no query string; only allowlisted correlation headers
    are included.
    """
    events: list[dict[str, Any]] = []
    for position, entry in enumerate(har.log.entries, start=1):
        entry_index = entry.entry_index or position
        status = entry.response.status
        category = classify_network_error(entry)
        outcome = analyzer.outcome(entry)
        level = _request_event_level(
            entry,
            outcome,
            category,
            analyzer.settings.limits(analyzer.path_template(entry.request.url))[0],
        )

        path_template_value = analyzer.path_template(entry.request.url)
        suffix = f" [{category}]" if category else ""
        message = f"{entry.request.method} {path_template_value} -> {status}{suffix}"
        template = _TEMPLATE_PLACEHOLDER_RE.sub("<*>", message)
        ts, tz_source = _utc_millis(entry)

        attrs: dict[str, Any] = {
            "entry_index": entry_index,
            "method": entry.request.method,
            "path_template": path_template_value,
            "status": status,
            "ttfb_ms": entry.timings.wait
            if entry.response.status and entry.timings.wait >= 0
            else None,
            "expected": analyzer.is_expected(entry),
            "duration_source": entry.duration_source,
            "timing_warnings": entry.timing_warnings,
        }
        if category:
            attrs["error"] = entry.response.error
            attrs["error_category"] = category
        if entry.server_ip_address:
            attrs["server_ip"] = entry.server_ip_address
        if entry.from_cache:
            attrs["from_cache"] = entry.from_cache
        server_timings = parse_server_timings(entry.response.headers)
        if server_timings:
            attrs["server_timing_ms"] = server_timings
        correlation = correlation_headers(entry)
        if correlation:
            attrs["correlation"] = correlation
        if (sent_at := request_sent_time(entry)) is not None:
            attrs["sent_ts"] = (
                sent_at.astimezone(UTC).isoformat(timespec="milliseconds").replace("+00:00", "Z")
            )
        fingerprint = error_fingerprint(entry)
        if fingerprint and fingerprint.responder:
            attrs["responder"] = fingerprint.responder
        if fingerprint and fingerprint.proxy_reason:
            attrs["proxy_reason"] = fingerprint.proxy_reason
        exception = (fingerprint.root_cause or fingerprint.exception) if fingerprint else ""
        stack_signature = (
            f"{exception}@{fingerprint.first_frame}"
            if fingerprint and exception and fingerprint.first_frame
            else None
        )

        events.append(
            {
                "ts": ts,
                "ts_raw": entry.started_date_time_raw
                or entry.started_date_time.isoformat(timespec="milliseconds"),
                "tz_source": tz_source,
                "source": "har",
                "host": urlparse(entry.request.url).netloc,
                "file": source_file,
                "line": None,
                "level": level,
                "thread": None,
                "logger": None,
                "message": message,
                "exception": exception or None,
                "stack_signature": stack_signature,
                "template": template,
                "signature": f"har:{level}:{_template_hash(template)}",
                "duration_ms": entry.time if entry.time >= 0 else None,
                "attrs": attrs,
            }
        )
    return sorted(events, key=lambda ev: (ev["ts"], ev["attrs"]["entry_index"]))


def write_events(events: list[dict[str, Any]], path: Path) -> None:
    """Write events as JSON Lines atomically (unique temp file + replace)."""
    fd, tmp_name = tempfile.mkstemp(
        dir=path.parent, prefix=f".{path.name}.", suffix=".tmp", text=True
    )
    temp_path = Path(tmp_name)
    try:
        with os.fdopen(fd, "w", encoding="utf-8") as handle:
            for event in events:
                handle.write(json.dumps(event, ensure_ascii=False, separators=(",", ":")) + "\n")
        temp_path.replace(path)
    except BaseException:
        temp_path.unlink(missing_ok=True)
        raise


# =============================================================================
# Brief Markdown (for M365 Copilot; <= ~5 KB)
# =============================================================================

BRIEF_MAX_BYTES = 5_120
_MS = "milliseconds"
BRIEF_PATH_MAX_CHARS = 60


def _ms_or_dash(value: float) -> str:
    """Millisecond table cell: ``-`` when not recorded, ``<1`` below one millisecond."""
    if value < 0:
        return "-"
    return "<1" if 0 < value < 1 else f"{value:,.0f}"


def _brief_incident_lines(
    report: HarAnalysisReport,
    formatter: OutputFormatter,
    row_limit: int,
    short: Callable[[str], str],
) -> list[str]:
    if not report.incidents:
        return []
    lines = ["## Incidents (failed requests by endpoint and signature)"]
    for incident in report.incidents[:row_limit]:
        window = formatter.format_timestamp(incident.first_failure, timespec=_MS)
        if incident.last_failure != incident.first_failure:
            window += " → " + formatter.format_timestamp(incident.last_failure, timespec=_MS)
        evidence = "; ".join(
            redact_text_urls(item, show_query=formatter.show_query)
            for item in incident.evidence[:2]
        )
        lines.append(
            f"- [{incident.severity.value.upper()}] {incident.failure_count} of "
            f"{incident.endpoint_request_count} {incident.method} "
            f"{incident.domain}{short(incident.endpoint)} → {incident.signature}; failed "
            f"{window}; wait "
            f"{OutputFormatter.seconds_range(incident.min_wait_ms, incident.max_wait_ms)}"
            + (f"; {evidence}" if evidence else "")
        )
    lines.append(
        f"Shown {min(row_limit, len(report.incidents))} of {len(report.incidents)} incidents."
    )
    lines.append("")
    return lines


def _brief_lines(
    report: HarAnalysisReport,
    formatter: OutputFormatter,
    har_filename: str,
    row_limit: int,
) -> list[str]:
    def short(path: str) -> str:
        if len(path) <= BRIEF_PATH_MAX_CHARS:
            return path
        return path[: BRIEF_PATH_MAX_CHARS - 1] + "…"

    lines = [f"# HAR brief: {har_filename}", ""]
    if report.headline_severity:
        lines.append(
            f"- Highest finding or incident severity: {report.headline_severity.value.upper()}"
        )
    if report.capture_start and report.capture_end:
        lines.append(
            f"- Capture: {formatter.format_timestamp(report.capture_start, timespec=_MS)}"
            f" → {formatter.format_timestamp(report.capture_end, timespec=_MS)} "
            f"({format_duration(report.capture_end - report.capture_start)}), "
            f"{report.total_requests:,} request(s); query values "
            f"{'shown (--show-query)' if formatter.show_query else 'redacted'}"
        )
    lines.extend(f"- {note}" for note in formatter.capture_note_lines(report))
    lines.append("- " + "; ".join(formatter.response_class_lines(report)))
    lines.append("")

    backend_findings = [f for f in report.key_findings if not f.frontend]
    if backend_findings:
        lines.append("## Findings")
        lines.extend(
            f"- [{f.severity.value.upper()}] {f.summary} (confidence {f.confidence}) "
            f"{f.recommendation}"
            for f in backend_findings[:row_limit]
        )
        lines.append(
            f"Shown {min(row_limit, len(backend_findings))} of {len(backend_findings)} findings."
        )
        lines.append("")

    lines.extend(_brief_incident_lines(report, formatter, row_limit, short))
    if report.dependencies or report.unavailable_duration_count or report.background_candidates:
        lines.append("## Activity")
        lines.extend(f"- {line}" for line in formatter.evidence_lines(report)[:6])
        lines.append("")

    if report.timeout_clusters:
        lines.append("## Timeout clusters")
        for cluster in report.timeout_clusters[:row_limit]:
            statuses = ", ".join(f"{code}x{count}" for code, count in cluster.status_codes.items())
            if cluster.matching_settings:
                match = "duration-compatible, scope unverified: " + "; ".join(
                    cluster.matching_settings
                )
            elif report.config_facts_loaded:
                match = "no loaded config setting matches"
            else:
                match = "no config facts loaded"
            kind = OutputFormatter.TIMEOUT_CLUSTER_KINDS[cluster.kind]
            lines.append(
                f"- {cluster.request_count} req at ~{format_duration_ms(cluster.median_ms)} "
                f"({cluster.basis}) "
                f"({format_duration_ms(cluster.min_ms)} to "
                f"{format_duration_ms(cluster.max_ms)}, {statuses}; "
                f"{kind}): {match}"
            )
        lines.append("")

    ranked = [e for e in report.endpoints if e.served_wait_timings.count]  # already ranked
    if ranked:
        lines.append(
            "## Slowest endpoints by wait (TTFB, non-5xx responses; ms; tail = p95, or max "
            "when n<20)"
        )
        lines.append("| Endpoint | n | Wait tail | Wait p50 | Total tail |")
        lines.append("|---|---|---|---|---|")
        lines.extend(
            f"| {md_cell(e.method + ' ' + urlsplit(e.url_pattern).netloc)}"
            f"{md_cell(short(urlparse(e.url_pattern).path))} | {e.served_wait_timings.count} | "
            f"{_ms_or_dash(tail_value(e.served_wait_timings))} "
            f"({tail_label(e.served_wait_timings)}) | "
            f"{_ms_or_dash(known_ms(e.served_wait_timings.p50))} | "
            f"{_ms_or_dash(tail_value(e.served_total_timings))} |"
            for e in ranked[:row_limit]
        )
        lines.append("")

    if report.slowest_requests:
        lines.append("## Slowest requests (ms; - = not recorded)")
        lines.append(
            "| Start | Request | Status | Total | Queued | DNS | Connect excl. TLS | TLS | "
            "Send | Wait "
            "| Receive |"
        )
        lines.append("|---|---|---|---|---|---|---|---|---|---|---|")
        for req in report.slowest_requests[:row_limit]:
            status = f"{req.status}" + (f" {req.error_category}" if req.error_category else "")
            lines.append(
                f"| {formatter.format_timestamp(req.started, timespec=_MS)} | "
                f"#{req.entry_index} {req.method} "
                f"{md_cell(urlsplit(req.url).netloc + short(formatter.extract_path(req.url)))} | "
                f"{status} | {_ms_or_dash(req.total_ms)} | "
                f"{_ms_or_dash(req.blocked_ms)} | {_ms_or_dash(req.dns_ms)} | "
                f"{_ms_or_dash(req.connect_excl_tls_ms)} | {_ms_or_dash(req.tls_ms)} | "
                f"{_ms_or_dash(req.send_ms)} | {_ms_or_dash(req.wait_ms)} | "
                f"{_ms_or_dash(req.receive_ms)} |"
            )
        lines.append("")

    settings = report.settings
    lines.append(
        f"Thresholds ({settings.profile}): slow "
        f"wait>{format_duration_ms(settings.slow_endpoint_ms)}, "
        f"idle gap>{format_duration_ms(settings.idle_gap_ms)}, "
        f"timeout cluster≥{settings.timeout_cluster_min_requests}, width "
        f"{settings.timeout_cluster_tolerance_pct:g}% of shortest, expected: "
        f"{', '.join(settings.expected_rules) or 'none'}"
        + (f", {len(settings.wait_overrides)} path override(s)" if settings.wait_overrides else "")
    )
    return lines


def generate_brief_report(
    report: HarAnalysisReport, formatter: OutputFormatter, har_filename: str
) -> str:
    """Compact Markdown for Copilot; rows are reduced until it fits BRIEF_MAX_BYTES."""
    row_limit = 10
    text = ""
    while row_limit >= 1:
        text = "\n".join(_brief_lines(report, formatter, har_filename, row_limit)) + "\n"
        if len(text.encode("utf-8")) <= BRIEF_MAX_BYTES:
            return text
        row_limit -= 1
    note = f"\n(truncated to {BRIEF_MAX_BYTES} bytes)\n"
    encoded = text.encode("utf-8")[: BRIEF_MAX_BYTES - len(note.encode("utf-8"))]
    return encoded.decode("utf-8", errors="ignore") + note


# =============================================================================
# JSON report
# =============================================================================

JSON_SCHEMA_VERSION = 1


def _redact_json_value(value: object, *, show_query: bool) -> object:
    """Redact every URL inside a JSON-compatible value (dict keys included)."""
    if isinstance(value, str):
        return redact_text_urls(value, show_query=show_query)
    if isinstance(value, list):
        return [
            _redact_json_value(item, show_query=show_query) for item in cast("list[object]", value)
        ]
    if isinstance(value, dict):
        return {
            str(_redact_json_value(key, show_query=show_query)): _redact_json_value(
                item, show_query=show_query
            )
            for key, item in cast("dict[object, object]", value).items()
        }
    return value


def generate_json_report(report: HarAnalysisReport, har_filename: str, *, show_query: bool) -> str:
    """The whole report model as JSON, redacted the same way as the other outputs.

    Query-string values and fragments are redacted unless ``show_query``; session IDs
    in paths are always redacted; cookie values are never part of the model.
    """
    payload = {
        "schema_version": JSON_SCHEMA_VERSION,
        "tool": "har-analyze",
        "tool_version": __version__,
        "source_file": har_filename,
        "query_strings": "shown" if show_query else "redacted",
        "report": _redact_json_value(
            report.model_dump(mode="json") | {"headline_severity": report.headline_severity},
            show_query=show_query,
        ),
    }
    return json.dumps(payload, indent=2, ensure_ascii=False, sort_keys=True) + "\n"


# =============================================================================
# CLI
# =============================================================================
