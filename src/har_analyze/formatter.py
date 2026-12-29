"""Thin renderers for terminal (Rich), Markdown, brief, JSON, and event-stream outputs.

All verdicts, metrics, tables, and annotations come from ``presentation.build_report_view``
so every surface renders the exact same truth.
"""

from __future__ import annotations

import hashlib
import json
import os
import re
import tempfile
from collections.abc import Sequence
from dataclasses import replace
from datetime import UTC, datetime, tzinfo
from pathlib import Path
from typing import Any, cast
from urllib.parse import urlparse

from rich.console import Console
from rich.markup import escape as rich_escape
from rich.panel import Panel
from rich.table import Table
from rich.text import Text

from ._version import __version__
from .analyzer import HarAnalyzer
from .evidence import (
    classify_network_error,
    correlation_headers,
    error_fingerprint,
    long_lived_kind,
    parse_server_timings,
    request_sent_time,
)
from .formatting import (
    format_duration_ms,
    md_cell,
    md_table,
    redact_text_urls,
    redact_url,
)
from .models import (
    PROBLEM_OUTCOMES,
    Har,
    HarAnalysisReport,
    HarEntry,
    IssueSeverity,
    RequestOutcome,
)
from .presentation import (
    CONNECTION_REUSE_UNAVAILABLE_MSG,
    DOMAIN_TABLE_MAX_ROWS,
    ELAPSED_TABLE_MAX_ROWS,
    INCIDENT_TABLE_MAX_ROWS,
    ISSUE_GROUP_ENTRY_LIMIT,
    ISSUE_GROUP_VALUE_LIMIT,
    ISSUES_BY_DOMAIN_MAX_DOMAINS,
    ISSUES_BY_DOMAIN_MAX_ISSUES,
    LARGE_REQUEST_BODY_TABLE_MAX_ROWS,
    MARKDOWN_MAX_ISSUES_PER_SEVERITY,
    MARKDOWN_TOP_ENDPOINTS,
    OUTAGE_TABLE_MAX_ROWS,
    PATH_TRUNCATE_LONG,
    PATH_TRUNCATE_MEDIUM,
    SERVER_IPS_TABLE_MAX_ROWS,
    SERVER_SOFTWARE_MAX_DOMAINS,
    SERVICE_TABLE_MAX_ROWS,
    SESSION_EVENT_TABLE_MAX_ROWS,
    TIME_GAP_TABLE_MAX_ROWS,
    TIMEOUT_CLUSTER_KINDS,
    FindingItem,
    KeyValueGroup,
    PhaseShare,
    ReportView,
    TableBlock,
    Tone,
    build_report_view,
    describe_thresholds,
    evidence_lines,
    format_percentiles,
    format_tail,
    seconds_range,
    status_class_counts,
)
from .records import RequestRecord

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
ReportSection = TableBlock

TERMINAL_SHORT_CELL_CHARS = 16
BRIEF_MAX_BYTES = 5_120
BRIEF_PATH_MAX_CHARS = 60
JSON_SCHEMA_VERSION = 1

_SPARK_BLOCKS = "▁▂▃▄▅▆▇█"
_PHASE_RICH_COLORS: dict[str, str] = {
    "Queued": "bright_black",
    "DNS": "yellow",
    "TCP connect": "magenta",
    "Connect (excl. TLS)": "magenta",
    "Connect excl. TLS": "magenta",
    "TLS": "green",
    "Send": "white",
    "Wait (TTFB)": "bright_blue",
    "Receive": "cyan",
}
_TONE_RICH_STYLE: dict[Tone, str] = {
    "neutral": "",
    "ok": "green",
    "warning": "yellow",
    "critical": "bold red",
    "muted": "dim",
}
_STATUS_BORDER: dict[str, str] = {
    "ok": "green",
    "warning": "yellow",
    "critical": "red",
}
_SEVERITY_COLOR: dict[IssueSeverity, str] = {
    IssueSeverity.CRITICAL: "red",
    IssueSeverity.HIGH: "orange1",
    IssueSeverity.MEDIUM: "yellow",
    IssueSeverity.LOW: "blue",
}


class OutputFormatter:
    """Render ``ReportView`` to the terminal (Rich) or Markdown."""

    TIMEOUT_CLUSTER_KINDS = TIMEOUT_CLUSTER_KINDS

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

    @property
    def show_query(self) -> bool:
        """True when query strings are printed unredacted."""
        return self._show_query

    def build_view(
        self,
        report: HarAnalysisReport,
        source_name: str = "",
        *,
        records: list[RequestRecord] | None = None,
        compact_table_times: bool = False,
    ) -> ReportView:
        """Build the canonical ``ReportView`` using this formatter's timezone and redaction."""
        return build_report_view(
            report,
            source_name,
            records=records,
            timestamp_timezone=self._timestamp_timezone,
            timestamp_timezone_label=self._timestamp_timezone_label,
            show_query=self._show_query,
            compact_table_times=compact_table_times,
        )

    def format_timestamp(self, ts: datetime, *, timespec: str = "milliseconds") -> str:
        """Format a timestamp in the configured display timezone."""
        if self._timestamp_timezone is None:
            return ts.isoformat(timespec=timespec)
        return ts.astimezone(self._timestamp_timezone).isoformat(timespec=timespec)

    def extract_path(self, url: str) -> str:
        """Path with query values redacted (unless ``show_query``)."""
        return redact_url(url, show_query=self._show_query)

    @staticmethod
    def evidence_lines(report: HarAnalysisReport) -> list[str]:
        """Compact measurements shared by text and graphical reports."""
        return evidence_lines(report)

    def capture_note_lines(self, report: HarAnalysisReport) -> list[str]:
        """Capture caveats and scope notes from the canonical ``ReportView``."""
        return list(self.build_view(report).capture_notes)

    @staticmethod
    def seconds_range(low_ms: float, high_ms: float) -> str:
        """``1.51 s to 2 s``, or one value when both display the same."""
        return seconds_range(low_ms, high_ms)

    # -------------------------------------------------------------------------
    # Terminal (Rich) rendering
    # -------------------------------------------------------------------------

    def print_report(
        self,
        report: HarAnalysisReport,
        *,
        full: bool = False,
        source_name: str = "",
        records: list[RequestRecord] | None = None,
    ) -> None:
        """Print a JVM triage report (default) or the full appendix (``full=True``)."""
        view = self.build_view(
            report,
            source_name,
            records=records,
            compact_table_times=True,
        )
        self.print_view(view, full=full)

    def print_view(self, view: ReportView, *, full: bool = False) -> None:
        """Render a prebuilt ``ReportView`` to the terminal."""
        if view.single_date_banner:
            console.print(f"[dim]{rich_escape(view.single_date_banner)}[/dim]")

        self._print_verdict_banner(view)
        self._print_kpi_strip(view)

        if view.phase_shares:
            self._print_phase_bar(view.phase_shares)
        if view.timeline_strip and (
            len(view.timeline_strip) > 1
            or any(slot.error_count or slot.has_stall for slot in view.timeline_strip)
        ):
            self._print_timeline_strip(view)

        if view.backend_findings:
            self._print_findings_panel(view.backend_findings, "Key Findings", "yellow")
            console.print()

        for section in view.sections_for("triage"):
            self._print_table_block(section, core_only=not full)
            console.print()

        evidence_sections = view.sections_for("evidence")
        frontend_sections = view.sections_for("frontend")

        if not full:
            omitted = len(evidence_sections) + len(frontend_sections)
            if omitted or view.frontend_findings or view.capture_notes:
                console.print(
                    f"[dim]Showing JVM triage view ({len(view.sections_for('triage'))} section(s))."
                    f" Run with --full for {omitted} appendix section(s), capture notes and "
                    "front-end details, or -o report.md.[/dim]"
                )
            return

        # Full appendix
        console.rule("[bold]Appendix: Capture Summary & Evidence[/bold]")
        self._print_capture_notes(view)
        for group in view.summary_kv:
            self._print_kv_group(group)
        for section in evidence_sections:
            self._print_table_block(section, core_only=False)
            console.print()

        if view.frontend_findings or frontend_sections:
            console.rule("[bold]Informational (front-end)[/bold]")
            if view.frontend_findings:
                self._print_findings_panel(view.frontend_findings, "Front-end Suggestions", "blue")
                console.print()
            for section in frontend_sections:
                self._print_table_block(section, core_only=False)
                console.print()

    def print_sections(self, title: str, summary: str, sections: Sequence[TableBlock]) -> None:
        """Print a titled list of ``TableBlock``s to the terminal."""
        console.print(f"[bold]{rich_escape(title)}[/bold]\n{rich_escape(summary)}\n")
        for section in sections:
            self._print_table_block(section, core_only=False)
            console.print()

    @staticmethod
    def _print_table(table: Table) -> None:
        for column in table.columns:
            column.overflow = "fold"
        console.print(table)

    def _print_verdict_banner(self, view: ReportView) -> None:
        border = _STATUS_BORDER[view.verdict.status]
        body = Text()
        body.append(view.verdict.badge, style=f"bold {border}")
        body.append(f"  ·  {view.verdict.capture_meta}\n")
        body.append(view.verdict.conclusion.replace("**", ""), style="default")
        title = f"HAR Analysis: {view.source_name}" if view.source_name else "HAR Analysis"
        console.print(Panel(body, title=f"[bold]{rich_escape(title)}[/bold]", border_style=border))

    def _print_kpi_strip(self, view: ReportView) -> None:
        if not view.tiles:
            return
        table = Table(show_header=True, header_style="dim", box=None, expand=True, pad_edge=False)
        for tile in view.tiles:
            table.add_column(tile.label, justify="left")
        values: list[Text] = []
        details: list[Text] = []
        for tile in view.tiles:
            style = _TONE_RICH_STYLE[tile.tone] or "bold"
            values.append(Text(tile.value, style=style))
            details.append(Text(tile.detail, style="dim"))
        table.add_row(*values)
        table.add_row(*details)
        console.print(table)
        console.print()

    @staticmethod
    def _print_phase_bar(shares: tuple[PhaseShare, ...]) -> None:
        bar_width = 48
        bar = Text("Phases  ")
        legend_parts: list[str] = []
        shown = [share for share in shares if share.percentage >= 1.0]
        if not shown:
            return
        remaining = bar_width
        for index, share in enumerate(shown):
            color = _PHASE_RICH_COLORS.get(share.name, "white")
            width = (
                remaining
                if index == len(shown) - 1
                else max(1, round(share.percentage / 100 * bar_width))
            )
            width = min(width, remaining)
            remaining -= width
            if width > 0:
                bar.append("█" * width, style=color)
            legend_parts.append(
                f"[{color}]■[/{color}] {rich_escape(share.name)} "
                f"{share.percentage:.0f}% ({format_duration_ms(share.total_ms)})"
            )
        console.print(bar)
        console.print("  " + "  ".join(legend_parts))
        console.print()

    @staticmethod
    def _print_timeline_strip(view: ReportView) -> None:
        slots = view.timeline_strip
        max_reqs = max((slot.request_count for slot in slots), default=1) or 1
        spark = Text("Timeline  ")
        for slot in slots:
            if slot.request_count == 0:
                char = "·"
                style = "dim"
            else:
                level = min(
                    len(_SPARK_BLOCKS) - 1,
                    int(slot.request_count / max_reqs * (len(_SPARK_BLOCKS) - 1)),
                )
                char = _SPARK_BLOCKS[level]
                if slot.error_count:
                    style = "bold red"
                elif slot.has_stall:
                    style = "bold yellow"
                else:
                    style = "bright_blue"
            spark.append(char * 2, style=style)
        first_lbl, last_lbl = slots[0].label, slots[-1].label
        peak_flight = max((slot.peak_in_flight for slot in slots), default=0)
        spark.append(f"  ({first_lbl} → {last_lbl}, peak {peak_flight} in flight)", style="dim")
        console.print(spark)
        highlights = [ann for ann in view.annotations if ann.kind in ("stall", "timeout", "burst")][
            :4
        ]
        for ann in highlights:
            style = "red" if ann.tone == "critical" else "yellow"
            console.print(
                f"  [{style}][{ann.kind.upper()}][/{style}] {rich_escape(ann.label)} — "
                f"[dim]{rich_escape(ann.detail)}[/dim]"
            )
        console.print()

    @staticmethod
    def _print_findings_panel(findings: Sequence[FindingItem], title: str, border: str) -> None:
        lines: list[str] = []
        for finding in findings:
            color = _SEVERITY_COLOR[finding.severity]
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

    def _print_table_block(self, section: TableBlock, *, core_only: bool) -> None:
        shown_indices = [
            index
            for index, col in enumerate(section.columns)
            if not core_only or col.priority == "core"
        ]
        detail_skipped = [
            col.title for index, col in enumerate(section.columns) if index not in shown_indices
        ]
        empty = {
            index
            for index in shown_indices
            if section.rows and all(row.cells[index] == "-" for row in section.rows)
        }
        visible = [index for index in shown_indices if index not in empty]
        if not visible:
            visible = shown_indices

        caption_parts = [part for part in (section.note,) if part]
        if detail_skipped:
            caption_parts.append(
                f"{', '.join(detail_skipped)} shown with --full or in Markdown (-o)."
            )
        table = Table(title=section.title, caption=" ".join(caption_parts) or None)
        for index in visible:
            col = section.columns[index]
            widest = max((len(row.cells[index]) for row in section.rows), default=0)
            table.add_column(
                col.title,
                justify=col.align,
                no_wrap=max(widest, len(col.title)) <= TERMINAL_SHORT_CELL_CHARS,
            )
        for row in section.rows:
            row_style = _TONE_RICH_STYLE[row.tone] or None
            table.add_row(
                *(rich_escape(row.cells[index]) for index in visible),
                style=row_style,
            )
        self._print_table(table)
        if empty:
            names = ", ".join(section.columns[index].title for index in sorted(empty))
            console.print(f"[dim]Not recorded for any row: {rich_escape(names)}[/dim]")
        for footnote in section.footnotes:
            console.print(f"[dim]{rich_escape(footnote)}[/dim]")
        for heading, block_lines in section.blocks:
            console.print(f"[bold]{rich_escape(heading)}[/bold]")
            for line in block_lines:
                console.print(f"  • {rich_escape(line)}", soft_wrap=False)

    @staticmethod
    def _print_capture_notes(view: ReportView) -> None:
        lines: list[str] = []
        if view.capture_notes:
            lines.append("[bold]Capture notes:[/bold]")
            lines.extend(f"  • {rich_escape(note)}" for note in view.capture_notes)
        if view.thresholds:
            lines.append("[bold]Thresholds used:[/bold]")
            lines.extend(f"  • {rich_escape(line.replace('`', ''))}" for line in view.thresholds)
        if lines:
            console.print(Panel("\n".join(lines), title="[bold]Basis[/bold]", border_style="dim"))
            console.print()

    @staticmethod
    def _print_kv_group(group: KeyValueGroup) -> None:
        table = Table(title=group.title, show_header=False, box=None)
        table.add_column("Field", style="bold cyan", no_wrap=True)
        table.add_column("Value")
        for key, value in group.items:
            table.add_row(rich_escape(key), rich_escape(value))
        console.print(table)
        for note in group.notes:
            console.print(f"[dim]  {rich_escape(note)}[/dim]")
        console.print()

    # -------------------------------------------------------------------------
    # Markdown rendering
    # -------------------------------------------------------------------------

    def generate_markdown_report(
        self,
        report: HarAnalysisReport,
        har_filename: str,
        *,
        records: list[RequestRecord] | None = None,
    ) -> str:
        """Render the canonical ``ReportView`` as Markdown (conclusion first, then appendix)."""
        view = self.build_view(
            report,
            har_filename,
            records=records,
            compact_table_times=False,
        )
        return self.render_markdown_view(view)

    def render_markdown_view(self, view: ReportView) -> str:  # noqa: PLR0912
        """Render a prebuilt ``ReportView`` to Markdown."""
        lines: list[str] = [f"# HAR Analysis Report: {view.source_name}", ""]
        if view.capture_started:
            lines.append(f"**Capture started:** {view.capture_started}")
        if view.timezone_label:
            lines.append(f"**Timestamp Timezone:** {view.timezone_label}")
        query_note = "shown (--show-query)" if view.show_query else "values redacted"
        lines.append(f"**Query strings:** {query_note}")
        if view.capture_tool:
            lines.append(f"**Captured with:** {view.capture_tool}")
        lines.extend(["", "## Conclusion", "", view.verdict.conclusion, ""])

        if view.backend_findings:
            lines.extend(["## Key Findings", "", *self._md_findings_list(view.backend_findings)])

        incidents = view.section_by_id("incidents")
        if incidents:
            lines.extend(self._md_table_block(replace(incidents, blocks=())))
        for section_id in ("stalls", "timeout_clusters", "elapsed"):
            section = view.section_by_id(section_id)
            if section:
                lines.extend(self._md_table_block(section))

        lines.extend(["---", "", "# Appendix: the evidence", ""])
        if incidents and incidents.blocks:
            lines.extend(["## Incident Evidence and Next Steps", "", *self._md_blocks(incidents)])
        if view.capture_notes:
            lines.extend(["**Capture notes:**", ""])
            lines.extend([*(f"- {note}" for note in view.capture_notes), ""])
        if view.thresholds:
            lines.extend(["**Thresholds used:**", ""])
            lines.extend([*(f"- {line}" for line in view.thresholds), ""])

        for group in view.summary_kv:
            lines.extend(self._md_kv_group(group))
        if view.phase_shares:
            lines.extend(["### Phase Breakdown (share of summed phase time)", ""])
            lines.extend(
                f"- **{share.name}:** {share.percentage:.0f}% "
                f"({format_duration_ms(share.total_ms)})"
                for share in view.phase_shares
                if share.percentage >= 1.0
            )
            lines.append("")

        already_shown = {"incidents", "stalls", "timeout_clusters", "elapsed"}
        for section in view.sections_for("triage", "evidence"):
            if section.id not in already_shown:
                lines.extend(self._md_table_block(section))

        frontend_sections = view.sections_for("frontend")
        if view.frontend_findings or frontend_sections:
            lines.extend(["## Informational (front-end)", ""])
            if view.frontend_findings:
                lines.extend(self._md_findings_list(view.frontend_findings))
            for section in frontend_sections:
                lines.extend(self._md_table_block(section, heading="###"))

        return "\n".join(lines)

    def markdown_sections(self, title: str, summary: str, sections: Sequence[TableBlock]) -> str:
        """Render a titled list of ``TableBlock``s as Markdown."""
        lines = [f"# {title}", "", summary, ""]
        for section in sections:
            lines.extend(self._md_table_block(section))
        return "\n".join(lines)

    @staticmethod
    def _md_findings_list(findings: Sequence[FindingItem]) -> list[str]:
        lines = [
            f"- **[{finding.severity.value.upper()}]** {finding.summary} — *{finding.guidance}*"
            for finding in findings
        ]
        if lines:
            lines.append("")
        return lines

    @staticmethod
    def _md_kv_group(group: KeyValueGroup) -> list[str]:
        lines = [f"### {group.title}", ""]
        if group.notes:
            lines.extend([*(f"{note}" for note in group.notes), ""])
        lines.extend(f"- **{key}:** {value}" for key, value in group.items)
        lines.append("")
        return lines

    @staticmethod
    def _md_table_block(section: TableBlock, heading: str = "##") -> list[str]:
        lines = [f"{heading} {section.title}", ""]
        if section.note:
            lines.extend([section.note, ""])
        if section.rows:
            lines.extend(md_table(section.headers, [row.cells for row in section.rows]))
            lines.append("")
        if section.footnotes:
            lines.extend(f"- {footnote}" for footnote in section.footnotes)
            lines.append("")
        return [*lines, *OutputFormatter._md_blocks(section)]

    @staticmethod
    def _md_blocks(section: TableBlock) -> list[str]:
        lines: list[str] = []
        for block_heading, block_lines in section.blocks:
            clean_head = block_heading.replace("\r", " ").replace("\n", " ")
            lines.extend([f"**{clean_head}**", ""])
            lines.extend(
                f"- {line.replace(chr(13), ' ').replace(chr(10), ' ')}" for line in block_lines
            )
            lines.append("")
        return lines


# =============================================================================
# Brief Markdown (budgeted <= 5 KiB slice of ReportView)
# =============================================================================


def _short(text: str, limit: int = BRIEF_PATH_MAX_CHARS) -> str:
    return text if len(text) <= limit else text[: limit - 1] + "…"


def _brief_lines(view: ReportView, row_limit: int) -> list[str]:
    query_state = (
        "query values shown (--show-query)" if view.show_query else "query values redacted"
    )
    lines = [
        f"# HAR brief: {view.source_name}",
        "",
        f"- Verdict: {view.verdict.badge} ({view.verdict.capture_meta}; {query_state})",
    ]
    lines.extend(f"- {note}" for note in view.capture_notes)
    responses_kv = next((g for g in view.summary_kv if g.id == "responses"), None)
    if responses_kv and responses_kv.items:
        lines.append("- " + "; ".join(value for _, value in responses_kv.items))
    lines.append("")

    backend_findings = view.backend_findings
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

    for section_id, title in (
        ("incidents", "## Incidents (failed requests by endpoint and signature)"),
        ("stalls", "## Host-wide stalls"),
        ("timeout_clusters", "## Timeout clusters"),
    ):
        section = view.section_by_id(section_id)
        if not section or not section.rows:
            continue
        lines.append(title)
        lines.extend(
            "- " + " | ".join(_short(cell) for cell in row.cells)
            for row in section.rows[:row_limit]
        )
        if section_id == "timeout_clusters":
            for heading, block_lines in section.blocks[:row_limit]:
                lines.append(f"  - {heading}: {'; '.join(block_lines)}")
        lines.append(f"Shown {min(row_limit, len(section.rows))} of {len(section.rows)} rows.")
        lines.append("")

    for section_id in ("slowest_endpoints", "slowest_requests"):
        section = view.section_by_id(section_id)
        if not section or not section.rows:
            continue
        lines.append(f"## {section.title}")
        headers = section.headers
        lines.append("| " + " | ".join(headers) + " |")
        lines.append("|" + "|".join("---" for _ in headers) + "|")
        lines.extend(
            "| " + " | ".join(md_cell(_short(cell)) for cell in row.cells) + " |"
            for row in section.rows[:row_limit]
        )
        lines.append("")

    if view.thresholds:
        lines.append("Thresholds: " + "; ".join(view.thresholds))
    return lines


def generate_brief_report(
    report: HarAnalysisReport, formatter: OutputFormatter, har_filename: str
) -> str:
    """Compact Markdown rendered from ``ReportView``; rows shrink until <= ``BRIEF_MAX_BYTES``."""
    view = formatter.build_view(report, har_filename, compact_table_times=False)
    row_limit = 10
    text = ""
    while row_limit >= 1:
        text = "\n".join(_brief_lines(view, row_limit)) + "\n"
        if len(text.encode("utf-8")) <= BRIEF_MAX_BYTES:
            return text
        row_limit -= 1
    note = f"\n(truncated to {BRIEF_MAX_BYTES} bytes)\n"
    encoded = text.encode("utf-8")[: BRIEF_MAX_BYTES - len(note.encode("utf-8"))]
    return encoded.decode("utf-8", errors="ignore") + note


# =============================================================================
# Event Export (shared events.jsonl format)
# =============================================================================

_TEMPLATE_PLACEHOLDER_RE = re.compile(r"\{[^/{}]+\}")


def _utc_millis(entry: HarEntry) -> tuple[str, str]:
    utc_ts = entry.started_date_time.astimezone(UTC)
    tz_source = "assumed:UTC" if entry.timestamp_assumed_utc else "in-line"
    return utc_ts.strftime("%Y-%m-%dT%H:%M:%S.") + f"{utc_ts.microsecond // 1000:03d}Z", tz_source


def _template_hash(template: str) -> str:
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
    """One event per request, in the shared ``events.jsonl`` format."""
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
# JSON report
# =============================================================================


def _redact_json_value(value: object, *, show_query: bool) -> object:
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
    """The whole report model as JSON, redacted the same way as every other output."""
    view = build_report_view(report, har_filename, show_query=show_query)
    payload = {
        "schema_version": JSON_SCHEMA_VERSION,
        "tool": "har-analyze",
        "tool_version": __version__,
        "source_file": har_filename,
        "query_strings": "shown" if show_query else "redacted",
        "verdict": {
            "status": view.verdict.status,
            "badge": view.verdict.badge,
            "conclusion": view.verdict.conclusion,
            "failed_count": view.verdict.failed_count,
        },
        "report": _redact_json_value(
            report.model_dump(mode="json") | {"headline_severity": report.headline_severity},
            show_query=show_query,
        ),
    }
    return json.dumps(payload, indent=2, ensure_ascii=False, sort_keys=True) + "\n"
