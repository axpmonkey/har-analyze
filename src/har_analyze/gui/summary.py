"""The summary tab: is anything wrong, what is it, and where to look next."""

from __future__ import annotations

from html import escape

from PySide6.QtCore import QModelIndex, Qt, Signal, Slot
from PySide6.QtWidgets import QHBoxLayout, QSplitter, QTableView, QVBoxLayout, QWidget

from ..cli import (
    ELAPSED_TABLE_MAX_ROWS,
    DomainAnalysis,
    DomainHealth,
    ElapsedBreakdown,
    HarAnalysisReport,
    Incident,
    IssueSeverity,
    KeyFinding,
    OutputFormatter,
    PageSummary,
    format_bytes,
    format_duration_ms,
    known_ms,
    redact_text_urls,
    tail_label,
    tail_value,
)
from .style import card
from .theme import Theme
from .widgets import (
    Column,
    FigureTile,
    RowsModel,
    heading_label,
    hint_label,
    table_view,
    text_browser,
)

SEVERITY_ORDER = tuple(IssueSeverity)  # worst first
SEVERITY_TEXT = {
    IssueSeverity.CRITICAL: "✖ Critical",
    IssueSeverity.HIGH: "▲ High",
    IssueSeverity.MEDIUM: "◆ Medium",
    IssueSeverity.LOW: "● Low",
}
SERIOUS = frozenset({IssueSeverity.CRITICAL, IssueSeverity.HIGH})
STATUS_OF = {
    IssueSeverity.CRITICAL: "critical",
    IssueSeverity.HIGH: "warning",
    IssueSeverity.MEDIUM: "warning",
    IssueSeverity.LOW: "ok",
}
HEALTH_TEXT = {
    DomainHealth.CRITICAL: "✖ Critical",
    DomainHealth.DEGRADED: "▲ Degraded",
    DomainHealth.HEALTHY: "✓ Healthy",
}
HEALTH_RANK = {health: rank for rank, health in enumerate(DomainHealth)}
BOTTLENECK_TEXT = {"wait": "waiting for first byte", "network": "network", "client": "browser"}


def verdict(report: HarAnalysisReport) -> tuple[str, str]:
    """The state of the capture in words, and as ``ok``, ``warning`` or ``critical``."""
    if not report.total_requests:
        return "No requests to analyze", "ok"
    findings = [finding for finding in report.key_findings if not finding.frontend]
    worst = report.headline_severity
    if not worst:
        if report.unavailable_duration_count or report.load_notes.skipped_entry_count:
            return "Insufficient evidence", "warning"
        return "✓ No problems found", "ok"
    count = len(findings)
    incident_count = len(report.incidents)
    if count == 0 and incident_count:
        noun = "incident" if incident_count == 1 else "incidents"
        return f"{SEVERITY_TEXT[worst]}: {incident_count} {noun}", STATUS_OF[worst]
    noun = "finding" if count == 1 else "findings"
    if incident_count and all(
        SEVERITY_ORDER.index(f.severity) > SEVERITY_ORDER.index(worst) for f in findings
    ):
        inc_noun = "incident" if incident_count == 1 else "incidents"
        return (
            f"{SEVERITY_TEXT[worst]}: {count} {noun}, {incident_count} {inc_noun}",
            STATUS_OF[worst],
        )
    return f"{SEVERITY_TEXT[worst]}: {count} {noun}", STATUS_OF[worst]


def findings_html(report: HarAnalysisReport, theme: Theme, *, show_query: bool = False) -> str:
    """Findings in the report's own order, then page loads and general page advice."""

    def finding(item: KeyFinding) -> str:
        color = theme.critical if item.severity in SERIOUS else theme.text
        return (
            f'<p><b><span style="color:{color}">{SEVERITY_TEXT[item.severity]}</span></b> '
            f"{escape(item.summary)}<br>"
            f'<span style="color:{theme.muted_text}">{escape(item.guidance)}</span></p>'
        )

    backend = [finding(item) for item in report.key_findings if not item.frontend]
    advice = [finding(item) for item in report.key_findings if item.frontend]
    parts = ["<h3>Findings</h3>", *(backend or ["<p>Nothing stands out in this capture.</p>"])]
    if report.elapsed:
        parts += _elapsed_html(report.elapsed, theme)
    for name, detail, duration in report.investigations:
        parts.append(f"<p>{escape(name)} · {escape(detail)} · {escape(duration)}</p>")
    if evidence := OutputFormatter.evidence_lines(report):
        parts.append("<h3>Coverage and activity</h3>")
        parts.extend(f"<p>{escape(line)}</p>" for line in evidence)
    if report.pages:
        parts += ["<h3>Page loads</h3>", _pages_html(report.pages, theme, show_query=show_query)]
    if advice:
        parts += ["<h3>Front-end advice</h3>", *advice]
    return "".join(parts)


def _elapsed_html(elapsed: ElapsedBreakdown, theme: Theme) -> list[str]:
    shown = [item for item in elapsed.endpoints if item.alone_ms > 0][:ELAPSED_TABLE_MAX_ROWS]
    if not shown:
        return []
    rows = "".join(
        f'<tr><td align="right" style="padding-right:12px">'
        f"{escape(format_duration_ms(item.alone_ms))}</td>"
        f"<td>{escape(f'{item.method} {item.domain}{item.endpoint}')}"
        + (
            f' <span style="color:{theme.critical}">{item.failure_count:,} failed</span>'
            if item.failure_count
            else ""
        )
        + "</td></tr>"
        for item in shown
    )
    return [
        "<h3>Where the time went</h3>",
        f'<p style="color:{theme.muted_text}">Requests were in progress for '
        f"{escape(format_duration_ms(elapsed.in_flight_ms))} of "
        f"{escape(format_duration_ms(elapsed.capture_ms))}. "
        "Time when only this endpoint was in progress:</p>",
        f'<table cellspacing="0" cellpadding="2">{rows}</table>',
    ]


def _pages_html(pages: list[PageSummary], theme: Theme, *, show_query: bool = False) -> str:
    rows = "".join(
        f"<p>{escape(redact_text_urls(page.title or page.page_id, show_query=show_query))}<br>"
        f'<span style="color:{theme.muted_text}">'
        f"content ready {escape(format_duration_ms(page.dom_content_loaded_ms))}, "
        f"loaded {escape(format_duration_ms(page.load_ms))}, "
        f"{page.request_count:,} requests, {page.failed_count:,} failed</span></p>"
        for page in pages
    )
    return rows


class SummaryPage(QWidget):
    """Headline figures, findings, and tables that lead to the requests behind them."""

    incident_chosen = Signal(object)  # Incident
    host_chosen = Signal(object)  # host name

    def __init__(self) -> None:
        """Create an empty page."""
        super().__init__()
        self.requests = FigureTile("Requests")
        self.failed = FigureTile("Failed")
        self.typical = FigureTile("Typical response")
        self.tail = FigureTile("Slow responses")
        self.transferred = FigureTile("Transferred")
        self.duration = FigureTile("Capture length")
        self.findings = text_browser()
        self.incident_model: RowsModel[Incident] = RowsModel(_incident_columns())
        self.incidents: QTableView = table_view(self.incident_model)
        self.incident_title = heading_label("")
        self.host_model: RowsModel[DomainAnalysis] = RowsModel(_host_columns())
        self.hosts: QTableView = table_view(self.host_model)
        self.incidents.activated.connect(self._incident_activated)
        self.hosts.activated.connect(self._host_activated)
        for table in (self.incidents, self.hosts):
            table.horizontalHeader().setStretchLastSection(True)
        self._build_layout()

    def _build_layout(self) -> None:
        tiles = QHBoxLayout()
        tiles.setSpacing(12)
        for tile in (
            *(self.requests, self.failed, self.typical),
            *(self.tail, self.transferred, self.duration),
        ):
            tiles.addWidget(tile, 1)
        findings, findings_layout = card(margin=8)
        findings_layout.addWidget(self.findings)
        tables, tables_layout = card(margin=12)
        tables_layout.addWidget(self.incident_title)
        tables_layout.addWidget(self.incidents, 1)
        tables_layout.addWidget(heading_label("Hosts"))
        tables_layout.addWidget(self.hosts, 1)
        tables_layout.addWidget(hint_label("Double-click a row to see its requests."))
        body = QSplitter(Qt.Orientation.Horizontal)
        body.setHandleWidth(12)
        body.addWidget(findings)
        body.addWidget(tables)
        body.setSizes([560, 720])
        layout = QVBoxLayout(self)
        layout.setContentsMargins(0, 0, 0, 0)
        layout.setSpacing(12)
        layout.addLayout(tiles)
        layout.addWidget(body, 1)

    def show_report(
        self, report: HarAnalysisReport, theme: Theme, *, show_query: bool = False
    ) -> None:
        """Show ``report``."""
        self._show_figures(report, theme)
        self.findings.setHtml(findings_html(report, theme, show_query=show_query))
        failures = sum(incident.failure_count for incident in report.incidents)
        self.incident_title.setText(f"Failed requests, grouped by endpoint ({failures:,})")
        self.incident_model.set_rows(report.incidents)
        self.host_model.set_rows(report.domains)
        self.incidents.resizeColumnsToContents()
        self.hosts.resizeColumnsToContents()

    def _show_figures(self, report: HarAnalysisReport, theme: Theme) -> None:
        total = report.total_requests
        streams = len(report.long_lived_connections)
        self.requests.show_figure(
            f"{total:,}",
            f"to {len(report.domains):,} hosts"
            + (f", plus {streams:,} long-lived" if streams else ""),
        )
        failed = sum(domain.failed_requests for domain in report.domains)
        aborted = report.aborted_request_count
        remark = f"{failed / total * 100:.1f}% of requests" if total else ""
        if aborted:
            remark += f", {aborted:,} cancelled"
        self.failed.show_figure(f"{failed:,}", remark, color=theme.critical if failed else "")
        timings = report.overall_timings
        measured = f"of {timings.count:,} measured" if timings.count else "nothing measured"
        self.typical.show_figure(format_duration_ms(known_ms(timings.p50)), f"median {measured}")
        self.tail.show_figure(
            format_duration_ms(tail_value(timings) if timings.count else -1.0),
            f"{tail_label(timings)}, longest {format_duration_ms(known_ms(timings.max))}",
        )
        unknown = report.transfer_unknown_count
        body_only = report.transfer_body_only_count
        transfer_remark = (
            f"{unknown:,} of unknown size"
            if unknown
            else f"{body_only:,} body bytes only"
            if body_only
            else "headers and bodies received"
        )
        self.transferred.show_figure(
            format_bytes(report.total_bytes_transferred),
            transfer_remark,
        )
        if report.capture_start and report.capture_end:
            length = (report.capture_end - report.capture_start).total_seconds() * 1000
            started = report.capture_start.isoformat(sep=" ", timespec="seconds")
            self.duration.show_figure(format_duration_ms(length), f"from {started}")
        else:
            self.duration.show_figure("-")

    @Slot(QModelIndex)
    def _incident_activated(self, index: QModelIndex) -> None:
        self.incident_chosen.emit(self.incident_model.rows[index.row()])

    @Slot(QModelIndex)
    def _host_activated(self, index: QModelIndex) -> None:
        self.host_chosen.emit(self.host_model.rows[index.row()].domain)


def _incident_columns() -> list[Column[Incident]]:
    return [
        Column(
            "Severity",
            lambda i: SEVERITY_TEXT[i.severity],
            lambda i: SEVERITY_ORDER.index(i.severity),
            is_number=False,
        ),
        Column(
            "Failed",
            lambda i: f"{i.failure_count:,} of {i.endpoint_request_count:,}",
            lambda i: i.failure_count,
        ),
        Column(
            "Result",
            lambda i: i.signature.replace("_", " "),
            lambda i: i.signature,
            is_number=False,
        ),
        Column(
            "Request",
            lambda i: f"{i.method} {i.domain}{i.endpoint}",
            lambda i: f"{i.domain}{i.endpoint}",
            is_number=False,
        ),
    ]


def _host_columns() -> list[Column[DomainAnalysis]]:
    def tail(host: DomainAnalysis) -> float:
        return tail_value(host.timing_stats) if host.timing_stats.count else -1.0

    return [
        Column("Host", lambda h: h.domain, lambda h: h.domain, is_number=False),
        Column(
            "Health",
            lambda h: HEALTH_TEXT[h.health],
            lambda h: HEALTH_RANK[h.health],
            is_number=False,
        ),
        Column("Requests", lambda h: f"{h.total_requests:,}", lambda h: h.total_requests),
        Column("Failed", lambda h: f"{h.failed_requests:,}", lambda h: h.failed_requests),
        Column(
            "Median",
            lambda h: format_duration_ms(known_ms(h.timing_stats.p50)),
            lambda h: h.timing_stats.p50,
        ),
        Column(
            "Tail",
            lambda h: format_duration_ms(tail(h)),
            lambda h: tail(h) if h.timing_stats.count else None,
        ),
        Column(
            "Most time in",
            lambda h: BOTTLENECK_TEXT.get(h.dominant_bottleneck, "-"),
            lambda h: h.dominant_bottleneck,
            is_number=False,
        ),
    ]
