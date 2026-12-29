"""What changed between two captures of the same thing, endpoint by endpoint."""

from __future__ import annotations

import json
from collections import Counter
from dataclasses import dataclass
from enum import StrEnum
from http import HTTPStatus
from urllib.parse import urlsplit

from pydantic import BaseModel, Field

from ._version import __version__
from .formatter import OutputFormatter
from .formatting import format_bytes, format_duration_ms
from .models import (
    MIN_SAMPLES_FOR_P99,
    MIN_SAMPLES_FOR_TAIL_PERCENTILES,
    EndpointStats,
    HarAnalysisReport,
    known_ms,
)
from .presentation import ColumnSpec, MetricTile, TableBlock, TableRow, Tone

__all__ = [
    "FEW_SAMPLES",
    "MIN_CHANGE_MS",
    "MIN_CHANGE_RATIO",
    "SHOWN_ENDPOINTS",
    "CaptureComparison",
    "ChangeKind",
    "ComparisonView",
    "EndpointChange",
    "FigureChange",
    "build_comparison_view",
    "compare_reports",
    "comparison_json",
    "comparison_markdown",
    "comparison_sections",
    "format_difference",
    "format_figure",
    "format_wait",
]

# A difference must be both noticeable and large for the endpoint to count as a change.
MIN_CHANGE_MS = 100.0
MIN_CHANGE_RATIO = 0.25
FEW_SAMPLES = 5
SHOWN_ENDPOINTS = 40


class ChangeKind(StrEnum):
    """What happened to an endpoint: failures and changes first, then what stayed as it was."""

    NEWLY_FAILING = "newly failing"
    SLOWER = "slower"
    FIXED = "fixed"
    LOCAL = "served locally"
    REDIRECT = "redirected"
    UNVERIFIED = "recovery unverified"
    FASTER = "faster"
    STILL_FAILING = "still failing"
    ONLY_AFTER = "only after"
    ONLY_BEFORE = "only before"
    UNCHANGED = "no clear change"


class FigureChange(BaseModel):
    """One headline figure in both captures; None when it was not measured."""

    name: str
    unit: str  # "count", "ms" or "bytes"
    before: float | None
    after: float | None

    @property
    def difference(self) -> float | None:
        """After minus before."""
        if self.before is None or self.after is None:
            return None
        return self.after - self.before


class EndpointChange(BaseModel):
    """One endpoint in both captures. Waits are medians of the successful network 2xx responses."""

    kind: ChangeKind
    method: str
    url_pattern: str
    before_count: int
    after_count: int
    before_failures: int
    after_failures: int
    before_wait_ms: float | None
    after_wait_ms: float | None
    before_samples: int = 0
    after_samples: int = 0
    is_few_samples: bool  # a change seen in so few requests can be chance
    show_scheme: bool = False

    @property
    def request(self) -> str:
        """Method, host and path template (with scheme when two schemes share host+path)."""
        parts = urlsplit(self.url_pattern)
        host = parts.hostname or ""
        if ":" in host and not host.startswith("["):
            host = f"[{host}]"
        try:
            port = parts.port
        except ValueError:
            port = None
        netloc = f"{host}:{port}" if (host and port is not None) else (host or parts.netloc)
        prefix = f"{parts.scheme}://" if self.show_scheme and parts.scheme else ""
        return f"{self.method} {prefix}{netloc}{parts.path}"

    @property
    def wait_difference_ms(self) -> float | None:
        """After minus before."""
        if self.before_wait_ms is None or self.after_wait_ms is None:
            return None
        return self.after_wait_ms - self.before_wait_ms


class CaptureComparison(BaseModel):
    """Two captures side by side."""

    before_name: str
    after_name: str
    figures: list[FigureChange]
    endpoints: list[EndpointChange]
    notes: list[str] = Field(default_factory=list)

    @property
    def title(self) -> str:
        """Which captures are compared."""
        return f"HAR comparison: {self.before_name} → {self.after_name}"

    @property
    def headline(self) -> str:
        """The outcome in one line."""
        return f"Endpoints: {self.summary or 'none'}"

    @property
    def summary(self) -> str:
        """How many endpoints changed in which way."""
        counts = Counter(change.kind for change in self.endpoints)
        return ", ".join(f"{counts[kind]} {kind}" for kind in ChangeKind if counts[kind])


@dataclass(frozen=True, slots=True)
class ComparisonView:
    """Single canonical view model for comparing two captures across CLI, Markdown, and GUI."""

    title: str
    headline: str
    tiles: tuple[MetricTile, ...]
    sections: tuple[TableBlock, ...]
    notes: tuple[str, ...]


def _figures(before: HarAnalysisReport, after: HarAnalysisReport) -> list[FigureChange]:
    def failed(report: HarAnalysisReport) -> float:
        return float(sum(incident.failure_count for incident in report.incidents))

    def percentile(report: HarAnalysisReport, minimum: int) -> float | None:
        stats = report.overall_timings
        if stats.count < minimum:
            return None
        return stats.p95 if minimum == MIN_SAMPLES_FOR_TAIL_PERCENTILES else stats.p99

    def in_flight(report: HarAnalysisReport) -> float | None:
        return report.elapsed.in_flight_ms if report.elapsed else None

    def change(name: str, unit: str, first: float | None, second: float | None) -> FigureChange:
        return FigureChange(name=name, unit=unit, before=first, after=second)

    return [
        change("Requests", "count", before.total_requests, after.total_requests),
        change("Failed", "count", failed(before), failed(after)),
        change("Typical response", "ms", before.overall_timings.p50, after.overall_timings.p50),
        change("Maximum response", "ms", before.overall_timings.max, after.overall_timings.max),
        change(
            "p95 response",
            "ms",
            percentile(before, MIN_SAMPLES_FOR_TAIL_PERCENTILES),
            percentile(after, MIN_SAMPLES_FOR_TAIL_PERCENTILES),
        ),
        change(
            "p99 response",
            "ms",
            percentile(before, MIN_SAMPLES_FOR_P99),
            percentile(after, MIN_SAMPLES_FOR_P99),
        ),
        change(
            "Measured responses", "count", before.overall_timings.count, after.overall_timings.count
        ),
        change(
            "Transferred", "bytes", before.total_bytes_transferred, after.total_bytes_transferred
        ),
        change("Requests in progress", "ms", in_flight(before), in_flight(after)),
    ]


def _non_network_success_kind(after: EndpointStats) -> ChangeKind:
    if after.local_count == after.count:
        return ChangeKind.LOCAL
    if after.status_codes and all(
        HTTPStatus.MULTIPLE_CHOICES <= status < HTTPStatus.BAD_REQUEST
        and status != HTTPStatus.NOT_MODIFIED
        for status in after.status_codes
    ):
        return ChangeKind.REDIRECT
    return ChangeKind.UNVERIFIED


def _recovery(before: EndpointStats, after: EndpointStats) -> ChangeKind:
    if before.failed_urls and before.failed_urls <= after.successful_urls:
        return ChangeKind.FIXED
    return _non_network_success_kind(after)


def _kind(  # noqa: PLR0911 - ordered state classification
    before: EndpointStats | None, after: EndpointStats | None, difference_ms: float | None
) -> ChangeKind:
    if after is None:
        return ChangeKind.ONLY_BEFORE
    if after.failure_count:
        failed_before = before is not None and before.failure_count
        return ChangeKind.STILL_FAILING if failed_before else ChangeKind.NEWLY_FAILING
    if before is None:
        return ChangeKind.ONLY_AFTER
    if before.failure_count:
        return _recovery(before, after)
    if before.network_success_count > 0 and after.network_success_count == 0:
        non_network = _non_network_success_kind(after)
        if non_network in (ChangeKind.LOCAL, ChangeKind.REDIRECT):
            return non_network
    base = known_ms(before.successful_wait_timings.p50)
    if difference_ms is None or abs(difference_ms) < max(MIN_CHANGE_MS, base * MIN_CHANGE_RATIO):
        return ChangeKind.UNCHANGED
    return ChangeKind.SLOWER if difference_ms > 0 else ChangeKind.FASTER


def compare_reports(
    before: HarAnalysisReport, after: HarAnalysisReport, before_name: str, after_name: str
) -> CaptureComparison:
    """Compare two reports; both must come from the same path and expected-response rules."""
    if (
        before.settings.expected_rules != after.settings.expected_rules
        or before.settings.path_rules != after.settings.path_rules
    ):
        raise ValueError(
            "Both reports must be analyzed with the same expected_rules and path_rules"
        )
    before_endpoints = {(e.method, e.url_pattern): e for e in before.endpoints}
    after_endpoints = {(e.method, e.url_pattern): e for e in after.endpoints}
    all_keys = {**before_endpoints, **after_endpoints}
    schemes_by_target: dict[tuple[str, str, str], set[str]] = {}
    for method, url_pattern in all_keys:
        parts = urlsplit(url_pattern)
        schemes_by_target.setdefault((method, parts.netloc, parts.path), set()).add(parts.scheme)
    changes: list[EndpointChange] = []
    for method, url_pattern in all_keys:
        first = before_endpoints.get((method, url_pattern))
        second = after_endpoints.get((method, url_pattern))
        parts = urlsplit(url_pattern)
        waits = (
            first.successful_wait_timings.p50 if first else None,
            second.successful_wait_timings.p50 if second else None,
        )
        difference = None if waits[0] is None or waits[1] is None else waits[1] - waits[0]
        counts = (first.count if first else 0, second.count if second else 0)
        samples = (
            first.successful_wait_timings.count if first else 0,
            second.successful_wait_timings.count if second else 0,
        )
        changes.append(
            EndpointChange(
                kind=_kind(first, second, difference),
                method=method,
                url_pattern=url_pattern,
                before_count=counts[0],
                after_count=counts[1],
                before_failures=first.failure_count if first else 0,
                after_failures=second.failure_count if second else 0,
                before_wait_ms=waits[0],
                after_wait_ms=waits[1],
                before_samples=samples[0],
                after_samples=samples[1],
                is_few_samples=min(samples) < FEW_SAMPLES,
                show_scheme=len(schemes_by_target[(method, parts.netloc, parts.path)]) > 1,
            )
        )
    order = {kind: rank for rank, kind in enumerate(ChangeKind)}
    changes.sort(
        key=lambda c: (
            order[c.kind],
            -(c.after_failures or c.before_failures),
            -abs(c.wait_difference_ms or 0.0),
            c.request,
        )
    )
    notes = [
        "Fixed requires network 2xx for every previously failed URL and no failures. "
        "Verify the same operation and workload. p95 requires 20 measurements and p99 needs 100.",
        "Two captures differ by chance too. Trust a change more when it has several samples or "
        "comes back in another pair of captures.",
    ]
    if any(r.transfer_unknown_count or r.transfer_body_only_count for r in (before, after)):
        notes.append("Byte differences can reflect incomplete transfer evidence.")
    if before.unavailable_duration_count or after.unavailable_duration_count:
        notes.append("Requests in progress covers known intervals only.")
    hosts = [{urlsplit(e.url_pattern).netloc for e in r.endpoints} for r in (before, after)]
    if hosts[0] and hosts[1] and not hosts[0] & hosts[1]:
        notes.insert(
            0, "The captures have no host in common, so no endpoint could be compared with itself."
        )
    return CaptureComparison(
        before_name=before_name,
        after_name=after_name,
        figures=_figures(before, after),
        endpoints=changes,
        notes=notes,
    )


def format_figure(value: float | None, unit: str) -> str:
    """A figure in the report's own style."""
    if value is None:
        return "-"
    if unit == "ms":
        return format_duration_ms(value)
    return format_bytes(int(value)) if unit == "bytes" else f"{value:,.0f}"


def format_difference(value: float | None, unit: str) -> str:
    """A difference with its sign."""
    if value is None:
        return "-"
    if value == 0:
        return "same"
    return f"{'+' if value > 0 else '-'}{format_figure(abs(value), unit)}"


def format_wait(value: float | None) -> str:
    """A median wait, or a dash when none was measured."""
    return format_figure(value, "ms")


_CHANGE_TONE: dict[ChangeKind, Tone] = {
    ChangeKind.NEWLY_FAILING: "critical",
    ChangeKind.STILL_FAILING: "critical",
    ChangeKind.SLOWER: "warning",
    ChangeKind.FIXED: "ok",
    ChangeKind.FASTER: "ok",
}


def comparison_sections(comparison: CaptureComparison) -> list[TableBlock]:
    """Headline figures and changed endpoints, for terminal, Markdown, and GUI."""
    changed = [c for c in comparison.endpoints if c.kind != ChangeKind.UNCHANGED]
    extra_footnotes = (
        (f"{len(changed) - SHOWN_ENDPOINTS} more changed endpoint(s) not shown; --json has all",)
        if len(changed) > SHOWN_ENDPOINTS
        else ()
    )
    sections = [
        TableBlock(
            id="comparison_figures",
            title="Headline figures",
            tier="triage",
            note=" ".join(comparison.notes),
            columns=(
                ColumnSpec("Figure", "left"),
                ColumnSpec("Before", "right"),
                ColumnSpec("After", "right"),
                ColumnSpec("Difference", "right"),
            ),
            rows=tuple(
                TableRow(
                    cells=(
                        figure.name,
                        format_figure(figure.before, figure.unit),
                        format_figure(figure.after, figure.unit),
                        format_difference(figure.difference, figure.unit),
                    )
                )
                for figure in comparison.figures
            ),
        )
    ]
    if changed:
        sections.append(
            TableBlock(
                id="comparison_endpoints",
                title="Changed endpoints",
                tier="triage",
                note=(
                    "Wait = median time to first byte of successful network 2xx responses. "
                    f"Slower and faster mean at least {MIN_CHANGE_MS:.0f} ms and "
                    f"{MIN_CHANGE_RATIO:.0%}. * = fewer than {FEW_SAMPLES} measured waits "
                    "on one side."
                ),
                columns=(
                    ColumnSpec("Change", "left"),
                    ColumnSpec("Request", "left"),
                    ColumnSpec("Failed", "right"),
                    ColumnSpec("Wait before", "right"),
                    ColumnSpec("Wait after", "right"),
                    ColumnSpec("Difference", "right"),
                ),
                rows=tuple(
                    TableRow(
                        cells=(
                            f"{change.kind}{' *' if change.is_few_samples else ''}",
                            change.request,
                            f"{change.before_failures} of {change.before_count} → "
                            f"{change.after_failures} of {change.after_count}",
                            f"{format_wait(change.before_wait_ms)} (n={change.before_samples})",
                            f"{format_wait(change.after_wait_ms)} (n={change.after_samples})",
                            format_difference(change.wait_difference_ms, "ms"),
                        ),
                        tone=_CHANGE_TONE.get(change.kind, "neutral"),
                    )
                    for change in changed[:SHOWN_ENDPOINTS]
                ),
                footnotes=extra_footnotes,
            )
        )
    return sections


def build_comparison_view(comparison: CaptureComparison) -> ComparisonView:
    """Build the canonical ``ComparisonView`` shared by CLI, Markdown, and GUI."""
    tiles = tuple(
        MetricTile(
            key=figure.name.lower().replace(" ", "_"),
            label=figure.name,
            value=(
                f"{format_figure(figure.before, figure.unit)} → "
                f"{format_figure(figure.after, figure.unit)}"
            ),
            detail=format_difference(figure.difference, figure.unit),
            tone=(
                "critical"
                if figure.name == "Failed" and (figure.difference or 0) > 0
                else "ok"
                if figure.name == "Failed" and (figure.difference or 0) < 0
                else "neutral"
            ),
        )
        for figure in comparison.figures
    )
    return ComparisonView(
        title=comparison.title,
        headline=comparison.headline,
        tiles=tiles,
        sections=tuple(comparison_sections(comparison)),
        notes=tuple(comparison.notes),
    )


def comparison_json(comparison: CaptureComparison) -> str:
    """The whole comparison as JSON."""
    payload = {
        "schema_version": 1,
        "tool": "har-analyze",
        "tool_version": __version__,
        "comparison": comparison.model_dump(mode="json"),
    }
    return json.dumps(payload, indent=2, ensure_ascii=False, sort_keys=True) + "\n"


def comparison_markdown(comparison: CaptureComparison) -> str:
    """The comparison as a Markdown document."""
    view = build_comparison_view(comparison)
    return OutputFormatter().markdown_sections(view.title, view.headline, view.sections)
