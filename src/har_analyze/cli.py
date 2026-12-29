#!/usr/bin/env python3
"""HAR Analyze CLI.

Analyze HAR files with deterministic performance insights.
"""

from __future__ import annotations

import logging
from collections.abc import Callable, Generator
from contextlib import contextmanager
from datetime import UTC, datetime, tzinfo
from pathlib import Path
from zoneinfo import ZoneInfo, ZoneInfoNotFoundError

import typer

from ._version import __version__
from .analyzer import HarAnalyzer
from .evidence import (
    FORM_URLENCODED,
    HEADER_SIZE_STATUSES,
    HTTP_STATUS_PAYLOAD_TOO_LARGE,
    INFORMATIONAL_ERROR_CATEGORIES,
    INFORMATIONAL_LABELS,
    NETWORK_ERROR_HINTS,
    PRE_SEND_ERROR_CATEGORIES,
    REQUEST_HEADER_BLOCK_LIMIT_BYTES,
    REQUEST_HEADER_FIELD_LIMIT_BYTES,
    REQUEST_HEADER_LIMIT_NOTE,
    REQUEST_HEADER_NEAR_LIMIT_BYTES,
    TOMCAT_MAX_POST_SIZE_BYTES,
    ErrorFingerprint,
    RequestHeaderSize,
    classify_network_error,
    content_encoding,
    correlation_headers,
    decoded_body_bytes,
    entry_end_time,
    error_fingerprint,
    has_cookie_headers,
    is_browser_cache_hit,
    is_real_network_error,
    is_served_locally,
    is_service_worker_response,
    long_lived_kind,
    parse_server_timings,
    request_active_ms,
    request_header_size,
    request_sent_time,
    response_body_text,
    response_content_type,
    response_header,
    response_headers_time,
)
from .formatter import (
    BRIEF_MAX_BYTES,
    BRIEF_PATH_MAX_CHARS,
    CONNECTION_REUSE_UNAVAILABLE_MSG,
    DOMAIN_TABLE_MAX_ROWS,
    ELAPSED_TABLE_MAX_ROWS,
    INCIDENT_TABLE_MAX_ROWS,
    ISSUE_GROUP_ENTRY_LIMIT,
    ISSUE_GROUP_VALUE_LIMIT,
    ISSUES_BY_DOMAIN_MAX_DOMAINS,
    ISSUES_BY_DOMAIN_MAX_ISSUES,
    JSON_SCHEMA_VERSION,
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
    TERMINAL_SHORT_CELL_CHARS,
    TIME_GAP_TABLE_MAX_ROWS,
    OutputFormatter,
    ReportSection,
    build_events,
    console,
    describe_thresholds,
    format_percentiles,
    format_tail,
    generate_brief_report,
    generate_json_report,
    status_class_counts,
    write_events,
)
from .formatting import (
    REDACTED,
    ExpectedRule,
    PathTemplateRule,
    format_bytes,
    format_duration_ms,
    md_cell,
    md_code,
    md_table,
    normalize_http_version,
    percentile_sorted,
    redact_full_url,
    redact_text_urls,
    redact_url,
    site_of,
    strip_url_credentials,
    template_path,
    write_text_atomic,
)
from .loader import (
    CREATOR_SCAN_BYTES,
    load_har,
    load_har_file,
)
from .models import (
    CHROME_DEVTOOLS_PRODUCER,
    DEFAULT_EXPECTED_RULES,
    ERROR_BODY_MAX_CHARS,
    HTTP_STATUS_BAD_GATEWAY,
    HTTP_STATUS_BAD_REQUEST,
    HTTP_STATUS_GATEWAY_TIMEOUT,
    HTTP_STATUS_MAX,
    HTTP_STATUS_MIN,
    HTTP_STATUS_MULTIPLE_CHOICES,
    HTTP_STATUS_NOT_MODIFIED,
    HTTP_STATUS_OK,
    HTTP_STATUS_SWITCHING_PROTOCOLS,
    LONG_LIVED_RESOURCE_TYPES,
    MIN_SAMPLES_FOR_P99,
    MIN_SAMPLES_FOR_TAIL_PERCENTILES,
    NETWORK_URL_SCHEMES,
    OUTAGE_MIN_FAILURES,
    PHASE_DISPLAY_NAMES,
    PROBLEM_OUTCOMES,
    SKIPPED_ENTRY_REASON_LIMIT,
    WAIT_PROFILES,
    WEBSOCKET_MESSAGES_FIELD,
    AnalyzerSettings,
    BackendNodeStats,
    CacheAnalysis,
    CompressionAnalysis,
    ConfigFact,
    ConnectionReuseStats,
    DependencyPath,
    DetectedIssue,
    DomainAnalysis,
    DomainHealth,
    ElapsedBreakdown,
    EndpointElapsed,
    EndpointStats,
    ErrorBurst,
    ErrorOrigin,
    Har,
    HarAnalysisReport,
    HarCache,
    HarContent,
    HarCreator,
    HarEntry,
    HarFormatError,
    HarHeader,
    HarLoadNotes,
    HarLog,
    HarPage,
    HarPageTimings,
    HarPostData,
    HarRequest,
    HarResponse,
    HarTimings,
    HostClockOffset,
    HostConnectionStats,
    Incident,
    IssueSeverity,
    IssueType,
    KeyFinding,
    LargeRequestBody,
    LatencyPopulation,
    LenientHarModel,
    LongLivedConnection,
    PageSummary,
    PhaseBreakdown,
    RequestOutcome,
    RequestRateStats,
    RequestSummary,
    RetryChain,
    ServiceFailureStats,
    SessionEvent,
    StallEvent,
    TimeGap,
    TimelineBucket,
    TimeoutCluster,
    TimingStatistics,
    TransferEvidence,
    describe_fact,
    known_ms,
    load_config_facts,
    tail_label,
    tail_value,
    timeout_fact_applies_to_response_wait,
    timeout_fact_seconds,
)
from .presentation import (
    CaptureVerdict,
    ColumnSpec,
    FindingItem,
    KeyValueGroup,
    MetricTile,
    PhaseShare,
    ReportView,
    TableBlock,
    TableRow,
    TimeAnnotation,
    TimelineSlot,
    build_report_view,
)
from .records import (
    ConcurrencyPoint,
    HostPhases,
    Phase,
    RequestFilter,
    RequestRecord,
    TimeBucket,
    build_request_records,
    concurrency_series,
    format_log_search,
)

logger = logging.getLogger(__name__)

__all__ = [
    "BRIEF_MAX_BYTES",
    "BRIEF_PATH_MAX_CHARS",
    "CHROME_DEVTOOLS_PRODUCER",
    "CONNECTION_REUSE_UNAVAILABLE_MSG",
    "CREATOR_SCAN_BYTES",
    "DEFAULT_EXPECTED_RULES",
    "DOMAIN_TABLE_MAX_ROWS",
    "ELAPSED_TABLE_MAX_ROWS",
    "ERROR_BODY_MAX_CHARS",
    "EXIT_INPUT_UNUSABLE",
    "EXIT_INTERNAL_ERROR",
    "EXIT_INTERRUPTED",
    "EXIT_OK",
    "EXIT_OUTPUT_FAILED",
    "EXIT_USAGE",
    "FORM_URLENCODED",
    "HEADER_SIZE_STATUSES",
    "HTTP_STATUS_BAD_GATEWAY",
    "HTTP_STATUS_BAD_REQUEST",
    "HTTP_STATUS_GATEWAY_TIMEOUT",
    "HTTP_STATUS_MAX",
    "HTTP_STATUS_MIN",
    "HTTP_STATUS_MULTIPLE_CHOICES",
    "HTTP_STATUS_NOT_MODIFIED",
    "HTTP_STATUS_OK",
    "HTTP_STATUS_PAYLOAD_TOO_LARGE",
    "HTTP_STATUS_SWITCHING_PROTOCOLS",
    "INCIDENT_TABLE_MAX_ROWS",
    "INFORMATIONAL_ERROR_CATEGORIES",
    "INFORMATIONAL_LABELS",
    "ISSUES_BY_DOMAIN_MAX_DOMAINS",
    "ISSUES_BY_DOMAIN_MAX_ISSUES",
    "ISSUE_GROUP_ENTRY_LIMIT",
    "ISSUE_GROUP_VALUE_LIMIT",
    "JSON_SCHEMA_VERSION",
    "LARGE_REQUEST_BODY_TABLE_MAX_ROWS",
    "LONG_LIVED_RESOURCE_TYPES",
    "MARKDOWN_MAX_ISSUES_PER_SEVERITY",
    "MARKDOWN_TOP_ENDPOINTS",
    "MIN_SAMPLES_FOR_P99",
    "MIN_SAMPLES_FOR_TAIL_PERCENTILES",
    "NETWORK_ERROR_HINTS",
    "NETWORK_URL_SCHEMES",
    "OUTAGE_MIN_FAILURES",
    "OUTAGE_TABLE_MAX_ROWS",
    "PATH_TRUNCATE_LONG",
    "PATH_TRUNCATE_MEDIUM",
    "PHASE_DISPLAY_NAMES",
    "PRE_SEND_ERROR_CATEGORIES",
    "PROBLEM_OUTCOMES",
    "REDACTED",
    "REQUEST_HEADER_BLOCK_LIMIT_BYTES",
    "REQUEST_HEADER_FIELD_LIMIT_BYTES",
    "REQUEST_HEADER_LIMIT_NOTE",
    "REQUEST_HEADER_NEAR_LIMIT_BYTES",
    "SERVER_IPS_TABLE_MAX_ROWS",
    "SERVER_SOFTWARE_MAX_DOMAINS",
    "SERVICE_TABLE_MAX_ROWS",
    "SESSION_EVENT_TABLE_MAX_ROWS",
    "SKIPPED_ENTRY_REASON_LIMIT",
    "TERMINAL_SHORT_CELL_CHARS",
    "TIME_GAP_TABLE_MAX_ROWS",
    "TOMCAT_MAX_POST_SIZE_BYTES",
    "WAIT_PROFILES",
    "WEBSOCKET_MESSAGES_FIELD",
    "AnalyzerSettings",
    "BackendNodeStats",
    "CacheAnalysis",
    "CaptureVerdict",
    "ColumnSpec",
    "CompressionAnalysis",
    "ConcurrencyPoint",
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
    "ErrorFingerprint",
    "ErrorOrigin",
    "ExpectedRule",
    "FindingItem",
    "Har",
    "HarAnalysisReport",
    "HarAnalyzer",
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
    "HostPhases",
    "Incident",
    "IssueSeverity",
    "IssueType",
    "KeyFinding",
    "KeyValueGroup",
    "LargeRequestBody",
    "LatencyPopulation",
    "LenientHarModel",
    "LongLivedConnection",
    "MetricTile",
    "OutputFormatter",
    "PageSummary",
    "PathTemplateRule",
    "Phase",
    "PhaseBreakdown",
    "PhaseShare",
    "ReportSection",
    "ReportView",
    "RequestFilter",
    "RequestHeaderSize",
    "RequestOutcome",
    "RequestRateStats",
    "RequestRecord",
    "RequestSummary",
    "RetryChain",
    "ServiceFailureStats",
    "SessionEvent",
    "StallEvent",
    "TableBlock",
    "TableRow",
    "TimeAnnotation",
    "TimeBucket",
    "TimeGap",
    "TimelineBucket",
    "TimelineSlot",
    "TimeoutCluster",
    "TimingStatistics",
    "TransferEvidence",
    "__version__",
    "analyze",
    "app",
    "build_events",
    "build_report_view",
    "build_request_records",
    "callback",
    "classify_network_error",
    "compare",
    "concurrency_series",
    "console",
    "content_encoding",
    "correlation_headers",
    "decoded_body_bytes",
    "describe_fact",
    "describe_thresholds",
    "entry_end_time",
    "error_fingerprint",
    "format_bytes",
    "format_duration_ms",
    "format_log_search",
    "format_percentiles",
    "format_tail",
    "generate_brief_report",
    "generate_json_report",
    "has_cookie_headers",
    "is_browser_cache_hit",
    "is_real_network_error",
    "is_served_locally",
    "is_service_worker_response",
    "known_ms",
    "load_config_facts",
    "load_har",
    "load_har_file",
    "long_lived_kind",
    "main",
    "md_cell",
    "md_code",
    "md_table",
    "normalize_http_version",
    "parse_server_timings",
    "percentile_sorted",
    "redact_full_url",
    "redact_text_urls",
    "redact_url",
    "request_active_ms",
    "request_header_size",
    "request_sent_time",
    "response_body_text",
    "response_content_type",
    "response_header",
    "response_headers_time",
    "setup_logging",
    "site_of",
    "status_class_counts",
    "strip_url_credentials",
    "tail_label",
    "tail_value",
    "template_path",
    "timeout_fact_applies_to_response_wait",
    "timeout_fact_seconds",
    "write_events",
    "write_text_atomic",
]

app = typer.Typer(
    name="har-analyze",
    help="Analyze HAR files with deterministic performance insights",
    add_completion=False,
)


# Exit codes: each failure kind has its own code so scripts can tell them apart.
EXIT_OK = 0  # analysis completed (whatever the report found)
EXIT_INTERNAL_ERROR = 1  # a bug in har-analyze
EXIT_USAGE = 2  # invalid command-line arguments (reported by the CLI framework)
EXIT_INPUT_UNUSABLE = 3  # the input could not be read or is not a usable HAR
EXIT_OUTPUT_FAILED = 4  # a report or export could not be written
EXIT_INTERRUPTED = 130  # Ctrl+C


def _print_version(value: bool) -> None:
    if value:
        typer.echo(f"har-analyze {__version__}")
        raise typer.Exit(EXIT_OK)


@app.callback()
def callback(
    show_version: bool = typer.Option(
        False,
        "--version",
        callback=_print_version,
        is_eager=True,
        help="Show the version and exit.",
    ),
) -> None:
    """HAR file analyzer with deterministic performance insights."""


def setup_logging(verbose: bool) -> None:
    """Warnings only by default; ``--verbose`` adds progress messages."""
    level = logging.INFO if verbose else logging.WARNING
    logging.basicConfig(
        level=level,
        format="%(asctime)s - %(name)s - %(levelname)s - %(message)s",
        datefmt="%Y-%m-%d %H:%M:%S",
    )


def _resolve_timestamp_timezone(
    timezone_value: str | None,
    local_time: bool,
) -> tuple[tzinfo | None, str | None]:
    if local_time and timezone_value is not None:
        raise typer.BadParameter("--local-time cannot be used with --timezone")

    if local_time:
        local_tz = datetime.now().astimezone().tzinfo
        return local_tz or UTC, "local"

    if timezone_value is None:
        return None, None

    normalized = timezone_value.strip()
    lowered = normalized.lower()
    if lowered == "utc":
        return UTC, "UTC"
    if lowered == "local":
        local_tz = datetime.now().astimezone().tzinfo
        return local_tz or UTC, "local"

    try:
        return ZoneInfo(normalized), normalized
    except ZoneInfoNotFoundError as exc:
        raise typer.BadParameter(f"Unknown timezone: {normalized}") from exc


_DEFAULT_SETTINGS = AnalyzerSettings()


@app.command()
def analyze(  # noqa: PLR0913, PLR0917 - Typer requires one parameter per CLI option
    har_file: Path = typer.Argument(  # noqa: B008
        ..., help="HAR file to analyze (missing or unreadable files exit with code 3)"
    ),
    output: Path | None = typer.Option(  # noqa: B008
        None,
        "--output",
        "-o",
        help="Write the report as Markdown to this file instead of the terminal",
    ),
    timezone: str | None = typer.Option(
        None,
        "--timezone",
        "-t",
        help="Convert displayed timestamps to timezone (e.g. UTC, local, America/New_York)",
    ),
    local_time: bool = typer.Option(
        False,
        "--local-time",
        help="Convert displayed timestamps to your local timezone",
    ),
    brief: bool = typer.Option(
        False, "--brief", help="Compact Markdown summary (at most 5 KiB); no front-end advice"
    ),
    full: bool = typer.Option(
        False,
        "--full",
        help="Show all appendix and front-end sections in the terminal (default: JVM triage view)",
    ),
    show_query: bool = typer.Option(
        False, "--show-query", help="Print query strings and fragments unredacted"
    ),
    export_events: Path | None = typer.Option(  # noqa: B008
        None,
        "--export-events",
        help="Also write one JSON event per request to this file (JSON Lines)",
    ),
    json_output: Path | None = typer.Option(  # noqa: B008
        None,
        "--json",
        help="Also write the full report as JSON to this file (URLs redacted as in the report)",
    ),
    config_facts: Path | None = typer.Option(  # noqa: B008
        None,
        "--config-facts",
        exists=True,
        dir_okay=False,
        help="config_facts.json from `sas-casefile config` to name matching timeout settings",
    ),
    expect: list[str] | None = typer.Option(  # noqa: B008
        None,
        "--expect",
        help="Expected response rule STATUS:PATH_GLOB (repeatable), e.g. 401:/SASLogon/*",
    ),
    no_default_expect: bool = typer.Option(
        False,
        "--no-default-expect",
        help=f"Drop the default expected rules ({', '.join(DEFAULT_EXPECTED_RULES)})",
    ),
    path_rule: list[str] | None = typer.Option(  # noqa: B008
        None,
        "--path-rule",
        help="Template path segments fully matching REGEX as {NAME}: REGEX=NAME (repeatable)",
    ),
    profile: str = typer.Option(
        "compatibility", help="compatibility, interactive, enterprise, reporting or custom"
    ),
    wait_limits: str = typer.Option("", help="Custom wait thresholds in ms: WARNING,HIGH,CRITICAL"),
    endpoint_wait: list[str] | None = typer.Option(  # noqa: B008
        None, help="Override a path glob: /path*=WARNING,HIGH,CRITICAL (repeatable)"
    ),
    slow_ms: float | None = typer.Option(
        None,
        "--slow-ms",
        help="Slow endpoint: tail wait (TTFB) above this many ms (p95; max when n<20)",
    ),
    duration_exceeded_ms: float = typer.Option(
        _DEFAULT_SETTINGS.duration_exceeded_ms,
        "--duration-exceeded-ms",
        help="Flag individual requests longer than this many ms",
    ),
    gap_ms: float = typer.Option(
        _DEFAULT_SETTINGS.idle_gap_ms,
        "--gap-ms",
        help="Report idle periods longer than this many ms",
    ),
    blocking_ms: float = typer.Option(
        _DEFAULT_SETTINGS.blocking_ms,
        "--blocking-ms",
        help="Flag requests queued in the browser longer than this many ms",
    ),
    large_payload_bytes: int = typer.Option(
        _DEFAULT_SETTINGS.large_payload_bytes,
        "--large-payload-bytes",
        help="Flag responses whose decoded body exceeds this many bytes",
    ),
    large_request_body_bytes: int = typer.Option(
        _DEFAULT_SETTINGS.large_request_body_bytes,
        "--large-request-body-bytes",
        help="List request bodies larger than this many bytes",
    ),
    redirect_chain_min_hops: int = typer.Option(
        _DEFAULT_SETTINGS.redirect_chain_min_hops,
        "--redirect-chain-min-hops",
        min=1,
        help="Report redirect chains with at least this many hops",
    ),
    timeout_cluster_min: int = typer.Option(
        _DEFAULT_SETTINGS.timeout_cluster_min_requests,
        "--timeout-cluster-min",
        min=2,
        help="Minimum failed requests to form a timeout cluster",
    ),
    timeout_tolerance_pct: float = typer.Option(
        _DEFAULT_SETTINGS.timeout_cluster_tolerance_pct,
        "--timeout-tolerance-pct",
        min=0.1,
        help="Maximum cluster width as a percentage of the shortest duration",
    ),
    verbose: bool = typer.Option(False, "--verbose", "-v", help="Show progress messages on stderr"),
) -> None:
    """Analyze a HAR file and generate performance insights."""
    setup_logging(verbose)

    timestamp_timezone, timestamp_timezone_label = _resolve_timestamp_timezone(timezone, local_time)

    expected_rules = [] if no_default_expect else list(DEFAULT_EXPECTED_RULES)
    expected_rules.extend(expect or [])
    try:
        settings = AnalyzerSettings(
            profile=profile,
            custom_limits=wait_limits,
            wait_overrides=dict(rule.rsplit("=", 1) for rule in endpoint_wait or []),
            **({"slow_endpoint_ms": slow_ms} if slow_ms is not None else {}),
            duration_exceeded_ms=duration_exceeded_ms,
            large_payload_bytes=large_payload_bytes,
            blocking_ms=blocking_ms,
            idle_gap_ms=gap_ms,
            large_request_body_bytes=large_request_body_bytes,
            redirect_chain_min_hops=redirect_chain_min_hops,
            timeout_cluster_min_requests=timeout_cluster_min,
            timeout_cluster_tolerance_pct=timeout_tolerance_pct,
            expected_rules=expected_rules,
            path_rules=list(path_rule or []),
        )
        analyzer = HarAnalyzer(
            settings,
            config_facts=load_config_facts(config_facts) if config_facts else None,
        )
    except ValueError as exc:
        raise typer.BadParameter(str(exc)) from exc

    with _exit_codes(har_file):
        _run_analysis(
            har_file,
            analyzer,
            OutputFormatter(
                timestamp_timezone=timestamp_timezone,
                timestamp_timezone_label=timestamp_timezone_label,
                show_query=show_query,
            ),
            output=output,
            brief=brief,
            full=full,
            export_events=export_events,
            json_output=json_output,
        )


class _OutputError(Exception):
    """Writing a report or export failed (exit code 4)."""

    def __init__(self, path: Path, reason: str) -> None:
        super().__init__(f"{path}: {reason}")
        self.path = path
        self.reason = reason


@contextmanager
def _exit_codes(har_file: Path) -> Generator[None]:
    """Report any failure while working on ``har_file``, each kind with its own exit code."""
    try:
        yield
    except KeyboardInterrupt:
        typer.echo("\nInterrupted", err=True)
        raise typer.Exit(EXIT_INTERRUPTED) from None
    except HarFormatError as exc:
        typer.echo(f"Error: {har_file}: {exc}", err=True)
        raise typer.Exit(EXIT_INPUT_UNUSABLE) from exc
    except _OutputError as exc:
        typer.echo(f"Error: cannot write {exc.path}: {exc.reason}", err=True)
        raise typer.Exit(EXIT_OUTPUT_FAILED) from exc
    except OSError as exc:
        typer.echo(f"Error: cannot read {har_file}: {exc.strerror or exc}", err=True)
        raise typer.Exit(EXIT_INPUT_UNUSABLE) from exc
    except Exception as exc:
        logger.exception("Internal error")
        typer.echo(f"Internal error (a bug in har-analyze): {exc!r}", err=True)
        raise typer.Exit(EXIT_INTERNAL_ERROR) from exc


def _write_output(path: Path, write: Callable[[Path], None]) -> None:
    try:
        write(path)
    except OSError as exc:
        raise _OutputError(path, exc.strerror or str(exc)) from exc


def _run_analysis(  # noqa: PLR0913 - one argument per output option
    har_file: Path,
    analyzer: HarAnalyzer,
    formatter: OutputFormatter,
    *,
    output: Path | None,
    brief: bool,
    full: bool = False,
    export_events: Path | None,
    json_output: Path | None,
) -> None:
    logger.info("Reading %s", har_file)
    har = load_har_file(har_file)
    logger.info("Read %d entries", len(har.log.entries))
    if har.load_notes.skipped_entry_count:
        typer.echo(
            f"Warning: skipped {har.load_notes.skipped_entry_count} unusable entries: "
            f"{'; '.join(har.load_notes.skipped_entry_reasons)}",
            err=True,
        )
    report = analyzer.analyze(har)
    records = build_request_records(har, analyzer, report)
    if export_events:
        events = build_events(har, analyzer, har_file.name)
        _write_output(export_events, lambda path: write_events(events, path))
        logger.info("Wrote %d events to %s", len(events), export_events)
    if json_output:
        json_text = generate_json_report(report, har_file.name, show_query=formatter.show_query)
        _write_output(json_output, lambda path: write_text_atomic(path, json_text))
        logger.info("Wrote the JSON report to %s", json_output)
    if brief:
        brief_content = generate_brief_report(report, formatter, har_file.name)
        if output:
            _write_output(output, lambda path: write_text_atomic(path, brief_content))
            typer.echo(f"Brief report written to {output}")
        else:
            typer.echo(brief_content, nl=False)
    elif output:
        markdown_content = formatter.generate_markdown_report(
            report, har_file.name, records=records
        )
        _write_output(output, lambda path: write_text_atomic(path, markdown_content))
        typer.echo(f"Markdown report written to {output}")
    else:
        formatter.print_report(report, full=full, source_name=har_file.name, records=records)


@app.command()
def compare(  # noqa: PLR0913, PLR0917 - Typer requires one parameter per CLI option
    before: Path = typer.Argument(..., help="The earlier or good capture"),  # noqa: B008
    after: Path = typer.Argument(..., help="The later or bad capture"),  # noqa: B008
    output: Path | None = typer.Option(  # noqa: B008
        None, "--output", "-o", help="Write the comparison as Markdown to this file"
    ),
    json_output: Path | None = typer.Option(  # noqa: B008
        None, "--json", help="Also write the comparison as JSON to this file"
    ),
    expect: list[str] | None = typer.Option(  # noqa: B008
        None, "--expect", help="Expected response rule STATUS:PATH_GLOB (repeatable)"
    ),
    no_default_expect: bool = typer.Option(
        False,
        "--no-default-expect",
        help=f"Drop the default expected rules ({', '.join(DEFAULT_EXPECTED_RULES)})",
    ),
    path_rule: list[str] | None = typer.Option(  # noqa: B008
        None, "--path-rule", help="Template path segments matching REGEX=NAME (repeatable)"
    ),
) -> None:
    """Compare two HAR files: what newly fails, what is fixed, slower or faster."""
    from .compare import (  # noqa: PLC0415 - it builds on this module
        compare_reports,
        comparison_json,
        comparison_markdown,
        comparison_sections,
    )

    setup_logging(verbose=False)
    expected_rules = [] if no_default_expect else list(DEFAULT_EXPECTED_RULES)
    expected_rules.extend(expect or [])
    try:
        analyzer = HarAnalyzer(
            AnalyzerSettings(
                expected_rules=expected_rules,
                path_rules=list(path_rule or []),
            )
        )
    except ValueError as exc:
        raise typer.BadParameter(str(exc)) from exc
    reports: list[HarAnalysisReport] = []
    for har_file in (before, after):
        with _exit_codes(har_file):
            reports.append(analyzer.analyze(load_har_file(har_file)))
    with _exit_codes(after):
        comparison = compare_reports(reports[0], reports[1], before.name, after.name)
        if json_output:
            json_text = comparison_json(comparison)
            _write_output(json_output, lambda path: write_text_atomic(path, json_text))
        if output:
            markdown = comparison_markdown(comparison)
            _write_output(output, lambda path: write_text_atomic(path, markdown))
            typer.echo(f"Comparison written to {output}")
        else:
            OutputFormatter().print_sections(
                comparison.title, comparison.headline, comparison_sections(comparison)
            )


def main() -> None:
    """CLI entry point."""
    app()


if __name__ == "__main__":
    main()
