"""Core HAR performance and failure analyzer."""

from __future__ import annotations

import bisect
import heapq
import logging
import re
import statistics
from collections import Counter, defaultdict
from datetime import UTC, datetime, timedelta
from email.utils import parsedate_to_datetime
from itertools import pairwise
from typing import Any
from urllib.parse import urljoin, urlparse, urlsplit

from .evidence import (
    FORM_URLENCODED,
    HEADER_SIZE_STATUSES,
    HTTP_STATUS_PAYLOAD_TOO_LARGE,
    INFORMATIONAL_ERROR_CATEGORIES,
    INFORMATIONAL_LABELS,
    JSESSIONID_ROUTE_RE,
    NETWORK_ERROR_HINTS,
    PRE_SEND_ERROR_CATEGORIES,
    REQUEST_HEADER_LIMIT_NOTE,
    REQUEST_HEADER_NEAR_LIMIT_BYTES,
    ROUTEID_RE,
    SESSION_ROUTE_RE,
    TOMCAT_MAX_POST_SIZE_BYTES,
    RequestHeaderSize,
    classify_network_error,
    content_encoding,
    correlation_headers,
    decoded_body_bytes,
    entry_end_time,
    error_fingerprint,
    has_cookie_headers,
    header_values,
    is_browser_cache_hit,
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
    routes_in,
    session_cookie_updates,
)
from .formatting import (
    ExpectedRule,
    PathTemplateRule,
    format_bytes,
    format_duration_ms,
    is_static_path,
    is_static_url,
    normalize_http_version,
    percentile_sorted,
    site_of,
    template_path,
)
from .models import (
    HTTP_STATUS_BAD_GATEWAY,
    HTTP_STATUS_BAD_REQUEST,
    HTTP_STATUS_GATEWAY_TIMEOUT,
    HTTP_STATUS_MULTIPLE_CHOICES,
    HTTP_STATUS_NOT_MODIFIED,
    HTTP_STATUS_OK,
    OUTAGE_MIN_FAILURES,
    PHASE_DISPLAY_NAMES,
    PROBLEM_OUTCOMES,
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
    HarEntry,
    HarPage,
    HostClockOffset,
    HostConnectionStats,
    Incident,
    IssueSeverity,
    IssueType,
    KeyFinding,
    LargeRequestBody,
    LatencyPopulation,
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
    tail_label,
    tail_value,
    timeout_fact_applies_to_response_wait,
    timeout_fact_seconds,
)

logger = logging.getLogger(__name__)

__all__ = ["HarAnalyzer"]


class HarAnalyzer:
    """Extract metrics and detect issues from HAR data."""

    HTTP_STATUS_CLIENT_ERROR_MIN = 400
    HTTP_STATUS_UNAUTHORIZED = 401
    HTTP_STATUS_FORBIDDEN = 403
    HTTP_STATUS_RATE_LIMITED = 429
    HTTP_STATUS_SERVER_ERROR_MIN = 500
    REDIRECT_STATUSES = frozenset({301, 302, 303, 307, 308})

    DOMAIN_ERROR_RATE_CRITICAL_PCT = 50.0
    DOMAIN_ERROR_RATE_DEGRADED_PCT = 10.0
    DOMAIN_CRITICAL_MIN_PROBLEMS = 2  # one failed request never makes a domain CRITICAL

    MIN_ENTRIES_FOR_GAP_ANALYSIS = 2
    CONNECTION_ID_MIN_COVERAGE = 0.8  # fraction of entries that must have a connection ID
    ENDPOINT_EXAMPLE_LIMIT = 3

    # Network error categories that are well understood (CRITICAL); "no_response" and
    # "other" are real but ambiguous (HIGH).
    WELL_KNOWN_NETWORK_ERRORS = frozenset(
        {
            "connection_reset",
            "connection_refused",
            "timed_out",
            "dns",
            "tls",
            "empty_response",
            "truncated_response",
            "proxy_tunnel",
        }
    )

    def __init__(
        self,
        settings: AnalyzerSettings | None = None,
        config_facts: list[ConfigFact] | None = None,
    ) -> None:
        """Create an analyzer; raises ValueError for malformed rules in ``settings``."""
        self.settings = settings or AnalyzerSettings()
        self.expected_rules = tuple(ExpectedRule.parse(r) for r in self.settings.expected_rules)
        self.path_rules = tuple(PathTemplateRule.parse(r) for r in self.settings.path_rules)
        self.config_facts = list(config_facts or [])

    # -------------------------------------------------------------------------
    # Per-entry classification
    # -------------------------------------------------------------------------

    def is_expected(self, entry: HarEntry) -> bool:
        """Return True when the response matches an expected rule (e.g. SAS Logon 401)."""
        path = urlsplit(entry.request.url).path or "/"
        return any(rule.matches(entry.response.status, path) for rule in self.expected_rules)

    def outcome(self, entry: HarEntry) -> RequestOutcome:
        """Classify a request into exactly one outcome; a network error wins over status."""
        category = classify_network_error(entry)
        if category in INFORMATIONAL_ERROR_CATEGORIES:
            return RequestOutcome.ABORTED
        if category is not None:
            return RequestOutcome.NETWORK_ERROR
        if self.is_expected(entry):
            return RequestOutcome.EXPECTED
        status = entry.response.status
        if status < self.HTTP_STATUS_CLIENT_ERROR_MIN:
            return RequestOutcome.SUCCESS
        if status < self.HTTP_STATUS_SERVER_ERROR_MIN:
            return RequestOutcome.CLIENT_ERROR
        return RequestOutcome.SERVER_ERROR

    def _successful(self, entry: HarEntry) -> bool:
        return (
            HTTP_STATUS_OK <= entry.response.status < HTTP_STATUS_MULTIPLE_CHOICES
            and self.outcome(entry) == RequestOutcome.SUCCESS
        )

    def is_problem(self, entry: HarEntry) -> bool:
        """Return True for real failures: network errors, non-expected 4xx/5xx."""
        return self.outcome(entry) in PROBLEM_OUTCOMES

    def is_latency_sample(self, entry: HarEntry) -> bool:
        """Return True when the request was answered over the network.

        Browser-cache hits (about 0 ms) and requests that never got a response would
        distort latency percentiles, so those are counted separately.
        """
        return (
            entry.time >= 0
            and classify_network_error(entry) is None
            and not self.is_served_locally(entry)
            and not self.is_cache_source_unknown(entry)
        )

    @staticmethod
    def is_cache_source_unknown(entry: HarEntry) -> bool:
        """A 200 without local-cache or positive network evidence has unknown source."""
        return (
            entry.response.status == HTTP_STATUS_OK
            and not HarAnalyzer.is_served_locally(entry)
            and HarAnalyzer.wire_bytes(entry) <= 0
            and not any(
                value > 0
                for value in (
                    entry.timings.dns,
                    entry.timings.connect,
                    entry.timings.send,
                    entry.timings.wait,
                    entry.timings.receive,
                )
            )
        )

    def path_template(self, url: str) -> str:
        """Return the URL path with ID-like segments templated."""
        return template_path(urlsplit(url).path or "/", self.path_rules)

    def endpoint_key(self, url: str) -> str:
        """Return ``scheme://host/templated/path`` used to group requests."""
        parsed = urlsplit(url)
        return f"{parsed.scheme}://{parsed.netloc}{self.path_template(url)}"

    @staticmethod
    def wire_bytes(entry: HarEntry) -> int:
        """Response bytes that crossed the network (headers + body); -1 when unknown.

        0 for responses served by the browser cache or a service worker. Uses
        ``_transferSize`` when recorded, else ``headersSize + bodySize``, else
        ``bodySize`` alone (a lower bound; counted as "body bytes only").
        """
        if HarAnalyzer.is_served_locally(entry):
            return 0
        response = entry.response
        if response.transfer_size is not None and response.transfer_size >= 0:
            return response.transfer_size
        if response.status == 0:
            return 0  # no response arrived
        if response.headers_size >= 0 and response.body_size >= 0:
            return response.headers_size + response.body_size
        return response.body_size

    @staticmethod
    def is_service_worker_response(entry: HarEntry) -> bool:
        """True when a service worker answered (Chrome ``_fetchedViaServiceWorker``)."""
        return is_service_worker_response(entry)

    @staticmethod
    def is_browser_cache_hit(entry: HarEntry) -> bool:
        """Return True when the browser served the response from memory/disk cache."""
        return is_browser_cache_hit(entry)

    @staticmethod
    def is_served_locally(entry: HarEntry) -> bool:
        """Answered without the network: browser cache or service worker."""
        return is_served_locally(entry)

    # -------------------------------------------------------------------------
    # Main analysis
    # -------------------------------------------------------------------------

    def analyze(self, har: Har) -> HarAnalysisReport:
        """Perform comprehensive analysis of HAR data.

        WebSocket / event-stream connections are listed separately and excluded from
        every count and statistic below. Latency statistics cover requests answered
        over the network (see ``is_latency_sample``).
        """
        entries = [e for e in har.log.entries if long_lived_kind(e) is None]
        measured = [e for e in entries if self.is_latency_sample(e)]
        logger.info(f"Analyzing {len(entries)} entries")

        phase_stats = self._phase_stats(measured)
        status_codes: dict[int, int] = defaultdict(int)
        network_errors_by_category: dict[str, int] = defaultdict(int)
        informational_by_category: dict[str, int] = defaultdict(int)
        for entry in entries:
            status_codes[entry.response.status] += 1
            category = classify_network_error(entry)
            if category in INFORMATIONAL_ERROR_CATEGORIES:
                informational_by_category[category] += 1
            elif category is not None:
                network_errors_by_category[category] += 1
        aborted_request_count = sum(informational_by_category.values())

        # Capture window: first request start to last request end (start + time)
        capture_start = min((e.started_date_time for e in entries), default=None)
        capture_end = max((entry_end_time(e) for e in entries), default=None)

        endpoints = self._aggregate_by_endpoint(entries)
        unreached_hosts = self._unreached_external_hosts(entries)
        issues = self._detect_issues(entries, endpoints, capture_end, unreached_hosts)
        creators = [c for c in (har.log.creator, har.log.browser) if c and c.name]
        time_gaps, idle_gap_unknown_count, time_gap_total_count = self._compute_time_gaps(entries)
        large_request_bodies, large_request_body_total_count = self._compute_large_request_bodies(
            entries
        )
        timeout_clusters = self._detect_timeout_clusters(
            [e for e in entries if urlsplit(e.request.url).netloc not in unreached_hosts]
        )
        timeline, timeline_bucket_seconds = self._timeline(entries, capture_start, capture_end)
        header_sizes = [size for e in entries if (size := request_header_size(e)) is not None]
        largest_headers = max(header_sizes, key=lambda size: size.total_bytes, default=None)
        error_responses = [e for e in entries if e.response.status >= HTTP_STATUS_BAD_REQUEST]

        report = HarAnalysisReport(
            total_requests=len(entries),
            total_duration_ms=sum(e.time for e in entries if e.time >= 0),
            total_bytes_transferred=sum(max(self.wire_bytes(e), 0) for e in entries),
            overall_timings=self._compute_timing_stats([e.time for e in measured]),
            blocked_timings=phase_stats["Blocked"],
            dns_timings=phase_stats["DNS"],
            connect_timings=phase_stats["Connect (excl. TLS)"],
            ssl_timings=phase_stats["SSL"],
            send_timings=phase_stats["Send"],
            ttfb_timings=phase_stats["TTFB"],
            receive_timings=phase_stats["Receive"],
            status_codes=dict(status_codes),
            endpoints=endpoints,
            issues=issues,
            domains=self._analyze_by_domain(entries, issues, unreached_hosts),
            service_failures=self._compute_service_failures(entries),
            referer_hostnames=self._compute_referer_hostnames(entries),
            server_ips_by_domain=self._compute_server_ips_by_domain(entries),
            http_version_distribution=self._compute_http_version_distribution(entries),
            large_request_bodies=large_request_bodies,
            large_request_body_total_count=large_request_body_total_count,
            connection_reuse_stats=self._compute_connection_reuse_stats(entries),
            time_gaps=time_gaps,
            time_gap_total_count=time_gap_total_count,
            idle_gap_unknown_count=idle_gap_unknown_count,
            server_software_by_domain=self._extract_server_software_by_domain(entries),
            capture_start=capture_start,
            capture_end=capture_end,
            phase_breakdown=self._compute_phase_breakdown(phase_stats),
            compression_analysis=self._analyze_compression(entries),
            cache_analysis=self._analyze_caching(entries),
            error_bursts=self._detect_error_bursts(issues, unreached_hosts),
            retry_chains=self._retry_chains(entries),
            elapsed=self._elapsed_breakdown(entries),
            unreached_external_hosts=sorted(unreached_hosts),
            request_rate_stats=self._compute_request_rate(entries, capture_start, capture_end),
            settings=self.settings,
            timeout_clusters=timeout_clusters,
            network_errors_by_category=dict(
                sorted(network_errors_by_category.items(), key=lambda kv: (-kv[1], kv[0]))
            ),
            aborted_request_count=aborted_request_count,
            informational_by_category=dict(sorted(informational_by_category.items())),
            expected_response_count=sum(
                1 for e in entries if self.outcome(e) == RequestOutcome.EXPECTED
            ),
            config_facts_loaded=len(self.config_facts),
            slowest_requests=self._slowest_requests(entries),
            capture_tool=", ".join(f"{c.name} {c.version}".strip() for c in creators),
            load_notes=har.load_notes,
            assumed_utc_timestamp_count=sum(1 for e in entries if e.timestamp_assumed_utc),
            long_lived_connections=self._long_lived_connections(har.log.entries),
            latency_population=LatencyPopulation(
                measured_count=len(measured),
                browser_cache_hit_count=sum(
                    1
                    for e in entries
                    if classify_network_error(e) is None and self.is_browser_cache_hit(e)
                ),
                service_worker_count=sum(
                    1
                    for e in entries
                    if classify_network_error(e) is None and self.is_service_worker_response(e)
                ),
                aborted_count=aborted_request_count,
                network_error_count=sum(network_errors_by_category.values()),
                timing_unavailable_count=sum(
                    1
                    for e in entries
                    if e.time < 0
                    and classify_network_error(e) is None
                    and not self.is_served_locally(e)
                ),
                cache_source_unknown_count=sum(
                    e.time >= 0
                    and classify_network_error(e) is None
                    and self.is_cache_source_unknown(e)
                    for e in entries
                ),
            ),
            host_connection_stats=self._host_connection_stats(measured),
            error_origins=self._error_origins(entries),
            clock_offsets=self._clock_offsets(measured),
            backend_nodes=self._backend_nodes(entries),
            timing_warning_count=sum(bool(e.timing_warnings) for e in entries),
            timing_warning_examples=[
                f"entry {e.entry_index}: {'; '.join(e.timing_warnings)}"
                for e in entries
                if e.timing_warnings
            ][:5],
            derived_duration_count=sum(e.duration_source == "derived" for e in entries),
            unavailable_duration_count=sum(e.time < 0 for e in entries),
            transfer_unknown_count=sum(self.wire_bytes(e) < 0 for e in entries),
            transfer_body_only_count=sum(
                not self.is_served_locally(e)
                and e.response.status != 0
                and (e.response.transfer_size is None or e.response.transfer_size < 0)
                and e.response.headers_size < 0
                and e.response.body_size >= 0
                for e in entries
            ),
            backend_unknown_request_count=sum(self.backend_node(e) is None for e in entries),
            backend_ambiguous_request_count=sum(self.backend_node_is_ambiguous(e) for e in entries),
            session_events=self._session_events(entries),
            cookie_header_request_count=sum(has_cookie_headers(e) for e in entries),
            stall_events=self._stall_events(measured),
            timeline=timeline,
            timeline_bucket_seconds=timeline_bucket_seconds,
            incidents=self._incidents(entries, timeout_clusters, unreached_hosts),
            log_correlation=self._log_correlation(entries, unreached_hosts),
            pages=self._page_summaries(har.log.pages, entries),
            max_request_header_bytes=largest_headers.total_bytes if largest_headers else 0,
            max_request_header_note=largest_headers.describe() if largest_headers else "",
            error_body_count=sum(bool(response_body_text(e)) for e in error_responses),
            error_response_count=len(error_responses),
            backend_unknown_failure_count=sum(
                self.backend_node(e) is None
                and self.outcome(e) in (RequestOutcome.SERVER_ERROR, RequestOutcome.NETWORK_ERROR)
                for e in entries
            ),
        )
        if "HTTP/3" in report.http_version_distribution:
            for phase in report.phase_breakdown:
                if phase.phase_name == "TCP connect":
                    phase.phase_name = "Connect (excl. TLS)"
        report.dependencies = self._dependencies(entries)
        report.background_candidates = self._background_candidates(entries)
        report.transfer_evidence = self._transfer_evidence(entries)
        report.successful_timings = self._compute_timing_stats(
            [e.time for e in measured if self._successful(e)]
        )
        report.failed_timings = self._compute_timing_stats(
            [e.time for e in measured if self.is_problem(e)]
        )
        report.slow_dns_count = sum(e.timings.dns > self.DNS_P95_THRESHOLD_MS for e in measured)
        report.queued_http11_count = sum(
            e.http_version == "HTTP/1.1" and e.timings.blocked > self.settings.blocking_ms
            for e in measured
        )
        self._near_timeouts(report, measured)
        findings = self._diagnostic_findings(measured)
        report.key_findings = self._generate_key_findings(report, findings)
        report.investigations = _opportunities(report)
        return report

    def _transfer_evidence(self, entries: list[HarEntry]) -> TransferEvidence:
        totals = TransferEvidence()
        for entry in entries:
            if self.is_served_locally(entry):
                continue
            response = entry.response
            if (
                response.transfer_size is not None
                and response.transfer_size >= 0
                and (response.status != 0 or response.transfer_size > 0)
            ):
                totals.recorded_count += 1
                totals.recorded_bytes += response.transfer_size
            elif response.status and response.body_size >= 0:
                if response.headers_size >= 0:
                    totals.reconstructed_count += 1
                    totals.reconstructed_bytes += response.headers_size + response.body_size
                else:
                    totals.body_only_bytes += response.body_size
            if not response.status:
                continue
            if response.headers_size >= 0:
                totals.headers_count += 1
                totals.headers_bytes += response.headers_size
            if response.body_size >= 0:
                totals.encoded_count += 1
                totals.encoded_bytes += response.body_size
            decoded = decoded_body_bytes(entry)
            if decoded >= 0:
                totals.decoded_count += 1
                totals.decoded_bytes += decoded
        return totals

    def _dependencies(self, entries: list[HarEntry]) -> list[DependencyPath]:
        """Trace unique initiators and redirects on one page without inferring from time alone."""
        ordered = sorted(entries, key=lambda e: (e.started_date_time, e.entry_index))
        redirects = {id(child): parent for parent, child in self._link_redirects(ordered).items()}
        by_id = {id(e): e for e in ordered}
        previous: dict[tuple[str | None, str], HarEntry | None] = {}
        parents: dict[int, tuple[int, str]] = {}
        roots: dict[int, HarEntry] = {}
        leaves: dict[int, HarEntry] = {}
        for entry in ordered:
            key = (entry.pageref, entry.request.url.split("#", 1)[0])
            parent = by_id.get(redirects.get(id(entry), -1))
            link = "redirect"
            if not parent and entry.initiator_url:
                parent = previous.get((entry.pageref, entry.initiator_url.split("#", 1)[0]))
                link = "initiator"
            previous[key] = None if key in previous else entry
            if (
                parent is None
                or parent.time < 0
                or entry.time < 0
                or entry_end_time(parent) > entry.started_date_time
            ):
                continue
            parents[id(entry)] = (id(parent), link)
            roots[id(entry)] = roots.get(id(parent), parent)
            leaves.pop(id(parent), None)
            leaves[id(entry)] = entry

        def span(entry: HarEntry) -> float:
            return (
                entry_end_time(entry) - roots[id(entry)].started_date_time
            ).total_seconds() * 1000

        paths: list[DependencyPath] = []
        for leaf in sorted(leaves.values(), key=span, reverse=True)[:10]:
            current = leaf
            indexes = [leaf.entry_index]
            links: list[str] = []
            active = leaf.time
            while id(current) in parents:
                parent_id, link = parents[id(current)]
                current = by_id[parent_id]
                indexes.append(current.entry_index)
                links.append(link)
                active += current.time
            paths.append(
                DependencyPath(
                    requests=indexes[::-1], links=links[::-1], span_ms=span(leaf), active_ms=active
                )
            )
        return paths

    POLL_MIN_SAMPLES = 4
    POLL_MIN_INTERVAL = 1.0
    POLL_TOLERANCE = 0.1

    def _background_candidates(self, entries: list[HarEntry]) -> dict[str, int]:
        counts: Counter[str] = Counter()
        starts: dict[str, list[datetime]] = defaultdict(list)
        for entry in entries:
            path = urlsplit(entry.request.url).path.lower()
            if re.search(r"/(heartbeat|keep-?alive|ping)(/|$)", path):
                counts["heartbeat or keepalive"] += 1
            elif re.search(r"/(analytics|telemetry|beacon|metrics)(/|$)", path):
                counts["analytics or telemetry"] += 1
            elif entry.request.method.upper() == "GET" and self._successful(entry):
                starts[entry.request.url].append(entry.started_date_time)
        for times in starts.values():
            if len(times) < self.POLL_MIN_SAMPLES:
                continue
            times.sort()
            gaps = [(b - a).total_seconds() for a, b in pairwise(times)]
            typical = statistics.median(gaps)
            if typical >= self.POLL_MIN_INTERVAL and all(
                abs(g - typical) <= typical * self.POLL_TOLERANCE for g in gaps
            ):
                counts["periodic polling"] += len(times)
        return dict(counts)

    NEAR_TIMEOUT_RATIO = 0.9

    def _near_timeouts(self, report: HarAnalysisReport, measured: list[HarEntry]) -> None:
        successes: dict[str, list[HarEntry]] = defaultdict(list)
        for entry in measured:
            if self._successful(entry):
                successes[
                    f"{entry.request.method.upper()} {self.endpoint_key(entry.request.url)}"
                ].append(entry)
        for cluster in report.timeout_clusters:
            cluster.near_success_count = sum(
                cluster.median_ms * self.NEAR_TIMEOUT_RATIO
                <= (
                    entry.timings.wait
                    if cluster.basis == self.CLUSTER_BASIS_WAIT
                    else request_active_ms(entry)
                )
                <= cluster.median_ms
                for key in cluster.endpoints
                for entry in successes[key]
            )

    NODE_MIN_SAMPLES = 5
    DIAGNOSTIC_MIN_DELTA = 500
    MAD_MULTIPLIER = 6

    def _diagnostic_findings(self, measured: list[HarEntry]) -> list[KeyFinding]:
        waits: dict[str, list[float]] = defaultdict(list)
        nodes: dict[tuple[str, str], dict[str, list[float]]] = defaultdict(
            lambda: defaultdict(list)
        )
        for entry in measured:
            if not self._successful(entry) or entry.timings.wait < 0:
                continue
            key = f"{entry.request.method.upper()} {self.endpoint_key(entry.request.url)}"
            waits[key].append(entry.timings.wait)
            hint = self.backend_node(entry)
            if hint and "request" not in hint[1]:
                nodes[key, hint[1]][hint[0]].append(entry.timings.wait)
        findings: list[tuple[float, KeyFinding]] = []
        for key, samples in waits.items():
            if len(samples) < self.STANDS_OUT_MIN_SAMPLES:
                continue
            median = statistics.median(samples)
            mad = statistics.median(abs(sample - median) for sample in samples)
            limit = median + max(self.DIAGNOSTIC_MIN_DELTA, self.MAD_MULTIPLIER * mad, median)
            outliers = [value for value in samples if value > limit]
            if outliers:
                findings.append(
                    (
                        max(outliers) - median,
                        KeyFinding(
                            category="wait_outlier",
                            severity=IssueSeverity.MEDIUM,
                            summary=(
                                f"{key} · {len(outliers)}/{len(samples)} network 2xx waits above "
                                f"{format_duration_ms(limit)}, max "
                                f"{format_duration_ms(max(outliers))}, "
                                f"median {format_duration_ms(median)}, MAD "
                                f"{format_duration_ms(mad)}"
                            ),
                            interpretation="Unusually long waits within this endpoint template.",
                            recommendation=(
                                "Compare inputs, route, Server-Timing and application logs "
                                "for these requests."
                            ),
                        ),
                    )
                )
        for (key, source), groups in nodes.items():
            eligible = sorted(
                (statistics.median(values), node, len(values))
                for node, values in groups.items()
                if len(values) >= self.NODE_MIN_SAMPLES
            )
            if not eligible:
                continue
            baseline, first, first_count = eligible[0]
            slow, last, last_count = eligible[-1]
            if slow - baseline > max(self.DIAGNOSTIC_MIN_DELTA, baseline):
                findings.append(
                    (
                        slow - baseline,
                        KeyFinding(
                            category="route_difference",
                            severity=IssueSeverity.MEDIUM,
                            summary=(
                                f"{key} · median 2xx wait by {source}: {last} "
                                f"{format_duration_ms(slow)} (n={last_count}) vs {first} "
                                f"{format_duration_ms(baseline)} (n={first_count})"
                            ),
                            interpretation=(
                                "Routing hints correlate with delay. Workload and caches "
                                "may differ."
                            ),
                            recommendation=(
                                "Confirm actual responders and comparable inputs in access logs."
                            ),
                        ),
                    )
                )
        return [finding for _, finding in sorted(findings, key=lambda item: -item[0])[:10]]

    UNREACHED_MIN_SITES = 2
    UNREACHED_HOSTS_LISTED = 20

    def _unreached_external_hosts(self, entries: list[HarEntry]) -> frozenset[str]:
        """Hosts outside the page's site that never answered: usually blocked ads or trackers.

        An application can depend on another site, so this needs all of: a page to compare
        with, several unrelated sites failing this way, and no host that answered before
        losing its connection (which would mean the network itself was failing).
        """
        page_sites = {  # a sign-in can pass through more than one
            site_of(e.request.url)
            for e in entries
            if e.response.status > 0
            and (
                (e.resource_type or "").lower() == "document" or "html" in response_content_type(e)
            )
        } - {""}
        if not page_sites:
            return frozenset()
        answered = {urlparse(e.request.url).netloc for e in entries if e.response.status > 0}
        unreached: dict[str, str] = {}
        for entry in entries:
            category = classify_network_error(entry)
            if category is None or category in INFORMATIONAL_ERROR_CATEGORIES:
                continue
            host = urlparse(entry.request.url).netloc
            if host in answered:
                if category in self.WELL_KNOWN_NETWORK_ERRORS:
                    return frozenset()
                continue
            site = site_of(entry.request.url)
            if site and site not in page_sites:
                unreached[host] = site
        if len(set(unreached.values())) < self.UNREACHED_MIN_SITES:
            return frozenset()
        return frozenset(unreached)

    def _elapsed_breakdown(self, entries: list[HarEntry]) -> ElapsedBreakdown | None:
        """Sweep the clock once, noting which endpoints had a request open."""
        timed = [e for e in entries if entry_end_time(e) > e.started_date_time]
        if not timed and not any(e.time < 0 for e in entries):
            return None
        start = min(e.started_date_time for e in entries)
        end = max(entry_end_time(e) for e in entries)
        all_members: dict[tuple[str, str, str], list[HarEntry]] = defaultdict(list)
        members: dict[tuple[str, str, str], list[HarEntry]] = defaultdict(list)
        for entry in entries:
            key = (
                entry.request.method.upper(),
                urlsplit(entry.request.url).netloc,
                self.path_template(entry.request.url),
            )
            all_members[key].append(entry)
            if entry_end_time(entry) > entry.started_date_time:
                members[key].append(entry)
        # At one instant, ends come before starts; the zero-length step between adds nothing
        events = sorted(
            event
            for key, requests in members.items()
            for request in requests
            for event in (
                (request.started_date_time, 1, key),
                (entry_end_time(request), -1, key),
            )
        )
        in_flight: dict[tuple[str, str, str], float] = defaultdict(float)
        alone: dict[tuple[str, str, str], float] = defaultdict(float)
        active: dict[tuple[str, str, str], int] = {}
        opened: dict[tuple[str, str, str], datetime] = {}
        uncertain = min((e.started_date_time for e in entries if e.time < 0), default=end)
        busy_ms = idle_ms = concurrent_ms = 0.0
        open_requests = 0
        previous = start
        for moment, step, key in events:
            certain_ms = max((min(moment, uncertain) - previous).total_seconds() * 1000, 0)
            if active:
                passed = (moment - previous).total_seconds() * 1000
                busy_ms += passed
                if len(active) == 1:
                    alone[next(iter(active))] += certain_ms
                if open_requests > 1:
                    concurrent_ms += passed
            else:
                idle_ms += certain_ms
            open_requests += step
            previous = moment
            open_count = active.get(key, 0) + step
            if open_count and key not in active:
                opened[key] = moment
            if open_count:
                active[key] = open_count
            else:
                del active[key]
                in_flight[key] += (moment - opened[key]).total_seconds() * 1000
        idle_ms += max((uncertain - previous).total_seconds() * 1000, 0)
        capture_ms = (end - start).total_seconds() * 1000
        return ElapsedBreakdown(
            capture_ms=capture_ms,
            in_flight_ms=busy_ms,
            idle_ms=idle_ms,
            concurrent_ms=concurrent_ms,
            indeterminate_ms=max(round(capture_ms - busy_ms - idle_ms, 3), 0),
            endpoints=sorted(
                (
                    EndpointElapsed(
                        method=key[0],
                        domain=key[1],
                        endpoint=key[2],
                        request_count=len(all_members[key]),
                        failure_count=sum(self.is_problem(r) for r in all_members[key]),
                        in_flight_ms=in_flight[key],
                        alone_ms=alone[key],
                    )
                    for key in members
                ),
                key=lambda e: (-e.alone_ms, -e.in_flight_ms, e.domain, e.endpoint, e.method),
            ),
        )

    RETRY_MAX_PAUSE_MS = 10_000
    RETRY_TIMEOUT_MIN_MS = 1_000
    RETRYABLE_STATUSES = frozenset({408, 425, 429})
    TIMEOUT_STATUSES = frozenset({408, 504})

    def _is_retryable(self, entry: HarEntry) -> bool:
        outcome = self.outcome(entry)
        return outcome in (RequestOutcome.SERVER_ERROR, RequestOutcome.NETWORK_ERROR) or (
            outcome == RequestOutcome.CLIENT_ERROR
            and entry.response.status in self.RETRYABLE_STATUSES
        )

    def _retry_recovered(self, entry: HarEntry) -> bool:
        return self.is_latency_sample(entry) and (
            self._successful(entry)
            or (
                HTTP_STATUS_MULTIPLE_CHOICES <= entry.response.status < HTTP_STATUS_BAD_REQUEST
                and self.outcome(entry) in (RequestOutcome.SUCCESS, RequestOutcome.EXPECTED)
            )
        )

    def _retry_chains(self, entries: list[HarEntry]) -> list[RetryChain]:
        """Find the same method and URL sent again soon after it failed."""
        by_request: dict[tuple[str, str], list[HarEntry]] = defaultdict(list)
        for entry in entries:
            by_request[(entry.request.method.upper(), entry.request.url)].append(entry)
        pause = timedelta(milliseconds=self.RETRY_MAX_PAUSE_MS)
        chains: list[RetryChain] = []
        for requests in by_request.values():
            open_chains: list[list[HarEntry]] = []
            for entry in sorted(requests, key=lambda e: (e.started_date_time, e.entry_index)):
                if entry.time < 0:
                    continue
                is_candidate = self.is_problem(entry) or self._retry_recovered(entry)
                matched_chain: list[HarEntry] | None = None
                if is_candidate:
                    for active in reversed(open_chains):
                        last = active[-1]
                        if (
                            self._is_retryable(last)
                            and timedelta(0)
                            <= entry.started_date_time - entry_end_time(last)
                            <= pause
                        ):
                            matched_chain = active
                            break
                if matched_chain is not None:
                    matched_chain.append(entry)
                    if not self._is_retryable(entry):
                        chains.extend(self._retry_chain(matched_chain))
                        open_chains.remove(matched_chain)
                elif self._is_retryable(entry):
                    open_chains.append([entry])
            for active in open_chains:
                chains.extend(self._retry_chain(active))
        return sorted(chains, key=lambda c: (-c.elapsed_ms, c.entry_indexes))

    def _retry_chain(self, attempts: list[HarEntry]) -> list[RetryChain]:
        """Describe one chain; empty when nothing was sent again."""
        if len(attempts) < 2:  # noqa: PLR2004 - a first attempt and a retry
            return []
        first, last = attempts[0], attempts[-1]
        failed = [a for a in attempts if self._is_retryable(a)]
        durations = [self._cluster_duration_ms(a) for a in failed]
        tolerance = 1 + self.settings.timeout_cluster_tolerance_pct / 100
        stopped_by_timer = (
            len(failed) > 1
            and all(
                a.response.status in self.TIMEOUT_STATUSES
                or classify_network_error(a) == "timed_out"
                for a in failed
            )
            and min(durations) >= self.RETRY_TIMEOUT_MIN_MS
            and max(durations) <= min(durations) * tolerance
        )
        return [
            RetryChain(
                method=first.request.method.upper(),
                domain=urlsplit(first.request.url).netloc,
                endpoint=self.path_template(first.request.url),
                entry_indexes=[a.entry_index for a in attempts],
                outcomes=[classify_network_error(a) or str(a.response.status) for a in attempts],
                start_time=first.started_date_time,
                elapsed_ms=(entry_end_time(last) - first.started_date_time).total_seconds() * 1000,
                is_recovered=self._retry_recovered(last),
                suspected_timeout_ms=min(durations) if stopped_by_timer else None,
            )
        ]

    def _page_summaries(self, pages: list[HarPage], entries: list[HarEntry]) -> list[PageSummary]:
        """Each page's milestones plus the requests that belong to it (by ``pageref``)."""
        by_page: dict[str, list[HarEntry]] = defaultdict(list)
        for entry in entries:
            if entry.pageref:
                by_page[entry.pageref].append(entry)
        summaries: list[PageSummary] = []
        for page in pages:
            members = by_page.get(page.id, [])
            last_end = -1.0
            if page.started_date_time is not None:
                ends = [
                    (entry_end_time(e) - page.started_date_time).total_seconds() * 1000
                    for e in members
                    if e.time >= 0
                ]
                last_end = max(ends, default=-1.0)
            summaries.append(
                PageSummary(
                    page_id=page.id,
                    title=page.title,
                    started=page.started_date_time,
                    dom_content_loaded_ms=page.page_timings.on_content_load,
                    load_ms=page.page_timings.on_load,
                    request_count=len(members),
                    failed_count=sum(self.is_problem(e) for e in members),
                    last_response_end_ms=last_end,
                )
            )
        return summaries

    def _phase_stats(self, measured: list[HarEntry]) -> dict[str, TimingStatistics]:
        """Per-phase statistics over recorded (>= 0) values of network-answered requests."""

        def stats(values: list[float]) -> TimingStatistics:
            return self._compute_timing_stats([value for value in values if value >= 0])

        return {
            "Blocked": stats([e.timings.blocked for e in measured]),
            "DNS": stats([e.timings.dns for e in measured]),
            "Connect (excl. TLS)": stats([e.timings.connect_excluding_ssl for e in measured]),
            "SSL": stats([e.timings.ssl for e in measured]),
            "Send": stats([e.timings.send for e in measured]),
            "TTFB": stats([e.timings.wait for e in measured]),
            "Receive": stats([e.timings.receive for e in measured]),
        }

    @staticmethod
    def _long_lived_connections(entries: list[HarEntry]) -> list[LongLivedConnection]:
        """WebSocket and event-stream connections, longest first."""
        connections = [
            LongLivedConnection(
                kind=kind,
                url=e.request.url,
                status=e.response.status,
                started=e.started_date_time,
                duration_ms=e.time,
            )
            for e in entries
            if (kind := long_lived_kind(e)) is not None
        ]
        return sorted(connections, key=lambda c: (-c.duration_ms, c.started))

    SLOWEST_REQUESTS_LIMIT = 10

    def _slowest_requests(self, entries: list[HarEntry]) -> list[RequestSummary]:
        """The slowest individual requests with their phase split (-1 = not recorded)."""
        timed = [e for e in entries if e.time >= 0 and not self.is_service_worker_response(e)]
        slowest = sorted(timed, key=lambda e: (-e.time, e.started_date_time))
        return [self._request_summary(e) for e in slowest[: self.SLOWEST_REQUESTS_LIMIT]]

    def _request_summary(self, e: HarEntry) -> RequestSummary:
        node = self.backend_node(e)
        return RequestSummary(
            url=e.request.url,
            method=e.request.method,
            status=e.response.status,
            started=e.started_date_time,
            total_ms=e.time,
            blocked_ms=e.timings.blocked,
            dns_ms=e.timings.dns,
            connect_excl_tls_ms=e.timings.connect_excluding_ssl,
            tls_ms=e.timings.ssl,
            send_ms=e.timings.send,
            wait_ms=e.timings.wait if e.response.status else -1.0,
            receive_ms=e.timings.receive,
            error_category=classify_network_error(e),
            correlation=correlation_headers(e),
            entry_index=e.entry_index,
            sent_at=request_sent_time(e),
            headers_at=response_headers_time(e),
            ended_at=entry_end_time(e) if e.time >= 0 else None,
            server_ip=e.server_ip_address or "",
            node=node[0] if node else "",
        )

    LOG_CORRELATION_LIMIT = 25

    def _log_correlation(
        self, entries: list[HarEntry], unreached_hosts: frozenset[str] = frozenset()
    ) -> list[RequestSummary]:
        """Requests worth finding in server logs: backend failures first, then 4xx, then slowest.

        Each carries the browser send estimate when available.
        """

        def failure_priority(entry: HarEntry) -> tuple[int, datetime, int]:
            domain = urlsplit(entry.request.url).netloc
            outcome = self.outcome(entry)
            if domain in unreached_hosts:
                rank = 3
            elif outcome == RequestOutcome.SERVER_ERROR or (
                outcome == RequestOutcome.NETWORK_ERROR
                and classify_network_error(entry) != "no_response"
            ):
                rank = 0
            elif outcome == RequestOutcome.CLIENT_ERROR:
                rank = 1
            else:
                rank = 2
            return (rank, entry.started_date_time, entry.entry_index)

        failed = sorted((e for e in entries if self.is_problem(e)), key=failure_priority)
        chosen = failed[: self.LOG_CORRELATION_LIMIT]
        chosen_ids = {id(e) for e in chosen}
        slowest = sorted(
            (
                e
                for e in entries
                if self.is_latency_sample(e)
                and e.timings.wait > self.settings.limits(self.path_template(e.request.url))[0]
            ),
            key=lambda e: (-e.timings.wait, -e.time, e.started_date_time),
        )
        for entry in slowest:
            if len(chosen) >= self.LOG_CORRELATION_LIMIT:
                break
            if id(entry) not in chosen_ids:
                chosen.append(entry)
                chosen_ids.add(id(entry))
        chosen.sort(key=lambda e: (e.started_date_time, e.entry_index))
        return [self._request_summary(e) for e in chosen]

    @staticmethod
    def _compute_phase_breakdown(
        phase_stats: dict[str, TimingStatistics],
    ) -> list[PhaseBreakdown]:
        """Share of summed phase time per phase (connect excludes TLS, so no double count)."""
        display_names = PHASE_DISPLAY_NAMES
        phase_totals = {
            display_names.get(name, name): stats.total_duration_ms
            for name, stats in phase_stats.items()
        }
        grand_total = sum(phase_totals.values())
        breakdown = [
            PhaseBreakdown(
                phase_name=name,
                total_ms=total_ms,
                percentage_of_total=(total_ms / grand_total * 100) if grand_total else 0,
            )
            for name, total_ms in phase_totals.items()
        ]
        breakdown.sort(key=lambda p: -p.percentage_of_total)
        return breakdown

    def _analyze_by_domain(
        self,
        entries: list[HarEntry],
        issues: list[DetectedIssue],
        unreached_hosts: frozenset[str],
    ) -> list[DomainAnalysis]:
        """Analyze metrics grouped by domain.

        Health uses real problems only (network errors that are not aborts, and 4xx/5xx
        that do not match an expected rule). Any 5xx or network failure makes a domain at
        least DEGRADED, whatever the rate.
        """
        by_domain: dict[str, list[HarEntry]] = defaultdict(list)
        for entry in entries:
            by_domain[urlparse(entry.request.url).netloc].append(entry)

        issue_counts: dict[str, int] = defaultdict(int)
        for issue in issues:
            issue_counts[issue.domain] += 1

        domain_analyses: list[DomainAnalysis] = []
        for domain, domain_entries in by_domain.items():
            outcomes: dict[RequestOutcome, int] = defaultdict(int)
            status_dist: dict[int, int] = defaultdict(int)
            for e in domain_entries:
                outcomes[self.outcome(e)] += 1
                status_dist[e.response.status] += 1
            problems = sum(outcomes[outcome] for outcome in PROBLEM_OUTCOMES)
            total = len(domain_entries)
            error_rate = problems / total * 100
            server_errors = outcomes[RequestOutcome.SERVER_ERROR]
            network_errors = outcomes[RequestOutcome.NETWORK_ERROR]

            confirmed_problems = problems - sum(
                classify_network_error(entry) == "no_response" for entry in domain_entries
            )
            if (
                confirmed_problems / total * 100 >= self.DOMAIN_ERROR_RATE_CRITICAL_PCT
                and confirmed_problems >= self.DOMAIN_CRITICAL_MIN_PROBLEMS
                and domain not in unreached_hosts
            ):
                health = DomainHealth.CRITICAL
            elif (
                server_errors
                or network_errors
                or (problems and error_rate >= self.DOMAIN_ERROR_RATE_DEGRADED_PCT)
            ):
                health = DomainHealth.DEGRADED
            else:
                health = DomainHealth.HEALTHY

            measured = [e for e in domain_entries if self.is_latency_sample(e)]
            new_connection_times = sorted(
                e.timings.connect_excluding_ssl
                for e in measured
                if e.http_version != "HTTP/3" and e.timings.connect_excluding_ssl > 0
            )
            domain_analyses.append(
                DomainAnalysis(
                    domain=domain,
                    total_requests=total,
                    failed_requests=problems,
                    failure_rate_pct=error_rate,
                    timing_stats=self._compute_timing_stats([e.time for e in measured]),
                    status_codes=dict(status_dist),
                    issue_count=issue_counts.get(domain, 0),
                    health=health,
                    dominant_bottleneck=self._dominant_bottleneck(measured),
                    expected_count=outcomes[RequestOutcome.EXPECTED],
                    aborted_count=outcomes[RequestOutcome.ABORTED],
                    server_error_count=server_errors,
                    network_error_count=network_errors,
                    round_trip_estimate_ms=(
                        percentile_sorted(new_connection_times, 50)
                        if new_connection_times
                        else None
                    ),
                    round_trip_sample_count=len(new_connection_times),
                )
            )

        health_order = {
            DomainHealth.CRITICAL: 0,
            DomainHealth.DEGRADED: 1,
            DomainHealth.HEALTHY: 2,
        }
        return sorted(
            domain_analyses,
            key=lambda d: (health_order[d.health], -d.failure_rate_pct, d.domain),
        )

    @staticmethod
    def _dominant_bottleneck(measured: list[HarEntry]) -> str:
        """Where a host's summed request time went: ``wait``, ``network`` or ``client``.

        ``wait`` is time to first byte: network round trip + every proxy hop + the
        application. Returns "" when no phase time was recorded.
        """

        def recorded(value: float) -> float:
            return max(value, 0.0)

        totals = {
            "wait": sum(recorded(e.timings.wait) for e in measured),
            "network": sum(
                recorded(e.timings.dns)
                + recorded(e.timings.connect_excluding_ssl)
                + recorded(e.timings.ssl)
                + recorded(e.timings.receive)
                for e in measured
            ),
            "client": sum(recorded(e.timings.blocked) + recorded(e.timings.send) for e in measured),
        }
        dominant = max(totals, key=lambda name: totals[name])
        return dominant if totals[dominant] > 0 else ""

    def _compute_timing_stats(self, values: list[float]) -> TimingStatistics:
        """Compute interpolated percentile statistics."""
        if not values:
            return TimingStatistics()

        sorted_values = sorted(values)
        return TimingStatistics(
            count=len(sorted_values),
            p50=percentile_sorted(sorted_values, 50),
            p95=percentile_sorted(sorted_values, 95),
            p99=percentile_sorted(sorted_values, 99),
            max=sorted_values[-1],
            mean=statistics.mean(values),
            total_duration_ms=sum(values),
        )

    @staticmethod
    def _network_total(entry: HarEntry) -> float | None:
        """DNS + connect (excl. TLS) + TLS + receive, or None when no phase is known."""
        timings = entry.timings
        parts = (timings.dns, timings.connect_excluding_ssl, timings.ssl, timings.receive)
        if all(part < 0 for part in parts):
            return None
        return sum(part for part in parts if part >= 0)

    def _aggregate_by_endpoint(self, entries: list[HarEntry]) -> list[EndpointStats]:
        """Group requests by endpoint template (host + path with IDs templated).

        ``count`` and ``status_codes`` cover every request; timing statistics cover the
        requests answered over the network.
        """
        by_pattern: dict[tuple[str, str], list[HarEntry]] = defaultdict(list)
        for entry in entries:
            by_pattern[(entry.request.method.upper(), self.endpoint_key(entry.request.url))].append(
                entry
            )

        def stats(values: list[float]) -> TimingStatistics:
            return self._compute_timing_stats([value for value in values if value >= 0])

        endpoints: list[EndpointStats] = []
        for (method, pattern), reqs in by_pattern.items():
            status_dist: dict[int, int] = defaultdict(int)
            for req in reqs:
                status_dist[req.response.status] += 1

            examples: list[str] = []
            for req in reqs:
                if req.request.url not in examples:
                    examples.append(req.request.url)
                if len(examples) >= self.ENDPOINT_EXAMPLE_LIMIT:
                    break

            measured = [r for r in reqs if self.is_latency_sample(r)]
            served = [
                r
                for r in measured
                if r.timings.wait >= 0 and r.response.status < self.HTTP_STATUS_SERVER_ERROR_MIN
            ]
            successful = [r for r in measured if self._successful(r)]
            server_timing_values: dict[str, list[float]] = defaultdict(list)
            for req in measured:
                for metric, value_ms in parse_server_timings(req.response.headers).items():
                    server_timing_values[metric].append(value_ms)

            endpoints.append(
                EndpointStats(
                    url_pattern=pattern,
                    method=method,
                    count=len(reqs),
                    failure_count=sum(self.is_problem(r) for r in reqs),
                    timings=self._compute_timing_stats([r.time for r in measured]),
                    blocked_timings=stats([r.timings.blocked for r in measured]),
                    dns_timings=stats([r.timings.dns for r in measured]),
                    connect_timings=stats([r.timings.connect_excluding_ssl for r in measured]),
                    ssl_timings=stats([r.timings.ssl for r in measured]),
                    send_timings=stats([r.timings.send for r in measured]),
                    ttfb_timings=stats([r.timings.wait for r in measured]),
                    receive_timings=stats([r.timings.receive for r in measured]),
                    client_total_timings=self._compute_timing_stats(
                        [
                            max(r.timings.blocked, 0.0) + max(r.timings.send, 0.0)
                            for r in measured
                            if (r.timings.blocked >= 0 or r.timings.send >= 0)
                        ]
                    ),
                    network_total_timings=self._compute_timing_stats(
                        [
                            total
                            for total in (self._network_total(r) for r in measured)
                            if total is not None
                        ]
                    ),
                    status_codes=dict(status_dist),
                    first_seen=min(r.started_date_time for r in reqs),
                    last_seen=max(r.started_date_time for r in reqs),
                    examples=examples,
                    server_timings={
                        metric: self._compute_timing_stats(values)
                        for metric, values in sorted(server_timing_values.items())
                    },
                    failed_urls={
                        r.request.url.split("#", 1)[0] for r in reqs if self.is_problem(r)
                    },
                    successful_urls={r.request.url.split("#", 1)[0] for r in successful},
                    network_success_count=len(successful),
                    local_count=sum(self.is_served_locally(r) for r in reqs),
                    successful_wait_timings=stats([r.timings.wait for r in successful]),
                    served_wait_timings=stats([r.timings.wait for r in served]),
                    served_total_timings=stats([r.time for r in served]),
                    served_network_timings=stats(
                        [v for r in served if (v := self._network_total(r)) is not None]
                    ),
                    served_receive_ms=sum(max(r.timings.receive, 0) for r in served),
                    served_queue_ms=sum(max(r.timings.blocked, 0) for r in served),
                    served_send_ms=sum(max(r.timings.send, 0) for r in served),
                )
            )

        # Ranked by tail wait (TTFB) of non-5xx responses: the measure the slow-endpoint
        # rule uses. Queueing in the browser is not the server's time, and failures are
        # reported as failures.
        return sorted(
            endpoints,
            key=lambda e: (-tail_value(e.served_wait_timings), e.url_pattern, e.method),
        )

    # -------------------------------------------------------------------------
    # Issue detection
    # -------------------------------------------------------------------------

    def _detect_issues(
        self,
        entries: list[HarEntry],
        endpoints: list[EndpointStats],
        capture_end: datetime | None,
        unreached_hosts: frozenset[str],
    ) -> list[DetectedIssue]:
        """Run deterministic issue detection based on HAR contents."""
        issues: list[DetectedIssue] = []
        issues.extend(self._detect_network_errors(entries, capture_end, unreached_hosts))
        issues.extend(self._detect_duration_exceeded(entries))
        issues.extend(self._detect_http_errors(entries))
        issues.extend(self._detect_large_payloads(entries))
        issues.extend(self._detect_slow_endpoints(endpoints))
        issues.extend(self._detect_blocking(entries))
        issues.extend(self._detect_redirects(entries))

        severity_order = {sev: idx for idx, sev in enumerate(IssueSeverity)}
        return sorted(issues, key=lambda i: (severity_order[i.severity], i.timestamp))

    # A request with no status and no error that ends this close to the end of the
    # capture may simply have been in flight when the HAR was saved.
    IN_FLIGHT_AT_CAPTURE_END_MS = 1_000

    def _detect_network_errors(
        self,
        entries: list[HarEntry],
        capture_end: datetime | None,
        unreached_hosts: frozenset[str],
    ) -> list[DetectedIssue]:
        """Classify network-level failures; aborted/cancelled requests are informational.

        One issue per request: when a request has both an error and an HTTP status,
        the network error is reported and carries the status.
        """
        issues: list[DetectedIssue] = []
        well_known_by_host: dict[str, int] = defaultdict(int)
        for entry in entries:
            if classify_network_error(entry) in self.WELL_KNOWN_NETWORK_ERRORS:
                well_known_by_host[urlparse(entry.request.url).netloc] += 1
        for entry in entries:
            category = classify_network_error(entry)
            if category is None:
                continue
            raw_error = entry.response.error or (
                INFORMATIONAL_LABELS[category]
                if category in INFORMATIONAL_LABELS
                else NETWORK_ERROR_HINTS["no_response"]
            )
            details: dict[str, object] = {
                "method": entry.request.method,
                "status": entry.response.status,
                "error": entry.response.error,
                "error_category": category,
            }
            may_be_in_flight = (
                category == "no_response"
                and capture_end is not None
                and (capture_end - entry_end_time(entry)).total_seconds() * 1000
                <= self.IN_FLIGHT_AT_CAPTURE_END_MS
            )
            if category in INFORMATIONAL_ERROR_CATEGORIES:
                issue_type = IssueType.REQUEST_ABORTED
                severity = IssueSeverity.LOW
                message = f"Request {category.replace('_', ' ')} (informational): {raw_error}"
            elif may_be_in_flight:
                issue_type = IssueType.NETWORK_ERROR
                severity = IssueSeverity.MEDIUM
                message = (
                    "No response recorded (the request may have been in flight when the "
                    "capture was saved)"
                )
                details["may_be_in_flight_at_capture_end"] = True
            elif category == "no_response":
                issue_type = IssueType.NETWORK_ERROR
                severity = IssueSeverity.MEDIUM
                message = "No HTTP response recorded (status 0; cause unknown)"
            elif urlparse(entry.request.url).netloc in unreached_hosts:
                issue_type = IssueType.NETWORK_ERROR
                severity = IssueSeverity.MEDIUM
                message = f"Network error [{category}] outside the page's site: {raw_error}"
            else:
                issue_type = IssueType.NETWORK_ERROR
                host_failures = well_known_by_host[urlparse(entry.request.url).netloc]
                # One failed connection is a failure worth a look (HIGH); the same host
                # failing repeatedly is CRITICAL. A one-off must not read as an outage.
                severity = (
                    IssueSeverity.CRITICAL
                    if category in self.WELL_KNOWN_NETWORK_ERRORS
                    and host_failures >= OUTAGE_MIN_FAILURES
                    else IssueSeverity.HIGH
                )
                message = f"Network error [{category}]: {raw_error}"
            issue = DetectedIssue(
                issue_type=issue_type,
                severity=severity,
                url=entry.request.url,
                message=message,
                duration_ms=entry.time if entry.time >= 0 else None,
                timestamp=entry.started_date_time,
                details=details,
                domain=urlparse(entry.request.url).netloc,
            )
            self._add_request_context(issue.details, entry)
            issues.append(issue)
        return issues

    _PHASE_DESCRIPTIONS: tuple[tuple[str, str], ...] = (
        ("blocked", "queued in the browser"),
        ("dns", "DNS lookup"),
        ("connect", "connecting"),
        ("send", "sending the request body"),
        ("wait", "waiting for the first response byte"),
        ("receive", "receiving the response body"),
    )

    def _dominant_phase(self, entry: HarEntry) -> tuple[str, float] | None:
        """Return (phase, ms) for the longest recorded phase, or None if none recorded."""
        recorded = [
            (name, value)
            for name, _ in self._PHASE_DESCRIPTIONS
            if (value := float(getattr(entry.timings, name))) >= 0
        ]
        if not recorded:
            return None
        return max(recorded, key=lambda item: item[1])

    def _detect_duration_exceeded(self, entries: list[HarEntry]) -> list[DetectedIssue]:
        """Detect requests that exceed the duration threshold.

        Name the largest recorded phase when a phase breakdown is available.
        """
        threshold_ms = self.settings.duration_exceeded_ms
        descriptions = dict(self._PHASE_DESCRIPTIONS)
        issues: list[DetectedIssue] = []
        for entry in entries:
            if entry.time <= threshold_ms or self.is_service_worker_response(entry):
                continue
            if self.outcome(entry) in (
                RequestOutcome.SERVER_ERROR,
                RequestOutcome.NETWORK_ERROR,
                RequestOutcome.CLIENT_ERROR,
                RequestOutcome.ABORTED,
            ):
                continue  # reported once, as the failure/cancellation, with its duration
            dominant = self._dominant_phase(entry)
            if dominant is None:
                where = "phase split unavailable"
                group_phase = where
            else:
                phase_name, phase_ms = dominant
                group_phase = f"largest recorded phase: {descriptions[phase_name]}"
                where = f"{group_phase} {format_duration_ms(phase_ms)}"
            issues.append(
                DetectedIssue(
                    issue_type=IssueType.DURATION_EXCEEDED,
                    severity=IssueSeverity.HIGH,
                    url=entry.request.url,
                    message=(
                        f"Request exceeded {format_duration_ms(threshold_ms)} threshold "
                        f"({format_duration_ms(entry.time)}; {where})"
                    ),
                    duration_ms=entry.time if entry.time >= 0 else None,
                    timestamp=entry.started_date_time,
                    details={
                        "method": entry.request.method,
                        "status": entry.response.status,
                        "wait_time_ms": entry.timings.wait,
                        "dominant_phase": dominant[0] if dominant else "unknown",
                        "threshold_ms": threshold_ms,
                        "group_label": (
                            f"Request exceeded {format_duration_ms(threshold_ms)} threshold "
                            f"({group_phase})"
                        ),
                    },
                    domain=urlsplit(entry.request.url).netloc,
                )
            )
            self._add_request_context(issues[-1].details, entry)
        return issues

    def _detect_http_errors(self, entries: list[HarEntry]) -> list[DetectedIssue]:
        """Detect HTTP 4xx/5xx responses that do not match an expected rule.

        Requests that also carry a network error are reported there, not here.
        """
        issues: list[DetectedIssue] = []
        for entry in entries:
            outcome = self.outcome(entry)
            status = entry.response.status
            details: dict[str, Any] = {"status": status, "method": entry.request.method}
            if outcome == RequestOutcome.SERVER_ERROR:
                issue_type = IssueType.SERVER_ERROR
                severity = IssueSeverity.HIGH
                message = f"Server error: {status} {entry.response.status_text}".rstrip()
            elif outcome != RequestOutcome.CLIENT_ERROR:
                continue
            elif status == self.HTTP_STATUS_RATE_LIMITED:
                issue_type = IssueType.RATE_LIMITED
                severity = IssueSeverity.HIGH
                message = "Rate limited (429) — client is being throttled"
            else:
                issue_type = IssueType.CLIENT_ERROR
                severity = (
                    IssueSeverity.HIGH
                    if status in (self.HTTP_STATUS_UNAUTHORIZED, self.HTTP_STATUS_FORBIDDEN)
                    else IssueSeverity.MEDIUM
                )
                message = f"Client error: {status} {entry.response.status_text}".rstrip()
            fingerprint = error_fingerprint(entry)
            if fingerprint:
                details["responder"] = fingerprint.describe()
            header_size = request_header_size(entry)
            if status in HEADER_SIZE_STATUSES and header_size and header_size.near_default_limit:
                severity = IssueSeverity.HIGH
                message += " with captured header size near or above a common default limit"
                details["request_headers"] = header_size.describe()
                details["request_headers_over_limit"] = True
            rejected_body_size = (
                entry.request.body_bytes
                if status == HTTP_STATUS_PAYLOAD_TOO_LARGE and entry.request.body_bytes > 0
                else None
            )
            if rejected_body_size is not None:
                details["request_body"] = format_bytes(rejected_body_size)
            if entry.time > self.settings.duration_exceeded_ms:
                details["over_duration_threshold"] = True
            issues.append(
                DetectedIssue(
                    issue_type=issue_type,
                    severity=severity,
                    url=entry.request.url,
                    message=message,
                    timestamp=entry.started_date_time,
                    duration_ms=entry.time if entry.time >= 0 else None,
                    size_bytes=rejected_body_size,
                    details=details,
                    domain=urlparse(entry.request.url).netloc,
                )
            )
            self._add_request_context(issues[-1].details, entry)
        return issues

    def _detect_large_payloads(self, entries: list[HarEntry]) -> list[DetectedIssue]:
        """Detect large responses by uncompressed size (``content.size``, else wire size)."""
        issues: list[DetectedIssue] = []
        for entry in entries:
            wire_bytes = self.wire_bytes(entry)
            uncompressed_bytes = decoded_body_bytes(entry)
            if uncompressed_bytes < 0:
                uncompressed_bytes = max(entry.response.body_size, wire_bytes)
            if uncompressed_bytes <= self.settings.large_payload_bytes:
                continue
            issues.append(
                DetectedIssue(
                    issue_type=IssueType.LARGE_PAYLOAD,
                    severity=IssueSeverity.MEDIUM,
                    url=entry.request.url,
                    message=f"Large payload: {format_bytes(uncompressed_bytes)}",
                    size_bytes=uncompressed_bytes,
                    timestamp=entry.started_date_time,
                    details={
                        "content_type": self._get_content_type(entry),
                        "bytes_on_wire": wire_bytes,
                        "served_locally": self.is_served_locally(entry),
                    },
                    domain=urlparse(entry.request.url).netloc,
                )
            )
            self._add_request_context(issues[-1].details, entry)
        return issues

    def _detect_slow_endpoints(self, endpoints: list[EndpointStats]) -> list[DetectedIssue]:
        """Detect endpoint templates whose wait for the first byte exceeds the threshold.

        Judged on the p95 (max when n < 20) of wait time over responses that were not
        5xx. Time queued in the browser is not the server's, and failed requests are
        reported as failures, so neither makes an endpoint "slow".
        """
        issues: list[DetectedIssue] = []
        for endpoint in endpoints:
            waits = endpoint.served_wait_timings
            value = tail_value(waits)
            severity = self.settings.wait_severity(endpoint.url_pattern, value)
            if waits.count == 0 or severity is None:
                continue
            label = tail_label(waits)
            issues.append(
                DetectedIssue(
                    issue_type=IssueType.SLOW_ENDPOINT,
                    severity=severity,
                    url=endpoint.url_pattern,
                    message=(
                        f"Slow endpoint: wait {label}={format_duration_ms(value)} "
                        f"(wait p50={format_duration_ms(known_ms(waits.p50))}, n={waits.count} "
                        "non-5xx responses; "
                        f"total incl. browser queueing {tail_label(endpoint.served_total_timings)}="
                        f"{format_duration_ms(tail_value(endpoint.served_total_timings))})"
                    ),
                    duration_ms=value,
                    timestamp=endpoint.last_seen,
                    details={
                        "method": endpoint.method,
                        "endpoint": urlparse(endpoint.url_pattern).path,
                        "count": waits.count,
                        "p50": waits.p50,
                        label: value,
                        "first_seen": endpoint.first_seen.isoformat(),
                        "last_seen": endpoint.last_seen.isoformat(),
                    },
                    domain=urlparse(endpoint.url_pattern).netloc,
                )
            )
        return issues

    QUEUE_HOLDER_LIMIT = 3

    def _queue_holders(
        self,
        blocked_entry: HarEntry,
        active_entries: list[tuple[datetime, datetime, float, HarEntry]],
        active_starts: list[datetime],
        prefix_max_end: list[datetime],
    ) -> str:
        """Longest active same-host requests occupying sockets while ``blocked_entry`` waited."""
        window_start = blocked_entry.started_date_time
        window_end = window_start + timedelta(milliseconds=blocked_entry.timings.blocked)
        right = bisect.bisect_left(active_starts, window_end)
        if right == 0 or prefix_max_end[right - 1] <= window_start:
            return ""
        # Scan backward only while prefix_max_end[idx] > window_start; keep top-K via heap.
        candidates: list[tuple[float, datetime, HarEntry]] = []
        for index in range(right - 1, -1, -1):
            if prefix_max_end[index] <= window_start:
                break
            _, active_end, active_ms, entry = active_entries[index]
            if entry is blocked_entry or active_end <= window_start:
                continue
            candidates.append((-active_ms, entry.started_date_time, entry))
        top = heapq.nsmallest(
            self.QUEUE_HOLDER_LIMIT, candidates, key=lambda item: (item[0], item[1])
        )
        return "; ".join(
            f"{e.request.method.upper()} {self.path_template(e.request.url)} "
            f"({format_duration_ms(e.time)})"
            for _, _, e in top
        )

    def _detect_blocking(self, entries: list[HarEntry]) -> list[DetectedIssue]:
        """Detect requests queued in the browser, naming what was in flight meanwhile."""
        blocked = [e for e in entries if e.timings.blocked > self.settings.blocking_ms]
        if not blocked:
            return []
        blocked_domains = {urlsplit(e.request.url).netloc for e in blocked}
        by_domain_active: dict[str, list[tuple[datetime, datetime, float, HarEntry]]] = defaultdict(
            list
        )
        for entry in entries:
            domain = urlsplit(entry.request.url).netloc
            if domain not in blocked_domains or entry.time <= 0 or self.is_served_locally(entry):
                continue
            active_start = entry.started_date_time + timedelta(
                milliseconds=max(entry.timings.blocked, 0.0)
            )
            by_domain_active[domain].append(
                (active_start, entry_end_time(entry), request_active_ms(entry), entry)
            )
        indexed: dict[
            str,
            tuple[list[tuple[datetime, datetime, float, HarEntry]], list[datetime], list[datetime]],
        ] = {}
        for domain, active_list in by_domain_active.items():
            active_list.sort(key=lambda item: item[0])
            starts = [item[0] for item in active_list]
            prefix_ends: list[datetime] = []
            running_max = active_list[0][1]
            for _, end_time, _, _ in active_list:
                running_max = max(running_max, end_time)
                prefix_ends.append(running_max)
            indexed[domain] = (active_list, starts, prefix_ends)

        issues: list[DetectedIssue] = []
        for entry in blocked:
            domain = urlsplit(entry.request.url).netloc
            details: dict[str, object] = {
                "phase": "blocked",
                "method": entry.request.method,
                "http_version": entry.http_version or "unknown",
            }
            if domain in indexed:
                active_list, starts, prefix_ends = indexed[domain]
                holders = self._queue_holders(entry, active_list, starts, prefix_ends)
                if holders:
                    details["in_flight_meanwhile"] = holders
            issues.append(
                DetectedIssue(
                    issue_type=IssueType.BLOCKING,
                    severity=IssueSeverity.MEDIUM,
                    url=entry.request.url,
                    message=f"Queued in the browser: {format_duration_ms(entry.timings.blocked)}",
                    duration_ms=entry.timings.blocked,
                    timestamp=entry.started_date_time,
                    details=details,
                    domain=domain,
                )
            )
            self._add_request_context(issues[-1].details, entry)
        return issues

    REDIRECT_MAX_HOP_GAP_MS = 60_000.0

    @staticmethod
    def _redirect_target(entry: HarEntry) -> str:
        raw_target = entry.response.redirect_url or response_header(entry, "location") or ""
        if not raw_target:
            return ""
        try:
            return urljoin(entry.request.url, raw_target).split("#", 1)[0]
        except ValueError:
            return ""

    def _link_redirects(self, sorted_entries: list[HarEntry]) -> dict[int, HarEntry]:
        """Map each redirect entry (by id) to the request that followed its redirect target."""
        by_url: dict[str, list[HarEntry]] = defaultdict(list)
        for entry in sorted_entries:
            by_url[entry.request.url.split("#", 1)[0]].append(entry)

        next_of: dict[int, HarEntry] = {}
        targeted: set[int] = set()
        positions = {id(entry): position for position, entry in enumerate(sorted_entries)}
        cursor: dict[str, int] = defaultdict(int)
        max_gap = timedelta(milliseconds=self.REDIRECT_MAX_HOP_GAP_MS)
        for entry in sorted_entries:
            if entry.response.status not in self.REDIRECT_STATUSES:
                continue
            target_url = self._redirect_target(entry)
            if not target_url:
                continue
            candidates = by_url.get(target_url, [])
            entry_pos = positions[id(entry)]
            entry_end = entry_end_time(entry) if entry.time >= 0 else entry.started_date_time
            index = cursor[target_url]
            while index < len(candidates) and positions[id(candidates[index])] <= entry_pos:
                index += 1
            cursor[target_url] = index
            for candidate in candidates[index:]:
                if id(candidate) in targeted or candidate.pageref != entry.pageref:
                    continue
                if candidate.started_date_time < entry.started_date_time:
                    continue
                if candidate.started_date_time - entry_end > max_gap:
                    break
                next_of[id(entry)] = candidate
                targeted.add(id(candidate))
                break
        return next_of

    def _detect_redirects(self, entries: list[HarEntry]) -> list[DetectedIssue]:
        """Detect redirect chains (>= N hops) and loops by following ``redirectURL``/``Location``.

        A single redirect is normal; only chains at or above the configured hop count
        (unless every hop matches an expected rule) and loops (a URL revisited within
        one chain) are reported.
        """
        sorted_entries = sorted(entries, key=lambda e: (e.started_date_time, e.entry_index))
        next_of = self._link_redirects(sorted_entries)
        targeted_ids = {id(target) for target in next_of.values()}

        issues: list[DetectedIssue] = []
        for start in sorted_entries:
            if id(start) in targeted_ids:
                continue
            start_url = start.request.url.split("#", 1)[0]
            if id(start) not in next_of:
                if (
                    start.response.status in self.REDIRECT_STATUSES
                    and self._redirect_target(start) == start_url
                ):
                    pass  # 1-hop self-redirect loop
                else:
                    continue
            chain = [start]
            seen_urls = {start_url}
            is_loop = False
            current = start
            while id(current) in next_of:
                current = next_of[id(current)]
                chain.append(current)
                current_url = current.request.url.split("#", 1)[0]
                if current_url in seen_urls:
                    is_loop = True
                seen_urls.add(current_url)
            if current.response.status in self.REDIRECT_STATUSES:
                target = self._redirect_target(current)
                if target:
                    is_loop = is_loop or target in seen_urls

            confirmed = classify_network_error(current) == "too_many_redirects"
            ended_cleanly = (
                classify_network_error(current) is None
                and HTTP_STATUS_OK <= current.response.status < HTTP_STATUS_MULTIPLE_CHOICES
            )
            is_loop = confirmed or (is_loop and not ended_cleanly)
            redirect_hops = [e for e in chain if e.response.status in self.REDIRECT_STATUSES]
            all_hops_expected = all(self.is_expected(e) for e in redirect_hops)
            if not is_loop and (
                len(redirect_hops) < self.settings.redirect_chain_min_hops or all_hops_expected
            ):
                continue

            chain_ms = (entry_end_time(chain[-1]) - start.started_date_time).total_seconds() * 1000
            issue_type = IssueType.REDIRECT_LOOP if is_loop else IssueType.REDIRECT_CHAIN
            kind = (
                ("Confirmed redirect failure" if confirmed else "Suspected redirect loop")
                if is_loop
                else "Redirect chain"
            )
            issues.append(
                DetectedIssue(
                    issue_type=issue_type,
                    severity=IssueSeverity.HIGH
                    if is_loop
                    and (confirmed or len(redirect_hops) >= self.settings.redirect_chain_min_hops)
                    else IssueSeverity.MEDIUM
                    if is_loop
                    else IssueSeverity.LOW,
                    url=start.request.url,
                    message=(
                        f"{kind}: {len(redirect_hops)} hop(s) over {format_duration_ms(chain_ms)}"
                    ),
                    duration_ms=chain_ms,
                    timestamp=start.started_date_time,
                    details={
                        "method": start.request.method,
                        "confirmed": confirmed,
                        "hops": len(redirect_hops),
                        "chain": [f"{e.response.status} {e.request.url}" for e in chain],
                    },
                    domain=urlparse(start.request.url).netloc,
                )
            )
            self._add_request_context(issues[-1].details, start)
        return issues

    # -------------------------------------------------------------------------
    # Timeout clusters
    # -------------------------------------------------------------------------

    TIMEOUT_CLUSTER_MIN_MS = 100.0
    HTTP_STATUS_REQUEST_TIMEOUT = 408

    def _detect_timeout_clusters(self, entries: list[HarEntry]) -> list[TimeoutCluster]:
        """Find similar failure durations per host and evidence category.

        Prefer recorded browser wait on a 5xx. Otherwise compare total minus recorded
        queueing, which can include DNS, connection setup, upload and download.
        """
        populations: dict[tuple[str, str, str], list[HarEntry]] = defaultdict(list)
        for entry in entries:
            if (
                self._cluster_duration_ms(entry) < self.TIMEOUT_CLUSTER_MIN_MS
                or self.is_expected(entry)
                or self.is_served_locally(entry)
            ):
                continue
            category = classify_network_error(entry)
            if category in ("blocked_by_client", "blocked_by_page_policy", "not_sent"):
                continue
            if (
                entry.response.status != 0
                and entry.response.status < self.HTTP_STATUS_SERVER_ERROR_MIN
                and entry.response.status != self.HTTP_STATUS_REQUEST_TIMEOUT
                and category != "truncated_response"
            ):
                continue
            kind = self._timeout_cluster_kind([entry])
            basis = self._cluster_basis(entry)
            populations[(urlsplit(entry.request.url).netloc, kind, basis)].append(entry)
        tolerance = self.settings.timeout_cluster_tolerance_pct / 100
        min_requests = self.settings.timeout_cluster_min_requests
        clusters: list[TimeoutCluster] = []
        for population in populations.values():
            failed = sorted(population, key=self._cluster_duration_ms)
            start_index = 0
            while start_index < len(failed):
                end_index = start_index
                limit = self._cluster_duration_ms(failed[start_index]) * (1 + tolerance)
                while (
                    end_index + 1 < len(failed)
                    and self._cluster_duration_ms(failed[end_index + 1]) <= limit
                ):
                    end_index += 1
                size = end_index - start_index + 1
                if size >= min_requests:
                    if start_index + 1 < len(failed):
                        next_end = start_index + 1
                        next_limit = self._cluster_duration_ms(failed[start_index + 1]) * (
                            1 + tolerance
                        )
                        while (
                            next_end + 1 < len(failed)
                            and self._cluster_duration_ms(failed[next_end + 1]) <= next_limit
                        ):
                            next_end += 1
                        if next_end - (start_index + 1) + 1 > size:
                            start_index += 1
                            continue
                    members = failed[start_index : end_index + 1]
                    cluster = self._build_timeout_cluster(members, tolerance, min_requests)
                    if cluster:
                        clusters.append(cluster)
                        start_index = end_index + 1
                        continue
                start_index += 1
        return sorted(
            clusters,
            key=lambda cluster: (
                -cluster.request_count,
                cluster.median_ms,
                tuple(cluster.endpoints),
            ),
        )

    CLUSTER_BASIS_WAIT = "wait"
    CLUSTER_BASIS_ACTIVE = "total minus queue"

    def _cluster_basis(self, entry: HarEntry) -> str:
        has_wait = (
            entry.response.status >= self.HTTP_STATUS_SERVER_ERROR_MIN
            or entry.response.status == self.HTTP_STATUS_REQUEST_TIMEOUT
        ) and entry.timings.wait >= 0
        return self.CLUSTER_BASIS_WAIT if has_wait else self.CLUSTER_BASIS_ACTIVE

    def _cluster_duration_ms(self, entry: HarEntry) -> float:
        if self._cluster_basis(entry) == self.CLUSTER_BASIS_WAIT:
            return entry.timings.wait
        return request_active_ms(entry) if entry.time >= 0 else -1.0

    def _timeout_cluster_kind(self, members: list[HarEntry]) -> str:
        """Name the observed evidence, without inferring a timeout from any 5xx."""
        if all(
            member.response.status
            in (HTTP_STATUS_GATEWAY_TIMEOUT, self.HTTP_STATUS_REQUEST_TIMEOUT)
            for member in members
        ):
            return "gateway"
        if all(member.response.status == HTTP_STATUS_BAD_GATEWAY for member in members):
            return "proxy_502"
        if all(classify_network_error(member) == "aborted" for member in members):
            return "client_cancel"
        if all(
            classify_network_error(member) in ("timed_out", "truncated_response")
            for member in members
        ):
            return "network"
        return "failure"

    def _build_timeout_cluster(
        self, members: list[HarEntry], tolerance: float, min_requests: int
    ) -> TimeoutCluster | None:
        """Return a cluster when members are numerous enough and have positive durations."""
        if len(members) < min_requests:
            return None
        durations = [self._cluster_duration_ms(m) for m in members]
        median_ms = statistics.median(durations)
        median_s = median_ms / 1000
        if median_ms <= 0:
            return None

        status_codes: dict[int, int] = defaultdict(int)
        endpoint_counts: dict[str, int] = defaultdict(int)
        for member in members:
            status_codes[member.response.status] += 1
            endpoint_counts[
                f"{member.request.method.upper()} {self.endpoint_key(member.request.url)}"
            ] += 1

        matching_settings = [
            describe_fact(fact)
            for fact in self.config_facts
            if timeout_fact_applies_to_response_wait(fact)
            and (fact_seconds := timeout_fact_seconds(fact)) is not None
            and abs(fact_seconds - median_s) <= fact_seconds * tolerance
        ]
        proxy_reasons: dict[str, int] = defaultdict(int)
        for member in members:
            fingerprint = error_fingerprint(member)
            if fingerprint and fingerprint.proxy_reason:
                proxy_reasons[fingerprint.proxy_reason] += 1
        return TimeoutCluster(
            kind=self._timeout_cluster_kind(members),
            basis=self._cluster_basis(members[0]),
            proxy_reasons=dict(sorted(proxy_reasons.items())),
            max_queued_ms=max(max(m.timings.blocked, 0.0) for m in members),
            request_count=len(members),
            min_ms=min(durations),
            max_ms=max(durations),
            median_ms=median_ms,
            status_codes=dict(sorted(status_codes.items())),
            endpoints=dict(sorted(endpoint_counts.items(), key=lambda kv: (-kv[1], kv[0]))),
            first_seen=min(m.started_date_time for m in members),
            last_seen=max(m.started_date_time for m in members),
            matching_settings=matching_settings,
            member_entry_indexes={m.entry_index for m in members if m.entry_index},
        )

    def _add_request_context(self, details: dict[str, object], entry: HarEntry) -> None:
        """Add the referer hostname and correlation IDs (log lookup keys) when present."""
        details["entry_index"] = entry.entry_index
        details["endpoint"] = self.path_template(entry.request.url)
        if (sent_at := request_sent_time(entry)) is not None:
            details["sent_at"] = sent_at
        if entry.server_ip_address:
            details["server_ip"] = entry.server_ip_address
        details["duration_source"] = entry.duration_source
        if entry.timing_warnings:
            details["timing_warnings"] = "; ".join(entry.timing_warnings)
        referer_hostname = self._extract_referer_hostname(entry)
        if referer_hostname:
            details["referer_hostname"] = referer_hostname
        correlation = correlation_headers(entry)
        if correlation:
            details["correlation"] = ", ".join(
                f"{name}={value}" for name, value in sorted(correlation.items())
            )

    def _extract_referer_hostname(self, entry: HarEntry) -> str:
        """Extract referer hostname from request headers."""
        for header in entry.request.headers:
            if header.name.lower() == "referer":
                try:
                    return urlparse(header.value).hostname or ""
                except ValueError:
                    return ""
        return ""

    def _compute_referer_hostnames(self, entries: list[HarEntry]) -> dict[str, int]:
        """Compute counts of referer hostnames from request headers."""
        counts: dict[str, int] = defaultdict(int)
        for entry in entries:
            hostname = self._extract_referer_hostname(entry)
            if hostname:
                counts[hostname] += 1
        return dict(sorted(counts.items(), key=lambda kv: (-kv[1], kv[0])))

    def _get_content_type(self, entry: HarEntry) -> str:
        """Content type from the header, else ``content.mimeType``, else ``unknown``."""
        return response_content_type(entry) or "unknown"

    def _compute_service_failures(self, entries: list[HarEntry]) -> list[ServiceFailureStats]:
        """Compute backend/API service health grouped by (domain, method, path template).

        Expected responses (e.g. SAS Logon 401) and aborted requests are counted
        separately and never as failures.
        """
        by_service: dict[tuple[str, str, str], list[HarEntry]] = defaultdict(list)

        for entry in entries:
            domain = urlsplit(entry.request.url).netloc
            path = self.path_template(entry.request.url)
            by_service[(domain, entry.request.method.upper(), path)].append(entry)

        results: list[ServiceFailureStats] = []
        for (domain, method, path), reqs in by_service.items():
            status_codes: dict[int, int] = defaultdict(int)
            outcomes: dict[RequestOutcome, int] = defaultdict(int)
            duration_exceeded_count = 0
            confirmed_network_error_count = 0
            problem_count = 0
            for r in reqs:
                status_codes[r.response.status] += 1
                outcome = self.outcome(r)
                outcomes[outcome] += 1
                if (
                    outcome == RequestOutcome.NETWORK_ERROR
                    and classify_network_error(r) != "no_response"
                ):
                    confirmed_network_error_count += 1
                over_duration = (
                    outcome not in (RequestOutcome.ABORTED, RequestOutcome.EXPECTED)
                    and r.time > self.settings.duration_exceeded_ms
                )
                duration_exceeded_count += over_duration
                problem_count += outcome in PROBLEM_OUTCOMES or over_duration

            measured = [r for r in reqs if self.is_latency_sample(r)]
            results.append(
                ServiceFailureStats(
                    domain=domain,
                    method=method,
                    path=path,
                    request_count=len(reqs),
                    success_count=outcomes[RequestOutcome.SUCCESS],
                    status_4xx_count=outcomes[RequestOutcome.CLIENT_ERROR],
                    status_5xx_count=outcomes[RequestOutcome.SERVER_ERROR],
                    network_error_count=outcomes[RequestOutcome.NETWORK_ERROR],
                    confirmed_network_error_count=confirmed_network_error_count,
                    duration_exceeded_count=duration_exceeded_count,
                    status_codes=dict(status_codes),
                    timings=self._compute_timing_stats([r.time for r in measured]),
                    ttfb_timings=self._compute_timing_stats(
                        [r.timings.wait for r in measured if r.timings.wait >= 0]
                    ),
                    network_total_timings=self._compute_timing_stats(
                        [
                            total
                            for total in (self._network_total(r) for r in measured)
                            if total is not None
                        ]
                    ),
                    first_seen=min(r.started_date_time for r in reqs),
                    last_seen=max(r.started_date_time for r in reqs),
                    aborted_count=outcomes[RequestOutcome.ABORTED],
                    expected_count=outcomes[RequestOutcome.EXPECTED],
                    problem_count=problem_count,
                )
            )

        def sort_key(s: ServiceFailureStats) -> tuple[int, float, int, str, str]:
            return (-int(s.is_outage), -s.problem_rate, -s.request_count, s.path, s.method)

        return sorted(results, key=sort_key)

    # -------------------------------------------------------------------------
    # Infrastructure Diagnostic Methods
    # -------------------------------------------------------------------------

    def _compute_server_ips_by_domain(self, entries: list[HarEntry]) -> dict[str, list[str]]:
        """Group unique server IP addresses by domain."""
        by_domain: dict[str, set[str]] = defaultdict(set)
        for entry in entries:
            if entry.server_ip_address:
                domain = urlparse(entry.request.url).netloc
                by_domain[domain].add(entry.server_ip_address)
        return {domain: sorted(ips) for domain, ips in sorted(by_domain.items())}

    def _compute_http_version_distribution(self, entries: list[HarEntry]) -> dict[str, int]:
        """Count HTTP version distribution across all requests."""
        distribution: dict[str, int] = defaultdict(int)
        for entry in entries:
            response_version = normalize_http_version(entry.response.http_version)
            if response_version:
                version = response_version
            elif entry.response.status == 0:
                version = "none (no response)"
            elif entry.http_version:
                version = entry.http_version
            else:
                version = "not recorded"
            distribution[version] += 1
        # Sort by count descending, then alphabetically
        return dict(sorted(distribution.items(), key=lambda kv: (-kv[1], kv[0])))

    def _compute_large_request_bodies(
        self, entries: list[HarEntry], limit: int = 20
    ) -> tuple[list[LargeRequestBody], int]:
        """Requests whose body exceeds the large-request-body threshold, largest first."""
        large_bodies: list[LargeRequestBody] = []

        for entry in entries:
            body_bytes = entry.request.body_bytes
            if body_bytes > self.settings.large_request_body_bytes:
                content_type = next(
                    (h.value for h in entry.request.headers if h.name.lower() == "content-type"),
                    "unknown",
                )
                if entry.request.post_data:
                    content_type = entry.request.post_data.mime_type or content_type

                note = ""
                if (
                    content_type.lower().startswith(FORM_URLENCODED)
                    and body_bytes > TOMCAT_MAX_POST_SIZE_BYTES
                ):
                    note = "form body over 2 MiB. Check the configured form parsing limit"
                elif entry.response.status == HTTP_STATUS_PAYLOAD_TOO_LARGE:
                    note = "rejected with 413: compare body limits at the proxy and application"
                large_bodies.append(
                    LargeRequestBody(
                        url=entry.request.url,
                        method=entry.request.method,
                        body_size_bytes=body_bytes,
                        content_type=content_type,
                        timestamp=entry.started_date_time,
                        status=entry.response.status,
                        note=note,
                    )
                )

        ordered = sorted(large_bodies, key=lambda x: -x.body_size_bytes)
        return ordered[:limit], len(ordered)

    def _compute_connection_reuse_stats(
        self, entries: list[HarEntry]
    ) -> ConnectionReuseStats | None:
        """Analyze connection ID reuse efficiency over network requests.

        Returns None when too few network entries carry a ``connection`` ID to judge reuse.
        """
        network_entries = [
            e
            for e in entries
            if not self.is_served_locally(e)
            and classify_network_error(e)
            not in (PRE_SEND_ERROR_CATEGORIES | INFORMATIONAL_ERROR_CATEGORIES)
        ]
        if not network_entries:
            return None

        entries_with_connection_id = [e for e in network_entries if e.connection]
        connection_id_coverage = len(entries_with_connection_id) / len(network_entries)
        if connection_id_coverage < self.CONNECTION_ID_MIN_COVERAGE:
            return None

        total_requests = len(entries_with_connection_id)
        unique_connections = len({e.connection for e in entries_with_connection_id})
        return ConnectionReuseStats(
            total_requests=total_requests,
            unique_connections=unique_connections,
            reuse_ratio=total_requests / unique_connections,
        )

    @staticmethod
    def _host_connection_stats(measured: list[HarEntry]) -> list[HostConnectionStats]:
        """Per host: how many network-answered requests had to open a new connection.

        A request that spent time in ``connect`` opened a connection; reused connections
        record no connect time. Only requests with recorded timings are counted.
        """
        by_domain: dict[str, list[HarEntry]] = defaultdict(list)
        for entry in measured:
            if entry.timings.wait >= 0:
                by_domain[urlparse(entry.request.url).netloc].append(entry)
        stats = [
            HostConnectionStats(
                domain=domain,
                network_request_count=len(domain_entries),
                new_connection_count=sum(1 for e in domain_entries if e.timings.connect > 0),
                connection_close_count=sum(
                    1
                    for e in domain_entries
                    if "close" in (response_header(e, "connection") or "").lower()
                ),
            )
            for domain, domain_entries in by_domain.items()
        ]
        return sorted(stats, key=lambda h: (-h.new_connection_ratio, h.domain))

    # -------------------------------------------------------------------------
    # Error origin, clock offset, backend node
    # -------------------------------------------------------------------------

    NO_HEADER = "(none)"
    FAST_ERROR_MS = 1_000
    STATUS_HINTS: dict[int, str] = {  # noqa: RUF012 - read-only lookup table
        500: (
            "the responding server encountered an unexpected condition; correlate proxy "
            "and application logs before identifying the failing tier"
        ),
        502: (
            "a gateway reports an invalid or missing upstream response. For example, "
            "an upstream status-line read failure can produce 502, "
            "including on timeout. Check the proxy error log for the actual failure."
        ),
        503: (
            "the responding server was temporarily unable to handle the request. Check "
            "Retry-After, proxy worker state, and application logs. If saturation "
            "is suspected, check executor utilization and connector connection counts."
        ),
        504: (
            "a proxy stopped waiting for the backend; compare the wait with the proxy's "
            "read timeout or load balancer idle timeout. Inactivity "
            "timers measure time without data from the backend, not total request time"
        ),
    }

    def _origin_reading(
        self, error_servers: dict[str, int], success_servers: dict[str, int]
    ) -> str:
        """Say what the Server headers on errors vs successes are consistent with."""
        if not success_servers:
            return "no successful responses from this host to compare with"
        error_names, success_names = set(error_servers), set(success_servers)
        if error_names == {self.NO_HEADER} and success_names == {self.NO_HEADER}:
            return "no Server header on errors or successes; headers do not show the tier"
        if error_names <= success_names:
            return "same Server header as successful responses; it does not separate the tiers"
        if error_names.isdisjoint(success_names):
            return (
                "Server header differs from successful responses; consistent with the "
                "errors being produced by a different tier (proxy or load balancer) "
                "than the one answering successes"
            )
        return (
            "some errors carry a Server header not seen on successes; more than one "
            "tier may be producing them"
        )

    def _error_origins(self, entries: list[HarEntry]) -> list[ErrorOrigin]:
        """For each host and 5xx status, compare response headers with the successes."""
        errors: dict[tuple[str, int], list[HarEntry]] = defaultdict(list)
        host_successes: dict[str, list[HarEntry]] = defaultdict(list)
        endpoint_successes: dict[tuple[str, str, str], list[HarEntry]] = defaultdict(list)
        for entry in entries:
            domain = urlparse(entry.request.url).netloc
            outcome = self.outcome(entry)
            if outcome == RequestOutcome.SERVER_ERROR:
                errors[(domain, entry.response.status)].append(entry)
            elif outcome == RequestOutcome.SUCCESS and not self.is_served_locally(entry):
                host_successes[domain].append(entry)
                endpoint_successes[
                    domain, entry.request.method.upper(), self.path_template(entry.request.url)
                ].append(entry)

        origins: list[ErrorOrigin] = []
        for (domain, status), members in sorted(errors.items()):
            error_servers: dict[str, int] = defaultdict(int)
            content_types: dict[str, int] = defaultdict(int)
            fingerprints: dict[str, int] = defaultdict(int)
            exceptions: dict[str, int] = defaultdict(int)
            body_fingerprint_count = 0
            for member in members:
                error_servers[response_header(member, "server") or self.NO_HEADER] += 1
                content_type = response_content_type(member).split(";", 1)[0] or self.NO_HEADER
                content_types[content_type] += 1
                fingerprint = error_fingerprint(member)
                if fingerprint and fingerprint.responder:
                    responder = fingerprint.responder
                    if fingerprint.proxy_reason:
                        responder += f': "{fingerprint.proxy_reason}"'
                    fingerprints[responder] += 1
                    body_fingerprint_count += fingerprint.source == "body"
                if fingerprint and fingerprint.exception:
                    exceptions[fingerprint.root_cause or fingerprint.exception] += 1
            # Compare with successes on the failing endpoints first: static files and
            # API calls of one host are often answered by different tiers.
            same_endpoint = [
                success
                for method, path in sorted(
                    {(m.request.method.upper(), self.path_template(m.request.url)) for m in members}
                )
                for success in endpoint_successes.get((domain, method, path), [])
            ]
            compared = same_endpoint or host_successes[domain]
            comparison_scope = (
                "successes on the same endpoint(s)"
                if same_endpoint
                else "host-wide successes (the failing endpoint(s) had none)"
            )
            success_servers: dict[str, int] = defaultdict(int)
            for success in compared:
                success_servers[response_header(success, "server") or self.NO_HEADER] += 1
            reading = self._origin_reading(error_servers, success_servers)
            named = ", ".join(f"{name} ({count})" for name, count in sorted(fingerprints.items()))
            if body_fingerprint_count:
                reading = f"error-page text or headers suggest these responders: {named}"
            elif fingerprints:
                reading += f"; headers point at: {named}"
            waits = [m.timings.wait for m in members if m.timings.wait >= 0]
            median_active_ms = statistics.median(waits) if waits else -1.0
            hint = self.STATUS_HINTS.get(status, "")
            origins.append(
                ErrorOrigin(
                    domain=domain,
                    status=status,
                    count=len(members),
                    median_active_ms=median_active_ms,
                    error_servers=dict(sorted(error_servers.items())),
                    success_servers=dict(sorted(success_servers.items())),
                    error_content_types=dict(sorted(content_types.items())),
                    via_count=sum(1 for m in members if response_header(m, "via")),
                    reading=reading,
                    status_hint=hint,
                    comparison_scope=comparison_scope,
                    fingerprints=dict(sorted(fingerprints.items())),
                    exceptions=dict(sorted(exceptions.items())),
                )
            )
        return origins

    CLOCK_OFFSET_MIN_SAMPLES = 3

    def _clock_offsets(self, measured: list[HarEntry]) -> list[HostClockOffset]:
        """Server clock minus browser clock per host, from ``Date`` response headers.

        Each sample is the Date header minus the moment the response headers arrived
        (start + blocked + dns + connect + send + wait). Responses carrying ``Age`` were
        served by an intermediary cache with an old Date and are skipped.
        """
        samples: dict[str, list[float]] = defaultdict(list)
        date_servers: dict[str, dict[str, int]] = defaultdict(lambda: defaultdict(int))
        for entry in measured:
            date_value = response_header(entry, "date")
            if not date_value or response_header(entry, "age"):
                continue
            try:
                server_time = parsedate_to_datetime(date_value)
            except TypeError, ValueError:
                continue
            if server_time.tzinfo is None:
                server_time = server_time.replace(tzinfo=UTC)
            if (headers_arrived := response_headers_time(entry)) is None:
                continue
            domain = urlparse(entry.request.url).netloc
            samples[domain].append((server_time - headers_arrived).total_seconds())
            date_servers[domain][response_header(entry, "server") or self.NO_HEADER] += 1
        return [
            HostClockOffset(
                domain=domain,
                median_seconds=statistics.median(values),
                sample_count=len(values),
                date_servers=dict(sorted(date_servers[domain].items())),
            )
            for domain, values in sorted(samples.items())
            if len(values) >= self.CLOCK_OFFSET_MIN_SAMPLES
        ]

    @staticmethod
    def backend_node(entry: HarEntry) -> tuple[str, str] | None:
        """Return (value, source) for a routing or responder hint, if visible.

        Evidence from the response comes first: the route in a ``JSESSIONID`` or
        ``ROUTEID`` the response sets, then ``X-Served-By``. A route in the request's
        ``Cookie`` only says where the session is pinned (after a failover the node that
        answered differs), so it is used last and labelled as such. The route is
        everything after the first dot of the session ID; the ID itself is never
        returned. A header naming several different routes (one session cookie per
        application path) is ambiguous and is not used.
        """
        set_cookies = header_values(entry.response.headers, "set-cookie")
        for pattern, source in (
            (JSESSIONID_ROUTE_RE, "JSESSIONID route (Set-Cookie)"),
            (ROUTEID_RE, "ROUTEID (Set-Cookie)"),
        ):
            routes = routes_in(pattern, set_cookies)
            if len(routes) == 1:
                return routes[0], source
            if len(routes) > 1:
                return None
        served_by = (response_header(entry, "x-served-by") or "").strip()
        if served_by:
            return served_by, "X-Served-By"
        request_cookies = header_values(entry.request.headers, "cookie")
        for pattern, source in (
            (JSESSIONID_ROUTE_RE, "session pinned to (request JSESSIONID)"),
            (ROUTEID_RE, "session pinned to (request ROUTEID)"),
        ):
            routes = routes_in(pattern, request_cookies)
            if len(routes) == 1:
                return routes[0], source
            if len(routes) > 1:
                return None
        return None

    @staticmethod
    def backend_node_is_ambiguous(entry: HarEntry) -> bool:
        """True when the only routing evidence names several different routes."""
        if HarAnalyzer.backend_node(entry) is not None:
            return False
        cookies = [
            *header_values(entry.response.headers, "set-cookie"),
            *header_values(entry.request.headers, "cookie"),
        ]
        return any(
            len(routes_in(pattern, cookies)) > 1 for pattern in (JSESSIONID_ROUTE_RE, ROUTEID_RE)
        )

    def _responder_hint(self, entry: HarEntry) -> str:
        """Read a captured response hint only when there is network-response evidence."""
        if (
            entry.response.status == 0
            or self.is_served_locally(entry)
            or self.is_cache_source_unknown(entry)
        ):
            return ""
        return (response_header(entry, "x-served-by") or "").strip()

    def _backend_nodes(self, entries: list[HarEntry]) -> list[BackendNodeStats]:
        """Count observed response header values without treating them as Tomcat nodes."""
        by_node: dict[tuple[str, str], list[HarEntry]] = defaultdict(list)
        for entry in entries:
            responder = self._responder_hint(entry)
            if responder:
                by_node[urlsplit(entry.request.url).netloc, responder].append(entry)
        nodes: list[BackendNodeStats] = []
        for (domain, node_name), members in sorted(by_node.items()):
            outcomes = [self.outcome(m) for m in members]
            nodes.append(
                BackendNodeStats(
                    domain=domain,
                    node=node_name,
                    source="X-Served-By",
                    request_count=len(members),
                    server_error_count=outcomes.count(RequestOutcome.SERVER_ERROR),
                    network_error_count=outcomes.count(RequestOutcome.NETWORK_ERROR),
                    timings=self._compute_timing_stats(
                        [m.time for m in members if self.is_latency_sample(m)]
                    ),
                )
            )
        return nodes

    def _compute_time_gaps(
        self, entries: list[HarEntry], limit: int = 20
    ) -> tuple[list[TimeGap], int, int]:
        """Find idle periods where no request was in flight; return (gaps, not judged).

        The gap before a request is measured from the latest end time (start + time) of
        all earlier requests, so time spent waiting on a long request is not reported as
        idle. A request of unknown duration may still have been running, so a gap that
        follows one is not judged (and is counted) through the end of the capture.
        """
        if len(entries) < self.MIN_ENTRIES_FOR_GAP_ANALYSIS:
            return [], 0, 0

        sorted_entries = sorted(entries, key=lambda e: e.started_date_time)

        gaps: list[TimeGap] = []
        unknown_count = 0
        latest_finishing_entry = sorted_entries[0]
        latest_end = entry_end_time(latest_finishing_entry)
        end_is_unknown = latest_finishing_entry.time < 0
        for curr_entry in sorted_entries[1:]:
            gap_ms = (curr_entry.started_date_time - latest_end).total_seconds() * 1000

            if gap_ms > self.settings.idle_gap_ms:
                if end_is_unknown:
                    unknown_count += 1
                else:
                    gaps.append(
                        TimeGap(
                            gap_duration_ms=gap_ms,
                            before_url=latest_finishing_entry.request.url,
                            after_url=curr_entry.request.url,
                            before_timestamp=latest_end,
                            after_timestamp=curr_entry.started_date_time,
                        )
                    )

            curr_end = entry_end_time(curr_entry)
            if curr_entry.time < 0:
                end_is_unknown = True
            if curr_end > latest_end:
                latest_end = curr_end
                latest_finishing_entry = curr_entry

        ordered = sorted(gaps, key=lambda x: -x.gap_duration_ms)
        return ordered[:limit], unknown_count, len(ordered)

    # -------------------------------------------------------------------------
    # Session continuity
    # -------------------------------------------------------------------------

    _LOGIN_PATH_RE = re.compile(
        r"(?:^|/)(?:saslogon|login|signin|sign-in|sso|saml|cas|oauth2?/authorize)(?:/|$|\.)",
        re.IGNORECASE,
    )

    @classmethod
    def _is_login_path(cls, path: str) -> bool:
        return bool(cls._LOGIN_PATH_RE.search(path))

    def _session_event(  # noqa: PLR0913 - structured session event fields
        self,
        kind: str,
        entry: HarEntry,
        detail: str,
        timestamp: datetime,
        *,
        idle_seconds: float | None = None,
        cookie_scope: str = "",
    ) -> SessionEvent:
        """Build an event with its browser timestamp and any measured host gap."""
        return SessionEvent(
            kind=kind,
            domain=urlsplit(entry.request.url).netloc,
            timestamp=timestamp,
            entry_index=entry.entry_index,
            request=f"{entry.request.method.upper()} {self.path_template(entry.request.url)}",
            detail=detail,
            idle_seconds=idle_seconds,
            cookie_scope=cookie_scope,
        )

    def _session_events(self, entries: list[HarEntry]) -> list[SessionEvent]:
        """Detect login redirects and compare observed updates within each cookie scope."""
        events: list[SessionEvent] = []
        first_app_response: dict[str, datetime] = {}
        last_end: dict[str, datetime] = {}
        for entry in sorted(entries, key=lambda e: (e.started_date_time, e.entry_index)):
            parts = urlsplit(entry.request.url)
            domain, path = parts.netloc, parts.path or "/"

            target = entry.response.redirect_url or response_header(entry, "location") or ""
            target_path = ""
            if target:
                try:
                    target_path = urlsplit(urljoin(entry.request.url, target)).path
                except ValueError:
                    target_path = ""
            if (
                entry.response.status in self.REDIRECT_STATUSES
                and target_path
                and not self._is_login_path(path)
                and self._is_login_path(target_path)
                and domain in first_app_response
                and first_app_response[domain] <= entry.started_date_time
                and not self.is_served_locally(entry)
            ):
                gap_seconds = (
                    max((entry.started_date_time - last_end[domain]).total_seconds(), 0.0)
                    if domain in last_end
                    else None
                )
                events.append(
                    self._session_event(
                        "login_redirect",
                        entry,
                        f"answered {entry.response.status} to the login page",
                        entry.started_date_time,
                        idle_seconds=gap_seconds,
                    )
                )

            if (
                self.outcome(entry) == RequestOutcome.SUCCESS
                and HTTP_STATUS_OK <= entry.response.status < HTTP_STATUS_MULTIPLE_CHOICES
                and not self._is_login_path(path)
                and not is_static_path(path)
                and not self.is_served_locally(entry)
                and not self.is_cache_source_unknown(entry)
            ):
                first_byte_at = response_headers_time(entry)
                if first_byte_at is not None or entry.time >= 0:
                    observed_at = first_byte_at or entry_end_time(entry)
                    first_app_response[domain] = min(
                        observed_at, first_app_response.get(domain, observed_at)
                    )
            if (
                entry.time >= 0
                and not self.is_served_locally(entry)
                and classify_network_error(entry)
                not in (PRE_SEND_ERROR_CATEGORIES | INFORMATIONAL_ERROR_CATEGORIES)
            ):
                end = entry_end_time(entry)
                if domain not in last_end or end > last_end[domain]:
                    last_end[domain] = end
        events.extend(self._session_cookie_events(entries))
        return sorted(events, key=lambda event: (event.timestamp, event.entry_index))

    def _session_cookie_events(self, entries: list[HarEntry]) -> list[SessionEvent]:
        """Compare cookie observations in response order because requests can overlap."""
        observations = [
            (response_headers_time(entry) or entry_end_time(entry), entry, updates)
            for entry in entries
            if entry.response.status
            and not self.is_served_locally(entry)
            and (updates := session_cookie_updates(entry))
        ]
        events: list[SessionEvent] = []
        session_values: dict[tuple[str, str], str] = {}
        for timestamp, entry, updates in sorted(
            observations, key=lambda sample: (sample[0], sample[1].entry_index)
        ):
            for cookie_domain, cookie_path, session_value in updates:
                scope = (cookie_domain, cookie_path)
                previous = session_values.get(scope)
                if not session_value:
                    session_values.pop(scope, None)
                    continue
                session_values[scope] = session_value
                if previous is None:
                    continue
                cookie_label = f"session cookie for path {cookie_path}"
                previous_id, _, previous_route = previous.partition(".")
                session_id, _, route = session_value.partition(".")
                if session_id != previous_id:
                    events.append(
                        self._session_event(
                            "reissued",
                            entry,
                            f"{cookie_label} value changed",
                            timestamp,
                            cookie_scope=cookie_domain,
                        )
                    )
                elif session_value == previous:
                    events.append(
                        self._session_event(
                            "cookie_refreshed",
                            entry,
                            f"{cookie_label} was set again",
                            timestamp,
                            cookie_scope=cookie_domain,
                        )
                    )
                if (
                    previous_route != route
                    and SESSION_ROUTE_RE.fullmatch(previous_route)
                    and SESSION_ROUTE_RE.fullmatch(route)
                ):
                    events.append(
                        self._session_event(
                            "route_changed",
                            entry,
                            f"{cookie_label} route changed from {previous_route} to {route}",
                            timestamp,
                            cookie_scope=cookie_domain,
                        )
                    )
        return events

    # -------------------------------------------------------------------------
    # Host-wide stalls
    # -------------------------------------------------------------------------

    STALL_MIN_WAIT_MS = 2_000.0
    STALL_WAIT_RATIO = 5.0  # times the host's median wait
    STALL_RELEASE_WINDOW_MS = 250.0
    STALL_MIN_REQUESTS = 3
    STALL_MIN_ENDPOINTS = 2
    STALL_MIN_SENT_SPREAD_MS = 500.0
    STALL_MIN_HOST_SAMPLES = 5

    def _stall_events(self, measured: list[HarEntry]) -> list[StallEvent]:
        """Find requests sent at different times whose first bytes arrived together.

        Delayed requests across multiple endpoints whose responses arrive close together
        are candidates for investigating a shared delay.
        """
        by_domain: dict[str, list[tuple[datetime, datetime, HarEntry]]] = defaultdict(list)
        for entry in measured:
            sent_at = request_sent_time(entry)
            if sent_at is not None and entry.timings.wait >= 0:
                headers_at = sent_at + timedelta(milliseconds=entry.timings.wait)
                by_domain[urlsplit(entry.request.url).netloc].append((headers_at, sent_at, entry))

        events: list[StallEvent] = []
        window = timedelta(milliseconds=self.STALL_RELEASE_WINDOW_MS)
        for domain, host_entries in sorted(by_domain.items()):
            if len(host_entries) < self.STALL_MIN_HOST_SAMPLES:
                continue
            sorted_waits = sorted(e.timings.wait for _, _, e in host_entries)
            median_wait = percentile_sorted(sorted_waits, 50)
            baseline_wait = min(median_wait, sorted_waits[len(sorted_waits) // 4])
            threshold = max(self.STALL_MIN_WAIT_MS, self.STALL_WAIT_RATIO * baseline_wait)
            delayed = sorted(
                (sample for sample in host_entries if sample[2].timings.wait >= threshold),
                key=lambda sample: (sample[0], sample[2].entry_index),
            )
            start_index = 0
            while start_index < len(delayed):
                end_index = start_index
                release = delayed[start_index][0]
                while (
                    end_index + 1 < len(delayed) and delayed[end_index + 1][0] - release <= window
                ):
                    end_index += 1
                size = end_index - start_index + 1
                if start_index + 1 < len(delayed):
                    next_end = start_index + 1
                    next_release = delayed[start_index + 1][0]
                    while (
                        next_end + 1 < len(delayed)
                        and delayed[next_end + 1][0] - next_release <= window
                    ):
                        next_end += 1
                    if next_end - (start_index + 1) + 1 > size:
                        start_index += 1
                        continue
                samples = delayed[start_index : end_index + 1]
                members = [entry for _, _, entry in samples]
                sent_times = [sent_at for _, sent_at, _ in samples]
                sent_spread_ms = (max(sent_times) - min(sent_times)).total_seconds() * 1000
                endpoints = {
                    (m.request.method.upper(), self.path_template(m.request.url)) for m in members
                }
                if (
                    len(members) >= self.STALL_MIN_REQUESTS
                    and len(endpoints) >= self.STALL_MIN_ENDPOINTS
                    and sent_spread_ms >= self.STALL_MIN_SENT_SPREAD_MS
                ):
                    connections = {m.connection for m in members if m.connection}
                    events.append(
                        StallEvent(
                            domain=domain,
                            stall_start=min(sent_times),
                            release_time=release,
                            release_spread_ms=(samples[-1][0] - release).total_seconds() * 1000,
                            request_count=len(members),
                            endpoint_count=len(endpoints),
                            min_wait_ms=min(m.timings.wait for m in members),
                            max_wait_ms=max(m.timings.wait for m in members),
                            host_median_wait_ms=median_wait,
                            entry_indexes=sorted(m.entry_index for m in members),
                            connection_count=(
                                len(connections) if all(m.connection for m in members) else None
                            ),
                            http_versions=sorted({m.http_version or "unknown" for m in members}),
                        )
                    )
                    start_index = end_index + 1
                else:
                    start_index += 1
        return events

    # -------------------------------------------------------------------------
    # Timeline
    # -------------------------------------------------------------------------

    TIMELINE_BUCKET_CHOICES_SECONDS = (1, 5, 10, 30, 60, 300, 600, 1800, 3600, 21600, 86400)
    TIMELINE_MAX_BUCKETS = 30
    TIMELINE_MAX_HOSTS = 3
    TIMELINE_MIN_REQUESTS = 10

    def _timeline(
        self, entries: list[HarEntry], capture_start: datetime | None, capture_end: datetime | None
    ) -> tuple[list[TimelineBucket], int]:
        """Per-host activity in equal time buckets (by request start); (buckets, seconds)."""
        if not entries or capture_start is None or capture_end is None:
            return [], 0
        duration_seconds = (capture_end - capture_start).total_seconds()
        bucket_seconds = next(
            (
                choice
                for choice in self.TIMELINE_BUCKET_CHOICES_SECONDS
                if int(duration_seconds // choice) + 1 <= self.TIMELINE_MAX_BUCKETS
            ),
            self.TIMELINE_BUCKET_CHOICES_SECONDS[-1],
        )
        by_domain: dict[str, list[HarEntry]] = defaultdict(list)
        for entry in entries:
            by_domain[urlsplit(entry.request.url).netloc].append(entry)
        busiest = sorted(
            (item for item in by_domain.items() if len(item[1]) >= self.TIMELINE_MIN_REQUESTS),
            key=lambda item: (
                -int(
                    any(
                        self.outcome(e)
                        in (RequestOutcome.SERVER_ERROR, RequestOutcome.NETWORK_ERROR)
                        for e in item[1]
                    )
                ),
                -len(item[1]),
                item[0],
            ),
        )[: self.TIMELINE_MAX_HOSTS]

        buckets: list[TimelineBucket] = []
        for domain, host_entries in busiest:
            grouped: dict[int, list[HarEntry]] = defaultdict(list)
            for entry in host_entries:
                offset = (entry.started_date_time - capture_start).total_seconds()
                grouped[int(offset // bucket_seconds)].append(entry)
            for index, members in sorted(grouped.items()):
                outcomes = [self.outcome(m) for m in members]
                waits = sorted(
                    m.timings.wait
                    for m in members
                    if m.timings.wait >= 0 and self.is_latency_sample(m)
                )
                buckets.append(
                    TimelineBucket(
                        domain=domain,
                        start=capture_start + timedelta(seconds=index * bucket_seconds),
                        request_count=len(members),
                        server_error_count=outcomes.count(RequestOutcome.SERVER_ERROR),
                        network_error_count=outcomes.count(RequestOutcome.NETWORK_ERROR),
                        client_error_count=outcomes.count(RequestOutcome.CLIENT_ERROR),
                        wait_sample_count=len(waits),
                        wait_p50_ms=percentile_sorted(waits, 50) if waits else None,
                        wait_max_ms=waits[-1] if waits else None,
                    )
                )
        return buckets, bucket_seconds

    # -------------------------------------------------------------------------
    # Incidents: failures grouped by endpoint and signature, with their evidence
    # -------------------------------------------------------------------------

    INCIDENT_SAMPLE_LIMIT = 5
    INCIDENT_CORRELATION_LIMIT = 3

    def _incidents(
        self,
        entries: list[HarEntry],
        clusters: list[TimeoutCluster],
        unreached_hosts: frozenset[str],
    ) -> list[Incident]:
        """One incident per (host, method, endpoint template, status or error category).

        Every failed request (network error, unexpected 4xx/5xx) is in exactly one
        incident, so the failure counts add up to the totals elsewhere in the report.
        """
        by_endpoint: dict[tuple[str, str, str], list[HarEntry]] = defaultdict(list)
        for entry in entries:
            key = (
                urlsplit(entry.request.url).netloc,
                entry.request.method.upper(),
                self.path_template(entry.request.url),
            )
            by_endpoint[key].append(entry)

        incidents: list[Incident] = []
        for (domain, method, endpoint), requests in by_endpoint.items():
            outcomes = [self.outcome(r) for r in requests]
            success_count = outcomes.count(RequestOutcome.SUCCESS)
            hard_failures = sum(
                outcome == RequestOutcome.SERVER_ERROR
                or (
                    outcome == RequestOutcome.NETWORK_ERROR
                    and classify_network_error(request) != "no_response"
                )
                for request, outcome in zip(requests, outcomes, strict=True)
            )
            is_outage = success_count == 0 and hard_failures >= OUTAGE_MIN_FAILURES
            by_signature: dict[str, list[HarEntry]] = defaultdict(list)
            for request, outcome in zip(requests, outcomes, strict=True):
                if outcome == RequestOutcome.NETWORK_ERROR:
                    by_signature[classify_network_error(request) or "no_response"].append(request)
                elif outcome in PROBLEM_OUTCOMES:
                    by_signature[str(request.response.status)].append(request)
            incidents.extend(
                self._build_incident(
                    domain,
                    method,
                    endpoint,
                    signature,
                    members,
                    endpoint_requests=requests,
                    clusters=clusters,
                    is_outage=is_outage,
                    is_unreached_external=domain in unreached_hosts,
                    success_count=success_count,
                )
                for signature, members in by_signature.items()
            )
        severity_order = {sev: idx for idx, sev in enumerate(IssueSeverity)}
        outcome_order = {
            RequestOutcome.SERVER_ERROR: 0,
            RequestOutcome.NETWORK_ERROR: 1,
            RequestOutcome.CLIENT_ERROR: 2,
        }
        return sorted(
            incidents,
            key=lambda i: (
                severity_order[i.severity],
                outcome_order.get(i.outcome, 3),
                -i.failure_count,
                i.first_failure,
                i.domain,
                i.endpoint,
                i.method,
                i.signature,
            ),
        )

    @staticmethod
    def _incident_fingerprints(
        members: list[HarEntry],
    ) -> tuple[dict[str, int], set[str], dict[str, int], dict[str, str]]:
        """Summarize fingerprints and keep each exception paired with its own frame."""
        responders: dict[str, int] = defaultdict(int)
        body_responders: set[str] = set()
        exceptions: dict[str, int] = defaultdict(int)
        frames_by_exception: dict[str, str] = {}
        for member in members:
            fingerprint = error_fingerprint(member)
            if not fingerprint:
                continue
            if fingerprint.responder:
                responder = fingerprint.responder
                if fingerprint.proxy_reason:
                    responder += f': "{fingerprint.proxy_reason}"'
                responders[f"{responder} [{fingerprint.source}]"] += 1
                if fingerprint.source == "body":
                    body_responders.add(fingerprint.responder)
            if fingerprint.exception:
                exc_name = fingerprint.root_cause or fingerprint.exception
                exceptions[exc_name] += 1
                if fingerprint.first_frame and exc_name not in frames_by_exception:
                    frames_by_exception[exc_name] = fingerprint.first_frame
        ordered_exceptions = dict(sorted(exceptions.items(), key=lambda kv: (-kv[1], kv[0])))
        return responders, body_responders, ordered_exceptions, frames_by_exception

    def _incident_cluster_evidence(
        self, members: list[HarEntry], clusters: list[TimeoutCluster]
    ) -> list[str]:
        """Evidence lines for duration clusters that actually cover members of this incident."""
        member_indexes = {m.entry_index for m in members if m.entry_index}
        first = members[0]
        cluster_key = f"{first.request.method.upper()} {self.endpoint_key(first.request.url)}"
        evidence: list[str] = []
        for cluster in clusters:
            if cluster.member_entry_indexes and member_indexes:
                matched_count = len(member_indexes & cluster.member_entry_indexes)
                if matched_count == 0:
                    continue
            else:
                if cluster_key not in cluster.endpoints:
                    continue
                if first.response.status not in cluster.status_codes:
                    continue
                matched_count = min(cluster.endpoints[cluster_key], len(members))
            text = (
                f"{matched_count} of them took "
                f"~{format_duration_ms(cluster.median_ms)} ({cluster.basis}; range "
                f"{format_duration_ms(cluster.min_ms)} to {format_duration_ms(cluster.max_ms)})"
            )
            if cluster.matching_settings:
                text += (
                    "; the same length as "
                    + "; ".join(cluster.matching_settings)
                    + " (whether that setting applies to these requests is not verified)"
                )
            evidence.append(text)
        return evidence

    @staticmethod
    def _largest_headers_over_limit(members: list[HarEntry]) -> RequestHeaderSize | None:
        """The largest request header block when a size-related 4xx met the 8 KiB limits."""
        if members[0].response.status not in HEADER_SIZE_STATUSES:
            return None
        sizes = [size for m in members if (size := request_header_size(m)) is not None]
        return max(
            (size for size in sizes if size.near_default_limit),
            key=lambda size: size.total_bytes,
            default=None,
        )

    def _incident_severity(
        self, outcome: RequestOutcome, status: int, *, is_outage: bool, headers_over_limit: bool
    ) -> IssueSeverity:
        if outcome != RequestOutcome.CLIENT_ERROR:
            return IssueSeverity.CRITICAL if is_outage else IssueSeverity.HIGH
        notable = status in (
            self.HTTP_STATUS_UNAUTHORIZED,
            self.HTTP_STATUS_FORBIDDEN,
            self.HTTP_STATUS_RATE_LIMITED,
        )
        return IssueSeverity.HIGH if headers_over_limit or notable else IssueSeverity.MEDIUM

    def _build_incident(  # noqa: PLR0913 - one evidence roll-up per incident
        self,
        domain: str,
        method: str,
        endpoint: str,
        signature: str,
        members: list[HarEntry],
        *,
        endpoint_requests: list[HarEntry],
        clusters: list[TimeoutCluster],
        is_outage: bool,
        is_unreached_external: bool,
        success_count: int,
    ) -> Incident:
        members = sorted(members, key=lambda m: (entry_end_time(m), m.entry_index))
        outcome = self.outcome(members[0])
        status = members[0].response.status
        responders, body_responders, exceptions, frames_by_exception = self._incident_fingerprints(
            members
        )
        primary_exception = next(iter(exceptions), "")
        primary_frame = frames_by_exception.get(primary_exception, "")

        evidence: list[str] = []
        if responders:
            evidence.append(
                "responder: " + ", ".join(f"{name} ({n})" for name, n in responders.items())
            )
        if exceptions:
            text = ", ".join(f"{name} ({n})" for name, n in exceptions.items())
            evidence.append(
                f"exception: {text}" + (f" at {primary_frame}" if primary_frame else "")
            )
        if outcome == RequestOutcome.NETWORK_ERROR:
            errors = sorted({m.response.error for m in members if m.response.error})
            if errors:
                evidence.append(f"browser error: {'; '.join(errors[: self.INCIDENT_SAMPLE_LIMIT])}")
            evidence.append(f"consistent with: {NETWORK_ERROR_HINTS.get(signature, signature)}")
        cluster_evidence = self._incident_cluster_evidence(members, clusters)
        evidence.extend(cluster_evidence)
        largest_headers = (
            self._largest_headers_over_limit(members)
            if outcome == RequestOutcome.CLIENT_ERROR
            else None
        )
        if largest_headers:
            evidence.append(
                f"request headers {largest_headers.describe()}; {REQUEST_HEADER_LIMIT_NOTE}"
            )
        largest_body = max(m.request.body_bytes for m in members)
        if status == HTTP_STATUS_PAYLOAD_TOO_LARGE and largest_body > 0:
            evidence.append(f"largest request body {format_bytes(largest_body)}")

        nodes: dict[str, int] = defaultdict(int)
        seen_correlation_ids: set[str] = set()
        correlation_ids: list[str] = []
        for member in members:
            node = self.backend_node(member)
            if node:
                nodes[node[0]] += 1
            if len(correlation_ids) < self.INCIDENT_CORRELATION_LIMIT:
                for name, value in sorted(correlation_headers(member).items()):
                    pair = f"{name}={value}"
                    if pair not in seen_correlation_ids:
                        seen_correlation_ids.add(pair)
                        correlation_ids.append(pair)
                        if len(correlation_ids) >= self.INCIDENT_CORRELATION_LIMIT:
                            break

        waits = [m.timings.wait for m in members if m.response.status and m.timings.wait >= 0]
        return Incident(
            severity=(
                IssueSeverity.MEDIUM
                if signature == "no_response" or is_unreached_external
                else self._incident_severity(
                    outcome, status, is_outage=is_outage, headers_over_limit=bool(largest_headers)
                )
            ),
            domain=domain,
            method=method,
            endpoint=endpoint,
            signature=signature,
            outcome=outcome,
            failure_count=len(members),
            endpoint_request_count=len(endpoint_requests),
            endpoint_success_count=success_count,
            first_failure=entry_end_time(members[0]),
            last_failure=entry_end_time(members[-1]),
            first_sent=min(
                (sent_at for m in members if (sent_at := request_sent_time(m)) is not None),
                default=None,
            ),
            min_wait_ms=min(waits, default=-1.0),
            max_wait_ms=max(waits, default=-1.0),
            evidence=evidence,
            entry_indexes=sorted(m.entry_index for m in members)[: self.INCIDENT_SAMPLE_LIMIT],
            correlation_ids=correlation_ids[: self.INCIDENT_CORRELATION_LIMIT],
            server_ips=sorted({m.server_ip_address for m in members if m.server_ip_address}),
            nodes=dict(sorted(nodes.items())),
            where_to_look=self._where_to_look(
                outcome,
                signature,
                body_responders=" ".join(sorted(body_responders)).lower(),
                exception=primary_exception,
                first_frame=primary_frame,
                headers_over_limit=bool(largest_headers),
                has_cluster=bool(cluster_evidence),
                slow_failure=min(waits, default=-1.0) >= self.FAST_ERROR_MS,
            ),
        )

    _NETWORK_WHERE_TO_LOOK: dict[str, str] = {  # noqa: RUF012 - read-only lookup table
        "no_response": (
            "The exporter recorded no HTTP response or error reason. Check whether the "
            "request was pending when the capture ended and review the browser Network panel."
        ),
        "connection_refused": (
            "Nothing accepted the connection: check that the listener (load balancer, web "
            "server or application listener) was running and the port open at these times"
        ),
        "connection_reset": (
            "The connection was dropped: read the proxy's error log at these times, check "
            "whether the service restarted and verify load balancer idle timeouts"
        ),
        "empty_response": (
            "The connection closed with no response. Check proxy upstream read errors "
            "and application restarts."
        ),
        "truncated_response": (
            "The response was cut off part-way. Check proxy and application logs for "
            "errors writing the response."
        ),
        "timed_out": (
            "The browser reported a timeout. Use the recorded phases and browser-facing "
            "logs to distinguish connection setup from waiting for a response."
        ),
        "tls": (
            "Check the certificate chain, host name and TLS protocol settings on the tier "
            "that terminates TLS"
        ),
        "dns": "The client could not resolve the host name: check DNS from the client's network",
        "proxy_tunnel": "The client's forward proxy could not reach the site: check that proxy",
        "client_network_changed": "The client machine's own network dropped: not a server fault",
        "too_many_redirects": (
            "Follow the redirect chain in the capture: a loop between the application and "
            "the login service usually means the session cookie is not being kept"
        ),
        "blocked_by_response_policy": (
            "Compare the CORP / COEP / X-Frame-Options response headers with what the page "
            "embedding this resource requires"
        ),
    }
    _STATUS_WHERE_TO_LOOK: dict[int, str] = {  # noqa: RUF012 - read-only lookup table
        400: ("For 400: check which tier rejected the request and verify request header parsing."),
        401: (
            "For 401: check the authentication service's log for this user and time, and "
            "whether the session or token had expired"
        ),
        403: (
            "For 403: check the authorization rules for this path; on POST/PUT/DELETE also "
            "check CSRF token handling after a session change"
        ),
        404: (
            "For 404: check that the web application (context) is deployed and started on "
            "every node, and the proxy's path mapping to it"
        ),
        413: (
            "For 413: identify the tier that rejected the body, then compare the request "
            "with its effective upload limit."
        ),
        429: "For 429: find which tier applies the rate limit and what it is keyed on",
        500: (
            "For 500: correlate the proxy and application logs for the request. If the "
            "application produced the error, look for an exception at that time."
        ),
        502: (
            "For 502: check upstream reachability and service restarts. Compare the "
            "backend keep-alive timeout with how long the proxy reuses idle connections."
        ),
        503: (
            "For 503: check balancer member state at these times (a worker in error state "
            "is skipped for its retry interval) and whether the application was deployed "
            "and started"
        ),
        504: (
            "For 504: check which gateway timed out and whether it connected to its upstream. "
            "Correlate the gateway's error and timing with the next tier."
        ),
    }

    def _where_to_look(  # noqa: PLR0913 - evidence flags decide which advice applies
        self,
        outcome: RequestOutcome,
        signature: str,
        *,
        body_responders: str,
        exception: str,
        first_frame: str,
        headers_over_limit: bool,
        has_cluster: bool,
        slow_failure: bool = False,
    ) -> list[str]:
        """Which logs to open for an incident, from the evidence the capture holds."""
        tips: list[str] = []
        if exception:
            where = f" at {first_frame}" if first_frame else ""
            tips.append(
                f"Search the application log and catalina.out for {exception}{where} in the "
                "window above"
            )
        if any(name in body_responders for name in ("tomcat", "spring boot", "java application")):
            tips.append(
                "The captured body resembles a Java-tier error page. Confirm the responder "
                "by matching the request in the proxy and application access logs."
            )
        if "httpd" in body_responders:
            tips.append(
                "The body resembles an Apache httpd error page. Check httpd's error log "
                "for an upstream failure, then check the application log for the request."
            )
        if "nginx" in body_responders:
            tips.append(
                "The body resembles an nginx error page. Check the nginx error log "
                "and upstream status, then correlate with the application access log."
            )
        if outcome == RequestOutcome.NETWORK_ERROR:
            tips.append(
                self._NETWORK_WHERE_TO_LOOK.get(
                    signature,
                    "See the browser console for this request; the capture records no more "
                    "than the error name",
                )
            )
            return tips
        if outcome == RequestOutcome.SERVER_ERROR and not body_responders:
            tips.append(
                "Start at the browser-facing load balancer or proxy. Compare the status "
                "it sent to the browser with its upstream status, then follow the request inward."
            )
        if headers_over_limit:
            tips.append(
                "Compare the captured header size with the effective limit and protocol "
                "at the tier that returned the response. Forwarded headers can differ."
            )
        status_tip = self._STATUS_WHERE_TO_LOOK.get(int(signature)) if signature.isdigit() else None
        if signature == "502" and slow_failure:
            # The restart / keep-alive advice is for fast 502s; this one waited.
            status_tip = (
                None
                if has_cluster
                else "For a delayed 502, check the proxy log for the upstream read error "
                "and assess which timer, if any, applied to the request."
            )
        if status_tip and not (exception and signature == "500"):
            tips.append(status_tip)
        if has_cluster and signature in ("502", "504"):
            tips.append(
                "Compare the duration cluster with upstream timing in the proxy log. "
                "Confirm the timer, failure reason and affected hop in the logs."
            )
        return tips

    def _extract_server_software_by_domain(
        self, entries: list[HarEntry]
    ) -> dict[str, dict[str, int]]:
        """Extract Server header values grouped by domain."""
        by_domain: dict[str, dict[str, int]] = defaultdict(lambda: defaultdict(int))

        for entry in entries:
            domain = urlparse(entry.request.url).netloc
            for header in entry.response.headers:
                if header.name.lower() == "server":
                    by_domain[domain][header.value] += 1
                    break

        # Convert defaultdicts to regular dicts, sorted
        return {
            domain: dict(sorted(servers.items(), key=lambda kv: (-kv[1], kv[0])))
            for domain, servers in sorted(by_domain.items())
        }

    # -------------------------------------------------------------------------
    # Compression Analysis
    # -------------------------------------------------------------------------

    COMPRESSION_MIN_BODY_BYTES = 1024  # 1KB

    COMPRESSIBLE_CONTENT_TYPES = (
        "text/",
        "application/json",
        "application/javascript",
        "application/x-javascript",
        "application/xml",
        "application/xhtml+xml",
        "application/ld+json",
        "application/manifest+json",
        "image/svg+xml",
    )

    @classmethod
    def _is_compressible_content_type(cls, content_type: str) -> bool:
        media_type = content_type.split(";", 1)[0].strip()
        return any(media_type.startswith(ct) for ct in cls.COMPRESSIBLE_CONTENT_TYPES) or (
            media_type.endswith(("+json", "+xml"))
        )

    def _analyze_compression(self, entries: list[HarEntry]) -> CompressionAnalysis | None:
        """Analyze compression of response bodies that crossed the network.

        Sizes are the uncompressed body (``content.size``), falling back to the wire
        size. Browser-cache hits are left out: nothing was transferred.
        """
        encoding_counts: dict[str, int] = defaultdict(int)
        compressible_uncompressed_count = 0
        compressible_uncompressed_bytes = 0
        total_analyzed = 0

        for entry in entries:
            if (
                self.is_served_locally(entry)
                or self.is_cache_source_unknown(entry)
                or classify_network_error(entry) is not None
            ):
                continue
            encoding = content_encoding(entry)
            body_size = decoded_body_bytes(entry)
            if body_size <= 0 and encoding != "identity":
                body_size = max(entry.response.body_size, self.wire_bytes(entry))
            if body_size <= 0:
                continue
            total_analyzed += 1
            if encoding != "identity":
                encoding_counts[encoding] += 1
                continue
            encoding_counts["none"] += 1
            content_type = response_content_type(entry)
            if body_size > self.COMPRESSION_MIN_BODY_BYTES and self._is_compressible_content_type(
                content_type
            ):
                compressible_uncompressed_count += 1
                compressible_uncompressed_bytes += body_size

        if total_analyzed == 0:
            return None

        return CompressionAnalysis(
            encoding_distribution=dict(
                sorted(encoding_counts.items(), key=lambda kv: (-kv[1], kv[0]))
            ),
            compressible_uncompressed_count=compressible_uncompressed_count,
            compressible_uncompressed_bytes=compressible_uncompressed_bytes,
            total_responses_analyzed=total_analyzed,
        )

    # -------------------------------------------------------------------------
    # Cache Analysis
    # -------------------------------------------------------------------------

    @staticmethod
    def _repeat_entry_body_bytes(entry: HarEntry) -> int:
        if entry.response.body_size >= 0:
            return entry.response.body_size
        wire = HarAnalyzer.wire_bytes(entry)
        if wire > 0:
            headers = max(entry.response.headers_size, 0)
            return max(wire - headers, 0)
        return max(decoded_body_bytes(entry), 0)

    @classmethod
    def _repeat_body_bytes(cls, ordered: list[HarEntry]) -> int:
        """Conservative candidates only. Concurrent requests may precede cache storage."""
        validators = {response_header(e, "etag") for e in ordered}
        if (
            len(validators) != 1
            or not all(validators)
            or any(response_header(e, "vary") for e in ordered)
        ):
            return 0
        first = ordered[0]
        if first.time < 0:
            return 0
        for entry in ordered:
            controls = ",".join(
                header.value
                for header in (*entry.request.headers, *entry.response.headers)
                if header.name.lower() in {"cache-control", "pragma"}
            )
            if re.search(r"no-cache|no-store|max-age\s*=\s*0\b", controls, re.I):
                return 0
        return sum(
            cls._repeat_entry_body_bytes(e)
            for e in ordered[1:]
            if e.started_date_time >= entry_end_time(first)
        )

    def _analyze_caching(self, entries: list[HarEntry]) -> CacheAnalysis | None:
        """Analyze caching of GET requests answered 200 or 304.

        A request was served without a download when the browser used its own cache or
        the server answered 304. A repeated download is the same full URL (query string
        included) fetched over the network more than once with no cache hit or 304 and
        without ``Cache-Control: no-store``.
        """
        by_url: dict[str, list[HarEntry]] = defaultdict(list)
        for entry in entries:
            if entry.request.method.upper() == "GET" and classify_network_error(entry) is None:
                by_url[entry.request.url.split("#", 1)[0]].append(entry)

        not_modified_count = 0
        browser_cache_hit_count = 0
        network_download_count = 0
        unknown_cache_count = 0
        missing_cache_control_count = 0
        possible_savings = static_count = static_bytes = 0
        repeated_downloads: list[dict[str, Any]] = []

        for url, url_entries in by_url.items():
            browser_hits = [
                e
                for e in url_entries
                if e.response.status == HTTP_STATUS_OK and self.is_browser_cache_hit(e)
            ]
            network_200s = [
                e
                for e in url_entries
                if e.response.status == HTTP_STATUS_OK
                and not self.is_served_locally(e)
                and not self.is_cache_source_unknown(e)
            ]
            unknown_cache_count += sum(self.is_cache_source_unknown(e) for e in url_entries)
            status_304_count = sum(
                1 for e in url_entries if e.response.status == HTTP_STATUS_NOT_MODIFIED
            )
            not_modified_count += status_304_count
            browser_cache_hit_count += len(browser_hits)
            network_download_count += len(network_200s)

            cache_controls = [
                ",".join(header_values(e.response.headers, "cache-control")).lower()
                for e in network_200s
            ]
            forbids_storing = any("no-store" in value for value in cache_controls)
            if (
                len(network_200s) > 1
                and status_304_count == 0
                and not browser_hits
                and not forbids_storing
            ):
                if is_static_url(url):
                    static_count += 1
                    ordered = sorted(network_200s, key=lambda e: e.started_date_time)
                    static_bytes += sum(max(self.wire_bytes(e), 0) for e in ordered)
                    possible_savings += self._repeat_body_bytes(ordered)
                repeated_downloads.append(
                    {
                        "url": url,
                        "count": len(network_200s),
                        "total_bytes": sum(max(self.wire_bytes(e), 0) for e in network_200s),
                    }
                )
            if network_200s and is_static_url(url) and not all(cache_controls):
                missing_cache_control_count += 1  # once per URL

        served_without_download = not_modified_count + browser_cache_hit_count
        known_cacheable = served_without_download + network_download_count
        cacheable_get_count = known_cacheable + unknown_cache_count
        if cacheable_get_count == 0:
            return None
        repeated_downloads.sort(key=lambda x: (-x["total_bytes"], x["url"]))
        return CacheAnalysis(
            cacheable_get_count=cacheable_get_count,
            not_modified_count=not_modified_count,
            browser_cache_hit_count=browser_cache_hit_count,
            network_download_count=network_download_count,
            unknown_cache_count=unknown_cache_count,
            repeated_download_request_count=sum(r["count"] for r in repeated_downloads),
            possible_savings_bytes=possible_savings,
            static_repeat_count=static_count,
            static_repeat_bytes=static_bytes,
            repeated_url_count=len(repeated_downloads),
            repeated_downloads=repeated_downloads[:20],
            missing_cache_control_count=missing_cache_control_count,
            served_without_download_ratio=(
                served_without_download / known_cacheable if known_cacheable else 0.0
            ),
        )

    # -------------------------------------------------------------------------
    # Error Burst Detection
    # -------------------------------------------------------------------------

    ERROR_BURST_WINDOW_MS = 5_000  # 5 seconds
    ERROR_BURST_MIN_ERRORS = 3

    def _detect_error_bursts(
        self, issues: list[DetectedIssue], unreached_hosts: frozenset[str]
    ) -> list[ErrorBurst]:
        """Detect network errors and 5xx that happened together.

        A 4xx is an answer about one request, so it says nothing about a shared failure.
        """
        error_issues = [
            i
            for i in issues
            if i.issue_type in (IssueType.NETWORK_ERROR, IssueType.SERVER_ERROR)
            and i.domain not in unreached_hosts
            and i.details.get("error_category") != "no_response"
            and not i.details.get("may_be_in_flight_at_capture_end")
        ]
        if len(error_issues) < self.ERROR_BURST_MIN_ERRORS:
            return []

        def failed_at(issue: DetectedIssue) -> datetime:
            # An error is observed when the request fails, not when it starts: three
            # 60 s timeouts started a minute apart can all fail in the same second.
            return issue.timestamp + timedelta(milliseconds=max(issue.duration_ms or 0.0, 0.0))

        sorted_errors = sorted(error_issues, key=failed_at)
        window = timedelta(milliseconds=self.ERROR_BURST_WINDOW_MS)

        # Chain errors whose consecutive gap is <= the window; keep chains of 3+.
        groups: list[list[DetectedIssue]] = [[sorted_errors[0]]]
        for issue in sorted_errors[1:]:
            if failed_at(issue) - failed_at(groups[-1][-1]) <= window:
                groups[-1].append(issue)
            else:
                groups.append([issue])

        return [
            ErrorBurst(
                start_time=failed_at(group[0]),
                end_time=failed_at(group[-1]),
                error_count=len(group),
                affected_domains=sorted({i.domain for i in group}),
                endpoint_count=len(
                    {(i.domain, i.details.get("method"), i.details.get("endpoint")) for i in group}
                ),
            )
            for group in groups
            if len(group) >= self.ERROR_BURST_MIN_ERRORS
        ]

    # -------------------------------------------------------------------------
    # Request Rate
    # -------------------------------------------------------------------------

    def _compute_request_rate(
        self, entries: list[HarEntry], capture_start: datetime | None, capture_end: datetime | None
    ) -> RequestRateStats | None:
        """Compute overall and peak request rates."""
        if not entries or not capture_start or not capture_end:
            return None

        duration_seconds = (capture_end - capture_start).total_seconds()
        if duration_seconds <= 0:
            return None

        overall_rps = len(entries) / duration_seconds

        # Peak: most request starts in any half-open 1-second window [t, t + 1s).
        starts = sorted(e.started_date_time for e in entries)
        one_second = timedelta(seconds=1)
        peak_count = 0
        window_start_index = 0
        for window_end_index, start in enumerate(starts):
            while start - starts[window_start_index] >= one_second:
                window_start_index += 1
            peak_count = max(peak_count, window_end_index - window_start_index + 1)
        peak_rps = float(peak_count) if duration_seconds >= 1.0 else overall_rps

        return RequestRateStats(
            overall_requests_per_second=overall_rps,
            peak_requests_per_second=peak_rps,
        )

    # -------------------------------------------------------------------------
    # Key Findings Generation
    # -------------------------------------------------------------------------

    DNS_P95_THRESHOLD_MS = 200.0
    HTTP11_DOMINANCE_PCT = 50.0
    BOTTLENECK_DOMINANCE_PCT = 50.0
    FINDING_LIST_LIMIT = 3
    CONNECTION_CHURN_MIN_REQUESTS = 10
    CONNECTION_CHURN_MIN_RATIO = 0.8
    CLOCK_OFFSET_REPORT_S = 2.0

    # Backend categories lead the findings, in this order within a severity.
    FINDING_CATEGORY_PRIORITY = (
        "outage",
        "timeout_cluster",
        "server_errors",
        "network_errors",
        "retries",
        "elapsed",
        "jvm_stall",
        "session",
        "header_size",
        "body_limit",
        "domain_health",
        "slowest_server_time",
        "resource_wait",
        "endpoint_wait",
        "wait_outlier",
        "route_difference",
        "redirect_loop",
        "rate_limiting",
        "error_burst",
        "always_rejected",
        "unreached_external",
        "bottleneck",
        "browser_queueing",
        "connection_churn",
        "clock_offset",
    )

    def _connection_churn_findings(self, report: HarAnalysisReport) -> list[KeyFinding]:
        """Flag hosts where nearly every request had to open a new connection."""
        findings: list[KeyFinding] = []
        for host in report.host_connection_stats:
            if (
                host.network_request_count < self.CONNECTION_CHURN_MIN_REQUESTS
                or host.new_connection_ratio < self.CONNECTION_CHURN_MIN_RATIO
            ):
                continue
            close_note = (
                f"; {host.connection_close_count} response(s) carried Connection: close"
                if host.connection_close_count
                else ""
            )
            findings.append(
                KeyFinding(
                    category="connection_churn",
                    severity=IssueSeverity.MEDIUM,
                    summary=(
                        f"{host.new_connection_count} of {host.network_request_count} "
                        f"requests to {host.domain} opened a new connection{close_note}"
                    ),
                    recommendation=(
                        "Check parallel demand, connection reuse on the web "
                        "server, keep-alive timeouts and request limits on each proxy hop"
                    ),
                )
            )
        return findings

    def _outage_findings(self, report: HarAnalysisReport) -> list[KeyFinding]:
        def listed(services: list[ServiceFailureStats]) -> str:
            text = ", ".join(
                f"{s.method} {s.path} ({s.request_count})"
                for s in services[: self.FINDING_LIST_LIMIT]
            )
            more = len(services) - self.FINDING_LIST_LIMIT
            return text + (f" (+{more} more)" if more > 0 else "")

        services = [
            s
            for s in report.service_failures
            if not is_static_path(s.path) and s.domain not in report.unreached_external_hosts
        ]
        findings: list[KeyFinding] = []
        outages = [s for s in services if s.is_outage]
        if outages:
            findings.append(
                KeyFinding(
                    category="outage",
                    severity=IssueSeverity.HIGH,
                    summary=(
                        f"{len(outages)} endpoint(s) had repeated problems in this capture "
                        f"with no non-exempt 1xx-3xx outcome: {listed(outages)}"
                    ),
                    recommendation=(
                        "See the Incidents section for the evidence on each and which logs to open"
                    ),
                )
            )
        rejected = [s for s in services if s.is_always_rejected]
        if rejected:
            findings.append(
                KeyFinding(
                    category="always_rejected",
                    severity=IssueSeverity.MEDIUM,
                    summary=f"{len(rejected)} endpoint(s) answered only 4xx: {listed(rejected)}",
                    recommendation=(
                        "The server is refusing these requests (authorisation, missing "
                        "resource or bad input), not failing; check the status codes"
                    ),
                )
            )
        return findings

    def _timeout_cluster_findings(self, report: HarAnalysisReport) -> list[KeyFinding]:
        findings: list[KeyFinding] = []
        for cluster in report.timeout_clusters[: self.FINDING_LIST_LIMIT]:
            statuses = ", ".join(f"{code} x{count}" for code, count in cluster.status_codes.items())
            has_upstream_read_clue = bool(cluster.proxy_reasons)
            evidence = {
                "gateway": "504 responses are consistent with a gateway/proxy timeout",
                "proxy_502": (
                    "502 responses can reflect an upstream read failure, including a timeout"
                ),
                "network": "the browser reported timeouts; the phase and tier may be unknown",
                "client_cancel": (
                    "browser cancellations may reflect a client-side timeout or cancellation"
                ),
                "failure": (
                    "similar failure durations alone do not establish a timeout or failing tier"
                ),
            }[cluster.kind]
            if cluster.proxy_reasons:
                evidence += "; error pages say " + ", ".join(
                    f'"{reason}" ({count})' for reason, count in cluster.proxy_reasons.items()
                )
            comparison = (
                "Settings of the same length (whether they apply to these requests is not "
                "verified): " + "; ".join(cluster.matching_settings) + "."
                if cluster.matching_settings
                else "No loaded configuration setting has this length."
                if report.config_facts_loaded
                else "No configuration facts were loaded to compare with (--config-facts)."
            )
            is_strong = cluster.kind in ("gateway", "network") or (
                cluster.kind == "proxy_502" and has_upstream_read_clue
            )
            findings.append(
                KeyFinding(
                    category="timeout_cluster",
                    confidence="medium" if is_strong else "low",
                    severity=IssueSeverity.HIGH if is_strong else IssueSeverity.MEDIUM,
                    summary=(
                        f"{cluster.request_count} requests had similar durations "
                        f"({cluster.basis}): {format_duration_ms(cluster.min_ms)} to "
                        f"{format_duration_ms(cluster.max_ms)} ({statuses}); {evidence}"
                        f". {cluster.near_success_count} matching 2xx within 10% below the median"
                    ),
                    recommendation=(
                        comparison + " Check upstream timing and error logs. Browser wait and "
                        "elapsed duration have different boundaries from a proxy read timer "
                        "or an application timer."
                    ),
                )
            )
        return findings

    def _server_error_findings(self, report: HarAnalysisReport) -> list[KeyFinding]:
        by_endpoint: dict[str, int] = defaultdict(int)
        by_status: dict[int, int] = defaultdict(int)
        for issue in report.issues:
            if issue.issue_type == IssueType.SERVER_ERROR:
                method = str(issue.details.get("method", "")).upper()
                host = issue.domain or urlsplit(issue.url).netloc
                path = self.path_template(issue.url)
                by_endpoint[f"{method} {host}{path}".strip()] += 1
                status = issue.details.get("status")
                if isinstance(status, int):
                    by_status[status] += 1
        if not by_endpoint:
            return []
        ranked = sorted(by_endpoint.items(), key=lambda kv: (-kv[1], kv[0]))
        listed = ", ".join(f"{name} ({count})" for name, count in ranked[: self.FINDING_LIST_LIMIT])
        more = len(ranked) - self.FINDING_LIST_LIMIT
        listed += f" (+{more} more)" if more > 0 else ""
        statuses = ", ".join(f"{status} x{count}" for status, count in sorted(by_status.items()))
        return [
            KeyFinding(
                category="server_errors",
                severity=IssueSeverity.HIGH,
                summary=(
                    f"{sum(by_endpoint.values())} 5xx response(s) ({statuses}) on "
                    f"{len(ranked)} endpoint(s): {listed}"
                ),
                recommendation=(
                    "See Incidents for the evidence per endpoint and Log Correlation for the "
                    "times to search in server logs (--export-events writes them as events)"
                ),
            )
        ]

    def _network_error_findings(self, report: HarAnalysisReport) -> list[KeyFinding]:
        unreached = set(report.unreached_external_hosts)
        issues = [i for i in report.issues if i.issue_type == IssueType.NETWORK_ERROR]
        own_issues = [i for i in issues if i.domain not in unreached]
        return [
            *self._own_network_error_findings(own_issues),
            *self._unreached_external_findings(report, len(issues) - len(own_issues)),
        ]

    def _unreached_external_findings(
        self, report: HarAnalysisReport, failure_count: int
    ) -> list[KeyFinding]:
        hosts = report.unreached_external_hosts
        if not hosts:
            return []
        more = len(hosts) - self.UNREACHED_HOSTS_LISTED
        listed = ", ".join(hosts[: self.UNREACHED_HOSTS_LISTED])
        listed += f" (+{more} more; see Host Health)" if more > 0 else ""
        return [
            KeyFinding(
                category="unreached_external",
                severity=IssueSeverity.MEDIUM,
                summary=(
                    f"{failure_count} request(s) to {len(hosts)} host(s) outside the page's own "
                    f"site never got an answer: {listed}"
                ),
                recommendation=(
                    "Often ads or trackers stopped by an ad blocker, DNS filter or firewall. If "
                    "the application needs one of these hosts, treat it as an outage"
                ),
            )
        ]

    ELAPSED_MIN_ALONE_MS = 1_000
    ELAPSED_MIN_SHARE = 0.2

    def _elapsed_findings(self, report: HarAnalysisReport) -> list[KeyFinding]:
        """Name the endpoint that was the only thing being waited for, if it took long."""
        elapsed = report.elapsed
        if elapsed is None or not elapsed.endpoints:
            return []
        longest = elapsed.endpoints[0]
        if longest.alone_ms < max(
            self.ELAPSED_MIN_ALONE_MS, elapsed.in_flight_ms * self.ELAPSED_MIN_SHARE
        ):
            return []
        failed = f", {longest.failure_count} failed" if longest.failure_count else ""
        return [
            KeyFinding(
                category="elapsed",
                severity=IssueSeverity.MEDIUM,
                summary=(
                    f"For {format_duration_ms(longest.alone_ms)} of the "
                    f"{format_duration_ms(elapsed.capture_ms)} capture, nothing else was in "
                    f"progress but {longest.method} {longest.domain}{longest.endpoint} "
                    f"({longest.request_count} request(s){failed})"
                ),
                recommendation=(
                    "If the page needed it, check the dependency in a browser trace. "
                    "Background polling can look the same"
                ),
            )
        ]

    def _retry_findings(self, report: HarAnalysisReport) -> list[KeyFinding]:
        """Retries that worked or point at a timeout; the rest are plain incidents."""
        findings: list[KeyFinding] = []
        chains = [
            c for c in report.retry_chains if c.is_recovered or c.suspected_timeout_ms is not None
        ]
        for chain in chains[: self.FINDING_LIST_LIMIT]:
            attempts = len(chain.outcomes)
            failed = attempts - chain.is_recovered
            ending = (
                f"then worked, {format_duration_ms(chain.elapsed_ms)} after the first attempt began"
                if chain.is_recovered
                else f"and did not work in {format_duration_ms(chain.elapsed_ms)}"
            )
            timer = chain.suspected_timeout_ms
            findings.append(
                KeyFinding(
                    category="retries",
                    severity=IssueSeverity.MEDIUM,
                    summary=(
                        f"{chain.method} {chain.domain}{chain.endpoint} was sent {attempts} times: "
                        f"failed {failed} time(s) ({', '.join(chain.outcomes[:failed])}), {ending}"
                    ),
                    recommendation=(
                        (
                            "The failed attempts all stopped at about "
                            f"{format_duration_ms(timer)}, "
                            "which suggests a timeout of that length; compare it with the proxy "
                            "and gateway settings. "
                            if timer is not None
                            else ""
                        )
                        + "Check whether the server handled an attempt that looked failed to the "
                        f"browser. HAR entries {', '.join(map(str, chain.entry_indexes))}"
                    ),
                )
            )
        return findings

    def _own_network_error_findings(self, issues: list[DetectedIssue]) -> list[KeyFinding]:
        if not issues:
            return []
        counts = Counter(str(i.details["error_category"]) for i in issues)
        by_category = dict(sorted(counts.items(), key=lambda kv: (-kv[1], kv[0])))
        missing = by_category.get("no_response", 0)
        total = len(issues) - missing
        by_type = ", ".join(
            f"{category} ({count})"
            for category, count in by_category.items()
            if category != "no_response"
        )
        summary = f"{total} network error(s): {by_type}" if total else ""
        if missing:
            summary += ("; " if summary else "") + (
                f"{missing} request(s) with no HTTP response or recorded error reason"
            )
        severity_order = {sev: idx for idx, sev in enumerate(IssueSeverity)}
        severity = min(
            (i.severity for i in issues),
            key=lambda sev: severity_order[sev],
        )
        hints = "; ".join(
            f"{category}: {NETWORK_ERROR_HINTS[category]}"
            for category in list(by_category)[: self.FINDING_LIST_LIMIT]
        )
        return [
            KeyFinding(
                category="network_errors",
                severity=severity,
                summary=summary,
                recommendation=f"Consistent with — {hints}",
            )
        ]

    def _stall_findings(self, report: HarAnalysisReport) -> list[KeyFinding]:
        findings: list[KeyFinding] = []
        for stall in report.stall_events[: self.FINDING_LIST_LIMIT]:
            one_connection = (
                " All of them were on one connection, so a stalled connection or proxy "
                "explains it equally well."
                if stall.connection_count == 1
                else ""
            )
            findings.append(
                KeyFinding(
                    category="jvm_stall",
                    severity=IssueSeverity.HIGH,
                    summary=(
                        f"{stall.request_count} requests to {stall.domain} on "
                        f"{stall.endpoint_count} endpoints, sent at different times, all got "
                        "their first byte within "
                        f"{format_duration_ms(stall.release_spread_ms)} of each other "
                        f"after waiting {format_duration_ms(stall.min_wait_ms)} to "
                        f"{format_duration_ms(stall.max_wait_ms)} (host median wait "
                        f"{format_duration_ms(stall.host_median_wait_ms)})"
                    ),
                    recommendation=(
                        "Responses arriving together suggest a shared delay. Possible causes "
                        "include a runtime pause (such as garbage collection), a lock or a proxy. "
                        " HAR cannot tell these apart. Compare runtime and proxy logs."
                        + one_connection
                    ),
                )
            )
        return findings

    def _session_timeout_facts(self) -> list[tuple[float, str]]:
        """(seconds, description) for each session-timeout setting in the config facts."""
        facts: list[tuple[float, str]] = []
        for fact in self.config_facts:
            if re.split(r"[./\s]", fact.key.lower())[-1] == "session-timeout":
                seconds = timeout_fact_seconds(fact)
                if seconds is not None:
                    facts.append((seconds, describe_fact(fact)))
        return facts

    def _session_findings(self, report: HarAnalysisReport) -> list[KeyFinding]:
        findings: list[KeyFinding] = []
        by_kind: dict[str, list[SessionEvent]] = defaultdict(list)
        for event in report.session_events:
            by_kind[event.kind].append(event)

        redirects = by_kind["login_redirect"]
        if redirects:
            first = redirects[0]
            idle = (
                f" after a {first.idle_seconds:.0f}s gap between captured host requests"
                if first.idle_seconds is not None
                else ""
            )
            timeout_note = ""
            for seconds, description in self._session_timeout_facts():
                if first.idle_seconds is not None:
                    relation = "longer" if first.idle_seconds >= seconds else "shorter"
                    timeout_note = (
                        f" The idle time is {relation} than {description} "
                        f"({seconds / 60:g} min)"
                        + ". Verify that this setting applies and check the session's "
                        "actual last activity in server logs."
                    )
                    break
            writes = sum(
                e.request.split(" ", 1)[0].upper() in {"POST", "PUT", "PATCH", "DELETE"}
                for e in redirects
            )
            findings.append(
                KeyFinding(
                    category="session",
                    severity=IssueSeverity.HIGH if writes else IssueSeverity.MEDIUM,
                    summary=(
                        f"{len(redirects)} request(s) were redirected to the login page after "
                        f"the application had been answering (first: {first.request} on "
                        f"{first.domain}, entry {first.entry_index}{idle})"
                        + (
                            f"; {writes} possible write(s) with operation outcome unknown"
                            if writes
                            else ""
                        )
                    ),
                    recommendation=(
                        (
                            "Verify application logs or transaction state before retrying. "
                            if writes
                            else ""
                        )
                        + "Check the authentication decision and cookie scope. Session expiry "
                        "or failover are possible explanations." + timeout_note
                    ),
                )
            )

        route_changes = by_kind["route_changed"]
        if route_changes:
            first = route_changes[0]
            findings.append(
                KeyFinding(
                    category="session",
                    severity=IssueSeverity.HIGH,
                    summary=(
                        f"The session route changed {len(route_changes)} time(s) (first: "
                        f"{first.detail} on {first.domain}, entry {first.entry_index})"
                    ),
                    recommendation=(
                        "Check balancer routing and session continuity in server logs. "
                        "A changed route can accompany failover, reassignment, or a new session."
                    ),
                )
            )

        reissued_paths: dict[tuple[str, str], int] = defaultdict(int)
        for event in by_kind["reissued"]:
            scope = event.cookie_scope or event.domain
            reissued_paths[scope, event.detail.removesuffix(" value changed")] += 1
        repeated = {key: count for key, count in reissued_paths.items() if count >= 2}  # noqa: PLR2004
        if repeated:
            listed = ", ".join(
                f"{detail} on {scope} ({count} changes)"
                for (scope, detail), count in sorted(repeated.items())
            )
            findings.append(
                KeyFinding(
                    category="session",
                    severity=IssueSeverity.MEDIUM,
                    summary=f"A session cookie ID changed repeatedly: {listed}",
                    recommendation=(
                        "Compare the cookie changes with login, logout, and session "
                        "events in server logs. Authentication can legitimately rotate IDs."
                    ),
                )
            )
        return findings

    def _request_limit_findings(self, report: HarAnalysisReport) -> list[KeyFinding]:
        """Request headers or bodies running into size limits."""
        findings: list[KeyFinding] = []
        over_limit = [i for i in report.issues if i.details.get("request_headers_over_limit")]
        if over_limit:
            statuses = sorted({str(i.details.get("status")) for i in over_limit})
            findings.append(
                KeyFinding(
                    category="header_size",
                    severity=IssueSeverity.HIGH,
                    summary=(
                        f"{len(over_limit)} request(s) answered {'/'.join(statuses)} carried "
                        "headers near or above a common default limit"
                    ),
                    recommendation=(
                        f"Check the tier that returned the error and its logs, then "
                        f"{REQUEST_HEADER_LIMIT_NOTE}."
                    ),
                )
            )
        elif report.max_request_header_bytes >= REQUEST_HEADER_NEAR_LIMIT_BYTES:
            findings.append(
                KeyFinding(
                    category="header_size",
                    severity=IssueSeverity.LOW,
                    summary=(
                        f"Largest request headers in the capture: {report.max_request_header_note}"
                    ),
                    recommendation=(
                        f"If request headers are being rejected, {REQUEST_HEADER_LIMIT_NOTE}."
                    ),
                )
            )

        rejected = [
            issue
            for issue in report.issues
            if issue.details.get("status") == HTTP_STATUS_PAYLOAD_TOO_LARGE
            and issue.issue_type == IssueType.CLIENT_ERROR
        ]
        if rejected:
            largest = max((issue.size_bytes or 0 for issue in rejected), default=0)
            size_note = (
                f"bodies up to {format_bytes(largest)}" if largest else "body size unavailable"
            )
            findings.append(
                KeyFinding(
                    category="body_limit",
                    severity=IssueSeverity.HIGH,
                    summary=(f"{len(rejected)} upload(s) were rejected with 413 ({size_note})"),
                    recommendation=(
                        "Identify the tier that returned 413, then check its configured body "
                        "limit. A proxy, container or application can reject an upload."
                    ),
                )
            )
        oversized_forms = [
            b
            for b in report.large_request_bodies
            if b.note.startswith("form body over") and b.status >= HTTP_STATUS_BAD_REQUEST
        ]
        if oversized_forms:
            findings.append(
                KeyFinding(
                    category="body_limit",
                    severity=IssueSeverity.MEDIUM,
                    summary=(
                        f"{len(oversized_forms)} of the listed large request bodies were "
                        "forms over 2 MiB that received an error"
                    ),
                    recommendation=(
                        "Check the effective form parsing limit and application logs. "
                        "The HTTP error alone "
                        "does not identify a parameter parsing failure."
                    ),
                )
            )
        return findings

    def _clock_offset_findings(self, report: HarAnalysisReport) -> list[KeyFinding]:
        findings: list[KeyFinding] = []
        for offset in report.clock_offsets:
            if abs(offset.median_seconds) <= self.CLOCK_OFFSET_REPORT_S:
                continue
            direction = "ahead of" if offset.median_seconds > 0 else "behind"
            findings.append(
                KeyFinding(
                    category="clock_offset",
                    severity=IssueSeverity.MEDIUM,
                    summary=(
                        f"Uncertain Date-header difference for {offset.domain}: "
                        f"{abs(offset.median_seconds):.0f}s {direction} "
                        "browser header-arrival time "
                        f"(n={offset.sample_count}); this is not a clock correction"
                    ),
                    recommendation=(
                        "Keep browser timestamps unchanged. Date can precede response completion "
                        "or be generated by an intermediary. Verify clock synchronization and "
                        "correlation IDs before aligning server logs."
                    ),
                )
            )
        return findings

    def _queueing_findings(self, report: HarAnalysisReport) -> list[KeyFinding]:
        """Explain browser queueing as a consequence of what was holding the connections."""
        by_domain: dict[str, list[DetectedIssue]] = defaultdict(list)
        for issue in report.issues:
            if issue.issue_type == IssueType.BLOCKING:
                by_domain[issue.domain].append(issue)
        findings: list[KeyFinding] = []
        for domain, issues in sorted(by_domain.items()):
            worst = max(issues, key=lambda i: i.duration_ms or 0.0)
            is_http1 = str(worst.details.get("http_version", "")).lower().startswith("http/1")
            holders = worst.details.get("in_flight_meanwhile")
            cause = (
                "Browser connection limits can cause HTTP/1.1 queueing; concurrent requests "
                "are candidates to investigate, not proven connection holders"
                if is_http1
                else "Requests queued in the browser before being sent"
            )
            findings.append(
                KeyFinding(
                    category="browser_queueing",
                    severity=IssueSeverity.MEDIUM,
                    summary=(
                        f"{len(issues)} request(s) to {domain} queued in the browser for "
                        f"over {format_duration_ms(self.settings.blocking_ms)} "
                        f"(longest {format_duration_ms(worst.duration_ms or 0.0)})"
                    ),
                    recommendation=(
                        f"{cause}; in flight during the longest queue: {holders}"
                        if holders
                        else cause
                    ),
                )
            )
        return findings

    # 800 ms is the upper end of a "good" time to first byte in Google's web.dev guidance.
    STANDS_OUT_MIN_WAIT_MS = 800.0
    STANDS_OUT_RATIO = 4.0
    STANDS_OUT_MIN_SAMPLES = 10

    def _slowest_server_time_findings(self, report: HarAnalysisReport) -> list[KeyFinding]:
        candidates = [e for e in report.endpoints if e.served_wait_timings.count]
        if not candidates:
            return []
        overall = candidates[0]
        findings = [self._wait_finding(report, overall, "Slowest wait", "slowest_server_time")]
        leaders: dict[bool, EndpointStats] = {}
        for static, label in ((True, "static"), (False, "non-static")):
            group = next((e for e in candidates if is_static_url(e.url_pattern) == static), None)
            if group and group is not overall:
                leaders[static] = group
                findings.append(
                    self._wait_finding(report, group, f"Slowest {label} wait", "resource_wait")
                )
        if self.settings.wait_overrides or self.settings.profile != "compatibility":
            others = [
                e
                for e in candidates
                if e is not overall
                and self.settings.wait_severity(e.url_pattern, tail_value(e.served_wait_timings))
                and e is not leaders.get(is_static_url(e.url_pattern))
            ]
            others.sort(
                key=lambda e: list(IssueSeverity).index(
                    self.settings.wait_severity(e.url_pattern, tail_value(e.served_wait_timings))
                    or IssueSeverity.LOW
                )
            )
            findings.extend(
                self._wait_finding(report, e, "Above threshold", "endpoint_wait")
                for e in others[: self.FINDING_LIST_LIMIT]
            )
        return findings

    def _wait_finding(
        self, report: HarAnalysisReport, slowest: EndpointStats, label: str, category: str
    ) -> KeyFinding:
        value = tail_value(slowest.served_wait_timings)
        typical = known_ms(report.ttfb_timings.p50)
        threshold = format_duration_ms(self.settings.limits(urlsplit(slowest.url_pattern).path)[0])
        is_slow = self.settings.wait_severity(slowest.url_pattern, value)
        stands_out = (
            report.ttfb_timings.count >= self.STANDS_OUT_MIN_SAMPLES
            and value > self.STANDS_OUT_MIN_WAIT_MS
            and value >= typical * self.STANDS_OUT_RATIO
        )
        if is_slow:
            severity = is_slow
            advice = (
                "TTFB covers network round trip, proxies and the application; compare "
                "with connection setup, then correlate proxy and "
                "application access timings. Inspect dependency timings "
                "if server latency is confirmed"
            )
        elif stands_out:
            severity = IssueSeverity.MEDIUM
            advice = (
                f"Much slower than the typical wait in this capture "
                f"({format_duration_ms(typical)}), though below the {threshold} slow threshold; "
                "look at what this endpoint does that the others do not"
            )
        else:
            severity = IssueSeverity.LOW
            advice = (
                f"At the {threshold} slow threshold"
                if value == self.settings.limits(urlsplit(slowest.url_pattern).path)[0]
                else f"Below the {threshold} slow threshold"
            )
        parts = urlsplit(slowest.url_pattern)
        return KeyFinding(
            category=category,
            severity=severity,
            summary=(
                f"{label} (TTFB) among non-5xx responses: "
                f"{slowest.method} {parts.netloc}{parts.path} "
                f"{tail_label(slowest.served_wait_timings)} {format_duration_ms(value)} "
                f"(n={slowest.served_wait_timings.count})"
            ),
            recommendation=advice,
        )

    def _frontend_findings(self, report: HarAnalysisReport) -> list[KeyFinding]:
        """Generic web-performance advice; reported in an informational section."""
        findings: list[KeyFinding] = []
        if report.slow_dns_count > 1 and tail_value(report.dns_timings) > self.DNS_P95_THRESHOLD_MS:
            findings.append(
                KeyFinding(
                    category="dns",
                    severity=IssueSeverity.MEDIUM,
                    summary=(
                        f"DNS resolution {tail_label(report.dns_timings)} "
                        f"{format_duration_ms(tail_value(report.dns_timings))} "
                        f"(n={report.dns_timings.count})"
                    ),
                    recommendation="Consider DNS prefetching or preconnect hints",
                    frontend=True,
                )
            )

        if report.http_version_distribution and report.total_requests > 0:
            http11_count = sum(
                count
                for version, count in report.http_version_distribution.items()
                if "1.1" in version
            )
            http11_pct = http11_count / report.total_requests * 100
            if http11_pct > self.HTTP11_DOMINANCE_PCT and report.queued_http11_count:
                findings.append(
                    KeyFinding(
                        category="protocol",
                        severity=IssueSeverity.MEDIUM,
                        summary=(
                            f"{http11_pct:.0f}% of requests use HTTP/1.1, "
                            f"{report.queued_http11_count} exceeded the queue threshold"
                        ),
                        recommendation=(
                            "Check connection contention and test multiplexing with the "
                            "same workload"
                        ),
                        frontend=True,
                    )
                )

        comp = report.compression_analysis
        if comp and comp.compressible_uncompressed_count > 0:
            findings.append(
                KeyFinding(
                    category="compression",
                    severity=IssueSeverity.MEDIUM,
                    summary=(
                        f"{comp.compressible_uncompressed_count} response(s) "
                        f"({format_bytes(comp.compressible_uncompressed_bytes)}) could "
                        "benefit from compression"
                    ),
                    recommendation=(
                        "Check Accept-Encoding, Content-Encoding and proxy configuration. "
                        "Measure encoded bytes for these responses before changing compression."
                    ),
                    frontend=True,
                )
            )

        cache = report.cache_analysis
        if cache and cache.static_repeat_count:
            findings.append(
                KeyFinding(
                    category="caching",
                    severity=IssueSeverity.MEDIUM,
                    summary=(
                        f"{cache.static_repeat_count} static URL(s) fetched repeatedly over "
                        "the network with no cache hit or 304 "
                        f"({format_bytes(cache.static_repeat_bytes)} total). "
                        "Potential repeat body savings with stable ETags: "
                        f"{format_bytes(cache.possible_savings_bytes)}"
                    ),
                    recommendation=(
                        "Verify freshness, validators, request cache directives and Vary for these "
                        "static resources"
                    ),
                    frontend=True,
                )
            )
        return findings

    def _generate_key_findings(
        self, report: HarAnalysisReport, diagnostics: list[KeyFinding]
    ) -> list[KeyFinding]:
        """Synthesize findings: backend signals first, front-end advice flagged separately."""
        findings: list[KeyFinding] = [
            *diagnostics,
            *self._outage_findings(report),
            *self._timeout_cluster_findings(report),
            *self._server_error_findings(report),
            *self._retry_findings(report),
            *self._elapsed_findings(report),
            *self._network_error_findings(report),
            *self._stall_findings(report),
            *self._session_findings(report),
            *self._request_limit_findings(report),
            *self._slowest_server_time_findings(report),
        ]

        # A domain whose failures are already named as an outage is not reported again.
        outage_domains = {
            s.domain for s in report.service_failures if s.is_outage and not is_static_path(s.path)
        }
        critical_domains = [
            d.domain
            for d in report.domains
            if d.health == DomainHealth.CRITICAL and d.domain not in outage_domains
        ]
        if critical_domains:
            findings.append(
                KeyFinding(
                    category="domain_health",
                    severity=IssueSeverity.CRITICAL,
                    summary=(
                        f"{len(critical_domains)} host(s) had a critical failure rate "
                        "in this capture: "
                        f"{', '.join(critical_domains)}"
                    ),
                    recommendation="Review the response and network error counts for these hosts",
                )
            )

        loops = [i for i in report.issues if i.issue_type == IssueType.REDIRECT_LOOP]
        if loops:
            confirmed_count = sum(bool(i.details["confirmed"]) for i in loops)
            findings.append(
                KeyFinding(
                    category="redirect_loop",
                    severity=min((i.severity for i in loops), key=list(IssueSeverity).index),
                    summary=(
                        f"{len(loops)} redirect cycle(s), {confirmed_count} confirmed by "
                        "browser errors"
                    ),
                    confidence="confirmed" if confirmed_count else "medium",
                    interpretation=(
                        "Browser redirect errors confirm at least one loop."
                        if confirmed_count
                        else "An incomplete capture may end during a normal login."
                    ),
                    recommendation=(
                        "Verify the final response, login return URLs, cookies and proxy rewrites"
                    ),
                )
            )

        rate_limited = [i for i in report.issues if i.issue_type == IssueType.RATE_LIMITED]
        if rate_limited:
            findings.append(
                KeyFinding(
                    category="rate_limiting",
                    severity=IssueSeverity.HIGH,
                    summary=(
                        f"{len(rate_limited)} request(s) throttled (429) "
                        f"on {', '.join(sorted({i.domain for i in rate_limited}))}"
                    ),
                    recommendation="Reduce request frequency or implement backoff/retry logic",
                )
            )

        # A run on one endpoint is that endpoint's incident; a run across several
        # endpoints is its own signal (something they share failed).
        shared_runs = [b for b in report.error_bursts if b.endpoint_count > 1]
        if shared_runs:
            total_burst_errors = sum(b.error_count for b in shared_runs)
            all_domains = sorted({d for b in shared_runs for d in b.affected_domains})
            findings.append(
                KeyFinding(
                    category="error_burst",
                    severity=IssueSeverity.HIGH,
                    summary=(
                        f"{total_burst_errors} errors on several endpoints failed together in "
                        f"{len(shared_runs)} run(s) (each failing within "
                        f"{format_duration_ms(self.ERROR_BURST_WINDOW_MS)} of the previous) "
                        f"affecting {', '.join(all_domains)}"
                    ),
                    recommendation=(
                        "Different endpoints failing at the same moment points at something "
                        "they share (a backend node, a proxy, a database); see the Error "
                        "Runs table for the times"
                    ),
                )
            )

        findings.extend(self._bottleneck_findings(report))
        findings.extend(self._queueing_findings(report))
        findings.extend(self._connection_churn_findings(report))
        findings.extend(self._clock_offset_findings(report))
        findings.extend(self._frontend_findings(report))

        for finding in findings:
            self._explain(finding)
        severity_order = {sev: idx for idx, sev in enumerate(IssueSeverity)}
        priority = {cat: idx for idx, cat in enumerate(self.FINDING_CATEGORY_PRIORITY)}
        return sorted(
            findings,
            key=lambda f: (
                f.frontend,
                severity_order[f.severity],
                priority.get(f.category, len(priority)),
            ),
        )

    @staticmethod
    def _explain(finding: KeyFinding) -> None:
        if finding.interpretation:
            return
        if finding.category in {"server_errors", "rate_limiting", "always_rejected"}:
            finding.confidence = "confirmed"
            finding.interpretation = (
                "HTTP responses establish the outcome. Check which tier sent them."
            )
        elif finding.category in {
            "elapsed",
            "bottleneck",
            "slowest_server_time",
            "resource_wait",
            "endpoint_wait",
            "browser_queueing",
            "dns",
        }:
            finding.confidence = "high"
            finding.interpretation = "Measured time alone cannot establish user impact."
        elif finding.category in {
            "jvm_stall",
            "retries",
            "session",
            "clock_offset",
            "protocol",
            "unreached_external",
        }:
            finding.confidence = "low"
            finding.interpretation = "Other causes can produce this pattern."
        elif finding.category == "timeout_cluster":
            finding.interpretation = "Timing similarity cannot identify the enforcing tier."
        elif finding.category == "redirect_loop":
            finding.interpretation = "An incomplete capture may end during a normal login."
        else:
            finding.interpretation = (
                "Check the affected requests before generalizing beyond this capture."
            )

    def _bottleneck_findings(self, report: HarAnalysisReport) -> list[KeyFinding]:
        phase_totals = {
            "Blocked": report.blocked_timings.total_duration_ms,
            "Send": report.send_timings.total_duration_ms,
            "DNS": report.dns_timings.total_duration_ms,
            "Connect (excl. TLS)": report.connect_timings.total_duration_ms,
            "SSL": report.ssl_timings.total_duration_ms,
            "TTFB": report.ttfb_timings.total_duration_ms,
            "Receive": report.receive_timings.total_duration_ms,
        }
        grand_total = sum(phase_totals.values())
        if grand_total <= 0:
            return []
        dominant_phase = max(phase_totals, key=lambda k: phase_totals[k])
        dominant_pct = phase_totals[dominant_phase] / grand_total * 100
        if dominant_pct < self.BOTTLENECK_DOMINANCE_PCT:
            return []
        phase_recommendations = {
            "Blocked": (
                "Inspect browser queueing and concurrent requests; HAR cannot prove its cause"
            ),
            "Send": "Inspect upload size, link speed and server request-body consumption",
            "DNS": "Check repeated lookups and resolver latency by host",
            "Connect (excl. TLS)": "Check for connection pooling issues or high network latency",
            "SSL": "Investigate TLS handshake overhead; consider session resumption",
            "TTFB": (
                "Waiting for the first byte dominates (normal for API traffic); it covers "
                "network round trip, proxies and the application — see slowest endpoints"
            ),
            "Receive": (
                "Time went into receiving bodies: large or uncompressed responses, a slow "
                "link, or responses the server streams as it produces them"
            ),
        }
        # Waiting on the server side dominating is the normal state for API traffic; a
        # network phase dominating is not.
        phase_labels = dict(PHASE_DISPLAY_NAMES)
        if "HTTP/3" in report.http_version_distribution:
            phase_labels["Connect (excl. TLS)"] = "Connect (excl. TLS)"
        return [
            KeyFinding(
                category="bottleneck",
                severity=IssueSeverity.LOW,
                summary=(
                    f"{phase_labels.get(dominant_phase, dominant_phase)} accounts "
                    f"for {dominant_pct:.0f}% of summed phase time "
                    f"({format_duration_ms(phase_totals[dominant_phase])} of "
                    f"{format_duration_ms(grand_total)}, {report.overall_timings.count} "
                    "measured requests)"
                ),
                recommendation=phase_recommendations[dominant_phase],
            )
        ]


# =============================================================================
# Output Formatter
# =============================================================================


def _opportunities(report: HarAnalysisReport) -> list[tuple[str, str, str]]:
    """Rank observed time costs, without adding overlapping windows."""
    costs: list[tuple[float, str, str]] = []
    if report.elapsed:
        costs.extend(
            (
                item.alone_ms,
                "Only active endpoint",
                f"{item.method} {item.domain}{item.endpoint}",
            )
            for item in report.elapsed.endpoints[:5]
            if item.alone_ms >= HarAnalyzer.ELAPSED_MIN_ALONE_MS
        )
    costs.extend(
        (chain.elapsed_ms, "Possible retries", f"{chain.method} {chain.domain}{chain.endpoint}")
        for chain in report.retry_chains[:5]
    )
    costs.extend(
        (path.active_ms, "Linked requests", f"#{path.requests[0]} → #{path.requests[-1]}")
        for path in report.dependencies[:5]
        if path.active_ms >= HarAnalyzer.ELAPSED_MIN_ALONE_MS
    )
    costs.extend(
        (request.blocked_ms, "Browser queue", f"#{request.entry_index}")
        for request in report.slowest_requests
        if request.blocked_ms > report.settings.blocking_ms
    )
    return [
        (name, detail, format_duration_ms(cost))
        for cost, name, detail in sorted(costs, reverse=True)[:5]
    ]
