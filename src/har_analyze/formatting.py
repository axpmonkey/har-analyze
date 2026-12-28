"""Pure formatting, URL redaction, path templating, and atomic file helpers."""

from __future__ import annotations

import os
import re
import tempfile
from dataclasses import dataclass
from datetime import timedelta
from fnmatch import fnmatchcase
from pathlib import Path
from urllib.parse import SplitResult, unquote_plus, urlparse, urlsplit, urlunsplit

__all__ = [
    "REDACTED",
    "ExpectedRule",
    "PathTemplateRule",
    "format_bucket",
    "format_bytes",
    "format_duration",
    "format_duration_ms",
    "host_port",
    "is_static_path",
    "is_static_url",
    "md_cell",
    "md_code",
    "md_table",
    "normalize_http_version",
    "parse_nonneg_int",
    "percentile_sorted",
    "redact_full_url",
    "redact_text_urls",
    "redact_url",
    "site_of",
    "split_header_fields",
    "strip_url_credentials",
    "template_path",
    "write_text_atomic",
]


def parse_nonneg_int(value: str) -> int | None:
    """Parse an ASCII non-negative integer string, returning None otherwise."""
    stripped = value.strip()
    return int(stripped) if stripped.isascii() and stripped.isdigit() else None


def normalize_http_version(value: str) -> str:
    """``HTTP/1.0``, ``HTTP/1.1``, ``HTTP/2``, ``HTTP/3``, or "" when not recorded.

    Producers write ``h2``, ``http/2.0``, ``HTTP/2.0``, ``h3``, ``h3-29``, ``http/1.1`` ...
    """
    text = value.strip().lower()
    if not text:
        return ""
    if text.startswith(("h3", "http/3", "http/2+quic")) or "quic" in text:
        return "HTTP/3"
    if text in ("h2", "h2c") or text.startswith("http/2"):
        return "HTTP/2"
    if text.startswith("http/1.0"):
        return "HTTP/1.0"
    if text.startswith(("http/1.1", "http/1")):
        return "HTTP/1.1"
    return value.strip()


_STATUS_PATTERN_RE = re.compile(r"^[1-5](?:[0-9]{2}|xx)$")


@dataclass(frozen=True)
class ExpectedRule:
    """A response that is normal for the application (counted, never escalated).

    Text form is ``STATUS:PATH_GLOB``, e.g. ``401:/SASLogon/*`` or ``4xx:*/favicon.ico``.
    """

    status_pattern: str
    path_glob: str

    @classmethod
    def parse(cls, text: str) -> ExpectedRule:
        """Parse ``STATUS:PATH_GLOB``; raise ValueError when malformed."""
        status_part, separator, path_glob = text.strip().partition(":")
        status_pattern = status_part.strip().lower()
        if not separator or not path_glob or not _STATUS_PATTERN_RE.match(status_pattern):
            raise ValueError(
                f"Invalid expected rule {text!r}; use STATUS:PATH_GLOB, e.g. 401:/SASLogon/*"
            )
        return cls(status_pattern=status_pattern, path_glob=path_glob.strip())

    def matches(self, status: int, path: str) -> bool:
        """Return True when the status and URL path match this rule."""
        status_text = str(status)
        if self.status_pattern.endswith("xx"):
            status_ok = status_text[:1] == self.status_pattern[0] and len(status_text) == 3  # noqa: PLR2004
        else:
            status_ok = status_text == self.status_pattern
        return status_ok and fnmatchcase(path, self.path_glob)

    def __str__(self) -> str:
        """Return the rule in its ``STATUS:PATH_GLOB`` text form."""
        return f"{self.status_pattern}:{self.path_glob}"


@dataclass(frozen=True)
class PathTemplateRule:
    """User rule replacing a whole path segment matching ``pattern`` with ``{name}``."""

    pattern: re.Pattern[str]
    name: str

    @classmethod
    def parse(cls, text: str) -> PathTemplateRule:
        """Parse ``REGEX=NAME``; raise ValueError when malformed."""
        regex, separator, name = text.rpartition("=")
        if not separator or not regex or not name.strip():
            raise ValueError(f"Invalid path rule {text!r}; use REGEX=NAME, e.g. [A-Z]{{3}}\\d+=id")
        try:
            pattern = re.compile(regex)
        except re.error as exc:
            raise ValueError(f"Invalid regex in path rule {text!r}: {exc}") from exc
        return cls(pattern=pattern, name=name.strip())


_UUID_SEGMENT_RE = re.compile(
    r"^[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}$"
)
_DIGITS_SEGMENT_RE = re.compile(r"^\d+$")
_LONG_HEX_SEGMENT_RE = re.compile(r"^[0-9a-fA-F]{16,}$")


def template_path(path: str, rules: tuple[PathTemplateRule, ...] = ()) -> str:
    """Replace ID-like path segments so one endpoint is not split into many.

    User rules are tried first, then UUID -> ``{uuid}``, all digits -> ``{n}``,
    hex of 16+ chars -> ``{hex}``.
    """
    path = re.sub(r"(?i);jsessionid=[^/;?#]*", ";jsessionid=<redacted>", path)
    templated: list[str] = []
    for segment in (path or "/").split("/"):
        replacement = segment
        if segment:
            for rule in rules:
                if rule.pattern.fullmatch(segment):
                    replacement = f"{{{rule.name}}}"
                    break
            else:
                if _UUID_SEGMENT_RE.match(segment):
                    replacement = "{uuid}"
                elif _DIGITS_SEGMENT_RE.match(segment):
                    replacement = "{n}"
                elif _LONG_HEX_SEGMENT_RE.match(segment):
                    replacement = "{hex}"
        templated.append(replacement)
    return "/".join(templated) or "/"


REDACTED = "<redacted>"
_URL_TOKEN_RE = re.compile(r"[A-Za-z][A-Za-z0-9+.-]*://[^\s\"'<>()\[\]{}]+(?<![,;:.])")
_JSESSIONID_PATH_RE = re.compile(r"(?i);jsessionid=[^/;?#]*")


def host_port(parts: SplitResult) -> str:
    """Return ``host`` or ``host:port`` without any embedded ``user:pass@`` credentials."""
    hostname = parts.hostname or ""
    if ":" in hostname and not hostname.startswith("["):
        hostname = f"[{hostname}]"
    try:
        port = parts.port
    except ValueError:
        return hostname
    return f"{hostname}:{port}" if port is not None else hostname


def strip_url_credentials(url: str) -> str:
    """Remove any embedded ``user:pass@`` userinfo from a URL."""
    try:
        parts = urlsplit(url)
    except ValueError:
        return url
    if parts.username is None and parts.password is None:
        return url
    return urlunsplit((parts.scheme, host_port(parts), parts.path, parts.query, parts.fragment))


def redact_url(url: str, *, show_query: bool = False) -> str:
    """Return the URL's path with query values and fragment redacted.

    SAS Logon / OAuth flows carry ``ticket=``, ``code=``, ``state=`` and
    ``access_token=`` in the query or fragment, so values are hidden by default.
    Bare query tokens without ``=`` (e.g. ``?secret_token``) are redacted completely.
    """
    parts = urlsplit(url)
    path = _JSESSIONID_PATH_RE.sub(";jsessionid=<redacted>", parts.path or "/")
    if show_query:
        query = f"?{parts.query}" if parts.query else ""
        fragment = f"#{parts.fragment}" if parts.fragment else ""
        return f"{path}{query}{fragment}"
    query = ""
    if parts.query:
        redacted_items: list[str] = []
        for segment in parts.query.split("&"):
            if not segment:
                continue
            if "=" in segment:
                name, _, _ = segment.partition("=")
                redacted_items.append(f"{unquote_plus(name)}={REDACTED}" if name else REDACTED)
            else:
                redacted_items.append(REDACTED)
        query = "?" + "&".join(redacted_items) if redacted_items else f"?{REDACTED}"
    fragment = f"#{REDACTED}" if parts.fragment else ""
    return f"{path}{query}{fragment}"


def redact_full_url(url: str, *, show_query: bool = False) -> str:
    """Redact credentials, ``;jsessionid=``, query values and fragment in a full URL."""
    try:
        parts = urlsplit(url)
    except ValueError:
        return REDACTED
    if not parts.scheme:
        return redact_url(url, show_query=show_query)
    target_host = host_port(parts) if (parts.username or parts.password) else parts.netloc
    return f"{parts.scheme}://{target_host}{redact_url(url, show_query=show_query)}"


def redact_text_urls(text: str, *, show_query: bool = False) -> str:
    """Redact every URL inside free text (and bare relative URLs with query/fragment)."""
    if not text:
        return text
    if (
        text.startswith("/")
        and not any(ch.isspace() for ch in text)
        and ("?" in text or "#" in text or _JSESSIONID_PATH_RE.search(text))
    ):
        return redact_url(text, show_query=show_query)
    return _URL_TOKEN_RE.sub(
        lambda m: redact_full_url(m.group(0), show_query=show_query),
        text,
    )


# Network error classification. Chrome records ``_error: "net::ERR_*"``; Firefox uses
# ``NS_*`` names; WebKit (via Playwright) and mitmproxy write free text. Matching is
# case-insensitive on substrings; the first matching category wins, so specific
# markers come before general ones.


def split_header_fields(value: str, delimiter: str) -> list[str]:
    """Split HTTP list/parameter fields without interpreting quoted delimiters."""
    fields: list[str] = []
    start = 0
    quoted = False
    escaped = False
    for position, character in enumerate(value):
        if escaped:
            escaped = False
        elif quoted and character == "\\":
            escaped = True
        elif character == '"':
            quoted = not quoted
        elif character == delimiter and not quoted:
            fields.append(value[start:position])
            start = position + 1
    fields.append(value[start:])
    return fields


_SHARED_SECOND_LEVEL_LABELS = frozenset(
    {"ac", "co", "com", "edu", "go", "gob", "gov", "gouv", "mil", "ne", "net", "or", "org"}
)


def site_of(url: str) -> str:
    """The registered name a URL's host is under (``api.example.co.uk`` -> ``example.co.uk``).

    Empty for IP addresses and single-label names: those are internal, never "another site".
    """
    host = (urlsplit(url).hostname or "").rstrip(".").lower()
    labels = host.split(".")
    if len(labels) == 1 or ":" in host or labels[-1].isdigit():
        return ""
    under_shared = (
        len(labels) > 2  # noqa: PLR2004 - a name below the two-label public suffix
        and len(labels[-1]) == 2  # noqa: PLR2004 - country codes have two letters
        and labels[-2] in _SHARED_SECOND_LEVEL_LABELS
    )
    return ".".join(labels[-3 if under_shared else -2 :])


def percentile_sorted(sorted_values: list[float], pct: float) -> float:
    """Linear-interpolated percentile of a pre-sorted list (same method as gc-analyze)."""
    if not sorted_values:
        return 0.0
    rank = (len(sorted_values) - 1) * (pct / 100)
    lower_index = int(rank)
    fraction = rank - lower_index
    if lower_index + 1 < len(sorted_values):
        lower = sorted_values[lower_index]
        return lower + fraction * (sorted_values[lower_index + 1] - lower)
    return sorted_values[lower_index]


_STATIC_SUFFIXES = (
    ".css",
    ".js",
    ".png",
    ".jpg",
    ".jpeg",
    ".gif",
    ".svg",
    ".ico",
    ".woff",
    ".woff2",
    ".ttf",
    ".otf",
    ".eot",
    ".map",
)
_STATIC_PREFIXES = ("/images/", "/styles/", "/static/", "/assets/", "/fonts/")


def is_static_path(path: str) -> bool:
    """Heuristic for service paths to exclude static assets."""
    path_lower = (path or "").lower()
    if path_lower.endswith(_STATIC_SUFFIXES):
        return True
    return path_lower.startswith(_STATIC_PREFIXES)


def is_static_url(url: str) -> bool:
    """Check if a URL points to a static asset."""
    return is_static_path(urlparse(url).path)


_SECONDS_PER_MINUTE = 60


def format_bucket(seconds: int) -> str:
    """``10 s`` / ``5 min`` / ``6 h`` for a timeline bucket length."""
    if seconds < _SECONDS_PER_MINUTE:
        return f"{seconds} s"
    if seconds < _SECONDS_PER_MINUTE * _SECONDS_PER_MINUTE:
        return f"{seconds // _SECONDS_PER_MINUTE} min"
    return f"{seconds // (_SECONDS_PER_MINUTE * _SECONDS_PER_MINUTE)} h"


def format_duration(td: timedelta) -> str:
    """A timedelta in the one duration style (see ``format_duration_ms``)."""
    return format_duration_ms(td.total_seconds() * 1000)


def md_cell(text: str) -> str:
    """Escape a value for use inside a Markdown table cell."""
    return text.replace("|", "\\|").replace("\r", " ").replace("\n", " ")


def md_code(text: str) -> str:
    """Wrap ``text`` in an inline Markdown code span safe against embedded backticks."""
    escaped = md_cell(text)
    if "`" not in escaped:
        return f"`{escaped}`"
    fence = "`" * (max(len(run) for run in re.findall(r"`+", escaped)) + 1)
    pad = " " if escaped.startswith("`") or escaped.endswith("`") else ""
    return f"{fence}{pad}{escaped}{pad}{fence}"


def md_table(headers: tuple[str, ...], rows: list[tuple[str, ...]]) -> list[str]:
    """Render a Markdown table; every cell is escaped."""
    lines = [
        "| " + " | ".join(headers) + " |",
        "|" + "|".join("---" for _ in headers) + "|",
    ]
    lines.extend("| " + " | ".join(md_cell(cell) for cell in row) + " |" for row in rows)
    return lines


_BINARY_UNITS = ("KiB", "MiB", "GiB", "TiB")
_MS_PER_SECOND = 1000.0
_MS_PER_MINUTE = 60_000.0
_MINUTES_PER_HOUR = 60


def format_bytes(size_bytes: float) -> str:
    """``512 B``, ``1.5 KiB``, ``200.0 MiB`` (1024-based); ``unknown`` when negative.

    A non-zero size never prints as zero: anything below 1 KiB is shown in bytes.
    """
    if size_bytes < 0:
        return "unknown"
    if 0 < size_bytes < 1:
        return "<1 B"
    if size_bytes < 1024:  # noqa: PLR2004 - one KiB
        return f"{size_bytes:,.0f} B"
    value = float(size_bytes) / 1024
    unit_index = 0
    while round(value, 1) >= 1024 and unit_index < len(_BINARY_UNITS) - 1:  # noqa: PLR2004
        value /= 1024
        unit_index += 1
    return f"{value:,.1f} {_BINARY_UNITS[unit_index]}"


def format_duration_ms(milliseconds: float) -> str:
    """One duration style everywhere: ``<1 ms``, ``250 ms``, ``1.51 s``, ``2 min 5 s``.

    Precision is 1 ms below one second and 10 ms up to a minute (trailing zeros
    dropped); a non-zero duration never prints as zero. ``-`` when not recorded.
    """
    if milliseconds < 0:
        return "-"
    if milliseconds == 0:
        return "0 ms"
    if milliseconds < 1:
        return "<1 ms"
    if round(milliseconds) < _MS_PER_SECOND:
        return f"{milliseconds:.0f} ms"
    if round(milliseconds, -1) < _MS_PER_MINUTE:
        seconds = f"{milliseconds / _MS_PER_SECOND:.2f}".rstrip("0").rstrip(".")
        return f"{seconds} s"
    return _format_minutes(milliseconds)


def _format_minutes(milliseconds: float) -> str:
    """``1 min 0.4 s`` (10 ms precision) below an hour, ``2 h 5 min`` above."""
    minutes, rest_ms = divmod(round(milliseconds, -1), _MS_PER_MINUTE)
    if minutes < _MINUTES_PER_HOUR:
        seconds = f"{rest_ms / _MS_PER_SECOND:.2f}".rstrip("0").rstrip(".")
        return f"{minutes:.0f} min {seconds} s"
    hours, minutes = divmod(minutes, _MINUTES_PER_HOUR)
    return f"{hours:.0f} h {minutes:.0f} min"


def write_text_atomic(path: Path, text: str) -> None:
    """Write ``text`` to ``path`` via a unique temp file and replace, cleaning up on error."""
    fd, tmp_name = tempfile.mkstemp(
        dir=path.parent, prefix=f".{path.name}.", suffix=".tmp", text=True
    )
    temp_path = Path(tmp_name)
    try:
        with os.fdopen(fd, "w", encoding="utf-8") as handle:
            handle.write(text)
        temp_path.replace(path)
    except BaseException:
        temp_path.unlink(missing_ok=True)
        raise
