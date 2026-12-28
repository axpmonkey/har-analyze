"""Streaming HAR 1.2 file and dictionary loader."""

from __future__ import annotations

import re
from pathlib import Path
from typing import Any, cast
from urllib.parse import urlsplit

from pydantic import ValidationError

from ._jsonstream import JSONStreamError, ObjectBuilder, iter_json_events
from .models import (
    ERROR_BODY_MAX_CHARS,
    HTTP_STATUS_BAD_REQUEST,
    NETWORK_URL_SCHEMES,
    PLAIN_SCHEMES,
    SKIPPED_ENTRY_REASON_LIMIT,
    Har,
    HarCreator,
    HarEntry,
    HarFormatError,
    HarLoadNotes,
    HarLog,
    HarPage,
)

__all__ = ["CREATOR_SCAN_BYTES", "load_har", "load_har_file"]


def _slim_entry(raw_entry: object) -> object:
    """Drop what the analysis never reads before validation (keeps memory bounded).

    Response text is kept only for 4xx/5xx responses (error-page fingerprints), capped.
    """
    if not isinstance(raw_entry, dict):
        return raw_entry
    entry = cast("dict[str, Any]", raw_entry)
    response = entry.get("response")
    if isinstance(response, dict):
        response_fields = cast("dict[str, Any]", response)
        content = response_fields.get("content")
        if isinstance(content, dict):
            content_fields = cast("dict[str, Any]", content)
            status = response_fields.get("status")
            text = content_fields.get("text")
            if isinstance(text, str):
                if isinstance(status, int) and status >= HTTP_STATUS_BAD_REQUEST:
                    content_fields["text"] = text[: ERROR_BODY_MAX_CHARS * 2]
                else:
                    content_fields.pop("text", None)
    return entry


class _HarAccumulator:
    """Collects entries one at a time so a file never has to be held whole."""

    def __init__(self, producer: str = "") -> None:
        self.producer = producer
        self.notes = HarLoadNotes()
        self.entries: list[HarEntry] = []
        self.raw_entry_count = 0

    def add(self, raw_entry: object) -> None:
        self.raw_entry_count += 1
        entry_index = self.raw_entry_count
        try:
            entry = HarEntry.model_validate(
                _slim_entry(raw_entry), context={"producer": self.producer}
            )
        except ValidationError as exc:
            self.notes.skipped_entry_count += 1
            if len(self.notes.skipped_entry_reasons) < SKIPPED_ENTRY_REASON_LIMIT:
                first_error = exc.errors()[0]
                field_path = ".".join(str(part) for part in first_error["loc"]) or "entry"
                self.notes.skipped_entry_reasons.append(
                    f"entry {entry_index}: {field_path}: {first_error['msg']}"
                )
            return
        if urlsplit(entry.request.url).scheme.lower() not in NETWORK_URL_SCHEMES:
            self.notes.non_http_entry_count += 1
            return
        entry.entry_index = entry_index
        entry.producer = self.producer
        self.notes.corrected_duration_count += entry.duration_source == "corrected"
        self.entries.append(entry)

    def build(self, log_fields: dict[str, Any]) -> Har:
        if self.raw_entry_count and not self.entries:
            reasons = "; ".join(self.notes.skipped_entry_reasons) or "no http(s) entries"
            raise HarFormatError(
                f"No usable entries in HAR ({self.raw_entry_count} present): {reasons}"
            )

        def creator(value: object) -> HarCreator | None:
            try:
                return HarCreator.model_validate(value) if isinstance(value, dict) else None
            except ValidationError:
                return None

        pages: list[HarPage] = []
        raw_pages = log_fields.get("pages")
        if isinstance(raw_pages, list):
            for raw_page in cast("list[object]", raw_pages):
                try:
                    pages.append(HarPage.model_validate(raw_page))
                except ValidationError:
                    continue
        version = log_fields.get("version")
        parsed_creator = creator(log_fields.get("creator"))
        actual_producer = parsed_creator.name if parsed_creator else ""
        if actual_producer and actual_producer != self.producer:
            is_mitmproxy = actual_producer.lower() == "mitmproxy"
            for entry in self.entries:
                entry.producer = actual_producer
                if (
                    is_mitmproxy
                    and entry.duration_source == "corrected"
                    and entry.timings.ssl > 0
                    and urlsplit(entry.request.url).scheme.lower() not in PLAIN_SCHEMES
                ):
                    entry.timings.connect = (
                        entry.timings.connect + entry.timings.ssl
                        if entry.timings.connect >= 0
                        else entry.timings.ssl
                    )
                    entry.time += entry.timings.ssl
                    entry.duration_source = "recorded"
                    self.notes.corrected_duration_count = max(
                        self.notes.corrected_duration_count - 1, 0
                    )
        # Entries are already validated: construct the containers without re-running
        # entry validators (which would repeat their warnings).
        return Har.model_construct(
            log=HarLog.model_construct(
                version=version if isinstance(version, str) else "",
                entries=self.entries,
                pages=pages,
                creator=parsed_creator,
                browser=creator(log_fields.get("browser")),
            ),
            load_notes=self.notes,
        )


def load_har(raw_data: object) -> Har:
    """Build a ``Har`` from already-parsed JSON, entry by entry.

    An entry that cannot be used (no URL, start time or status) is skipped and counted
    instead of rejecting the capture; entries that never touched the network (``data:``,
    ``blob:``, browser-extension URLs) are dropped and counted. Raises HarFormatError
    when the document is not a HAR or no entry is usable.
    """
    log_data = cast("dict[str, Any]", raw_data).get("log") if isinstance(raw_data, dict) else None
    if not isinstance(log_data, dict):
        raise HarFormatError("Not a HAR file: no top-level 'log' object")
    log_fields = cast("dict[str, Any]", log_data)
    raw_entries = log_fields.get("entries")
    if not isinstance(raw_entries, list):
        raise HarFormatError("Not a HAR file: 'log.entries' is not a list")
    creator_fields = log_fields.get("creator")
    producer = (
        str(cast("dict[str, Any]", creator_fields).get("name", ""))
        if isinstance(creator_fields, dict)
        else ""
    )
    accumulator = _HarAccumulator(producer)
    for raw_entry in cast("list[object]", raw_entries):
        accumulator.add(raw_entry)
    return accumulator.build(log_fields)


_UTF8_BOM = b"\xef\xbb\xbf"
_CREATOR_NAME_RE = re.compile(rb'"creator"\s*:\s*\{[^{}]*?"name"\s*:\s*"([^"\\]{1,100})"')
CREATOR_SCAN_BYTES = 65_536
_ENTRY_PREFIX = "log.entries.item"
_LOG_SCALARS = ("log.version", "log.creator", "log.browser", "log.pages")


class _HarEventCollector:
    """Turns ijson events into log fields and entries (one entry built at a time)."""

    def __init__(self, accumulator: _HarAccumulator) -> None:
        self.accumulator = accumulator
        self.log_fields: dict[str, Any] = {}
        self.saw_log = False
        self.saw_entries = False
        self._builder: ObjectBuilder | None = None
        self._builder_prefix = ""

    def feed(self, prefix: str, event: str, value: object) -> None:
        if self._builder is not None:
            self._builder.event(event, value)
            if prefix == self._builder_prefix and event in ("end_map", "end_array"):
                self._finish(self._builder.value)
            return
        if prefix == "log" and event == "start_map":
            self.saw_log = True
        elif prefix == "log.entries" and event == "start_array":
            self.saw_entries = True
        elif prefix == _ENTRY_PREFIX or prefix in _LOG_SCALARS:
            if event in ("start_map", "start_array"):
                self._builder = ObjectBuilder()
                self._builder.event(event, value)
                self._builder_prefix = prefix
            else:  # a scalar where an object was expected
                self._builder_prefix = prefix
                self._finish(value)

    def _finish(self, value: object) -> None:
        if self._builder_prefix == _ENTRY_PREFIX:
            self.accumulator.add(value)
        else:
            self.log_fields[self._builder_prefix.removeprefix("log.")] = value
        self._builder = None


def load_har_file(path: Path) -> Har:
    """Stream a HAR file from disk: one entry is in memory as raw JSON at a time.

    Response bodies of non-error responses are discarded as each entry is read, so
    memory use grows with the number of entries, not with the size of the bodies.
    Raises HarFormatError for files that are not JSON or not a HAR.
    """
    with path.open("rb") as handle:
        head = handle.read(CREATOR_SCAN_BYTES)
    # Only scan before ``"entries"`` so an entry body containing ``"creator"`` cannot false-match.
    creator_match = _CREATOR_NAME_RE.search(head.split(b'"entries"', 1)[0])
    collector = _HarEventCollector(
        _HarAccumulator(
            creator_match.group(1).decode("utf-8", errors="ignore") if creator_match else ""
        )
    )
    with path.open("rb") as handle:
        if handle.read(len(_UTF8_BOM)) != _UTF8_BOM:  # Windows tools write a BOM
            handle.seek(0)
        try:
            for prefix, event, value in iter_json_events(handle):
                collector.feed(prefix, event, value)
        except JSONStreamError as exc:
            raise HarFormatError(f"Not valid JSON: {exc}") from exc
    if not collector.saw_log:
        raise HarFormatError("Not a HAR file: no top-level 'log' object")
    if not collector.saw_entries:
        raise HarFormatError("Not a HAR file: 'log.entries' is not a list")
    return collector.accumulator.build(collector.log_fields)


# =============================================================================
# Settings, Rules and Shared Helpers
# =============================================================================
