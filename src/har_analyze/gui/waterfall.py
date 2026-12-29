"""The Waterfall tab: linked timeline strip, request waterfall table, and JVM inspector."""

from __future__ import annotations

import math
from collections.abc import Callable
from dataclasses import replace
from datetime import UTC, datetime
from html import escape
from typing import cast, override

from PySide6.QtCore import QEvent, QModelIndex, QObject, QRect, QRectF, QSize, Qt, Signal, Slot
from PySide6.QtGui import (
    QBrush,
    QColor,
    QGuiApplication,
    QPainter,
    QPen,
    QWheelEvent,
)
from PySide6.QtWidgets import (
    QComboBox,
    QHBoxLayout,
    QHeaderView,
    QLineEdit,
    QPushButton,
    QScrollBar,
    QSplitter,
    QStyle,
    QStyledItemDelegate,
    QStyleOptionViewItem,
    QTableView,
    QToolButton,
    QVBoxLayout,
    QWidget,
)

from ..formatting import format_bytes, format_duration_ms
from ..presentation import TimeAnnotation
from ..records import (
    Phase,
    RequestFilter,
    RequestRecord,
    display_name,
    distinct,
    format_log_search,
    phase_label,
    status_text,
)
from .style import ChoiceBox, Switch
from .theme import LIGHT, Theme
from .timeline_strip import TimelineStrip, format_offset
from .widgets import (
    AnyIndex,
    Column,
    Legend,
    RowsModel,
    configure_table,
    hint_label,
    plain_label,
    text_browser,
)

ALL_HOSTS = "All hosts"
ALL_KINDS = "All types"
NOT_RECORDED = "-"
WATERFALL_COLUMN = 8
COLUMN_WIDTHS = (44, 68, 150, 190, 200, 88, 94, 72)
SHRINKING_COLUMNS = {2: 64, 3: 110, 4: 110, 5: 74}
WATERFALL_MIN_SHARE = 0.4
TICK_STEPS = (1.0, 2.0, 5.0)
MIN_SPAN_MS = 1.0
ZOOM_STEP = 1.25
SCROLL_STEPS = 10_000
WHEEL_NOTCH = 120
COPY_TEXT = "Copy for log search"


def tick_values(start_ms: float, end_ms: float, count: int) -> list[float]:
    """Round times inside a range, at most about ``count`` of them."""
    wanted = (end_ms - start_ms) / max(count, 1)
    if wanted <= 0:
        return []
    decade = 10 ** math.floor(math.log10(wanted))
    step = next((s * decade for s in TICK_STEPS if s * decade >= wanted), 10 * decade)
    first = math.ceil(start_ms / step)
    return [index * step for index in range(first, math.floor(end_ms / step) + 1)]


class TimeView(QObject):
    """The part of the capture the waterfall column shows."""

    changed = Signal()

    def __init__(self) -> None:
        """Start with one second."""
        super().__init__()
        self.full = (0.0, 1000.0)
        self.start, self.end = self.full

    @property
    def span(self) -> float:
        """Milliseconds shown."""
        return self.end - self.start

    def fit(self, start_ms: float, end_ms: float) -> None:
        """Show exactly this range and make it the limit for zooming and scrolling."""
        end_ms = max(end_ms, start_ms + MIN_SPAN_MS)
        self.full = (start_ms, end_ms)
        self.start, self.end = self.full
        self.changed.emit()

    def zoom(self, factor: float, center_ms: float | None = None) -> None:
        """Show ``factor`` times less time, keeping ``center_ms`` where it is."""
        limit = self.full[1] - self.full[0]
        span = min(max(self.span / factor, min(MIN_SPAN_MS, limit)), limit)
        center = (self.start + self.end) / 2 if center_ms is None else center_ms
        share = (center - self.start) / self.span
        self.move_to(center - share * span, span)

    def move_to(self, start_ms: float, span: float | None = None) -> None:
        """Scroll, without leaving the full range."""
        span = self.span if span is None else span
        self.start = min(max(start_ms, self.full[0]), self.full[1] - span)
        self.end = self.start + span
        self.changed.emit()

    def x(self, milliseconds: float, rect: QRectF) -> float:
        """Horizontal position of a time inside ``rect``."""
        return rect.left() + (milliseconds - self.start) / self.span * rect.width()

    def time_at(self, x: float, rect: QRectF) -> float:
        """Time at a horizontal position inside ``rect``."""
        return self.start + (x - rect.left()) / max(rect.width(), 1.0) * self.span


def plot_area(rect: QRect) -> QRectF:
    """The part of a waterfall cell that is drawn in; the header uses the same margins."""
    return QRectF(rect).adjusted(8, 0, -8, 0)


def draw_grid(painter: QPainter, area: QRectF, view: TimeView, color: str) -> list[float]:
    """Vertical lines at round times; returns the times."""
    ticks = tick_values(view.start, view.end, int(area.width() // 90))
    painter.setPen(QPen(QColor(color), 1))
    for tick in ticks:
        x = view.x(tick, area)
        painter.drawLine(int(x), int(area.top()), int(x), int(area.bottom()) + 1)
    return ticks


class TimeHeader(QHeaderView):
    """Table header whose waterfall column carries the time axis."""

    def __init__(self, time_view: TimeView, parent: QWidget) -> None:
        """Create the header of a table that shows ``time_view``."""
        super().__init__(Qt.Orientation.Horizontal, parent)
        self._time_view = time_view
        self.theme = LIGHT
        self.setSectionsClickable(True)
        self.setHighlightSections(False)

    @override
    def paintSection(self, painter: QPainter, rect: QRect, logicalIndex: int, /) -> None:
        if logicalIndex != WATERFALL_COLUMN:
            super().paintSection(painter, rect, logicalIndex)
            return
        painter.save()
        area = plot_area(rect)
        painter.fillRect(rect, QColor(self.theme.surface))
        painter.setClipRect(rect)
        ticks = draw_grid(painter, area, self._time_view, self.theme.grid)
        painter.setPen(QColor(self.theme.border))
        painter.drawLine(rect.bottomLeft(), rect.bottomRight())
        painter.setPen(QColor(self.theme.muted_text))
        for tick in ticks:
            left = self._time_view.x(tick, area) + 4
            painter.drawText(
                QRectF(left, rect.top(), 120, rect.height()),
                int(Qt.AlignmentFlag.AlignVCenter | Qt.AlignmentFlag.AlignLeft),
                format_offset(tick),
            )
        painter.restore()


class WaterfallDelegate(QStyledItemDelegate):
    """Draws one request's phases from recorded values only."""

    BAR_HEIGHT = 12
    MIN_WIDTH = 2.0

    def __init__(
        self, model: RowsModel[RequestRecord], time_view: TimeView, theme: Theme, parent: QWidget
    ) -> None:
        """Create the painter for the waterfall column of ``model``."""
        super().__init__(parent)
        self._model = model
        self._time_view = time_view
        self.theme = theme

    @override
    def sizeHint(self, option: QStyleOptionViewItem, index: AnyIndex, /) -> QSize:
        return QSize(400, 22)

    @override
    def paint(self, painter: QPainter, option: QStyleOptionViewItem, index: AnyIndex, /) -> None:
        super().paint(painter, option, index)
        if option.state & QStyle.StateFlag.State_Selected:
            painter.fillRect(option.rect, QColor(self.theme.surface))
        rect = option.rect
        painter.save()
        painter.setClipRect(rect)
        area = plot_area(rect)
        draw_grid(painter, area, self._time_view, self.theme.grid)
        self._draw_request(painter, area, self._model.rows[index.row()])
        painter.restore()

    def _draw_request(self, painter: QPainter, area: QRectF, row: RequestRecord) -> None:
        view, theme = self._time_view, self.theme
        top = area.center().y() - self.BAR_HEIGHT / 2
        failed = row.is_problem
        left = view.x(row.offset_ms, area)

        def bar(start_ms: float, length_ms: float, brush: QBrush) -> None:
            x = view.x(start_ms, area)
            width = max(length_ms / view.span * area.width(), 0.0)
            painter.fillRect(QRectF(x, top, width, self.BAR_HEIGHT), brush)

        cursor = row.offset_ms
        if row.stream_kind:
            pale = QColor(theme.answered)
            pale.setAlpha(70)
            bar(cursor, max(row.total_ms, 0.0), QBrush(pale))
        else:
            for phase in Phase:
                length = row.phases.get(phase, 0.0)
                bar(cursor, length, QBrush(QColor(theme.phases[phase])))
                cursor += length
            if row.unexplained_ms > 0:
                hatch = QBrush(QColor(theme.muted_text), Qt.BrushStyle.BDiagPattern)
                bar(cursor, row.unexplained_ms, hatch)
        right = max(view.x(max(cursor, row.end_ms), area), left + self.MIN_WIDTH)
        if right - left <= self.MIN_WIDTH:
            color = theme.failed if failed else theme.answered
            painter.fillRect(QRectF(left, top, self.MIN_WIDTH, self.BAR_HEIGHT), QColor(color))
        if failed:
            painter.setPen(QPen(QColor(theme.failed), 1.5))
            painter.drawRect(QRectF(left - 1.5, top - 1.5, right - left + 3, self.BAR_HEIGHT + 3))
        self._draw_duration(painter, area, row, left, right)

    def _draw_duration(
        self, painter: QPainter, area: QRectF, row: RequestRecord, left: float, right: float
    ) -> None:
        if right < area.left() or left > area.right():
            return
        text = format_duration_ms(row.total_ms) if row.total_ms >= 0 else "duration not recorded"
        width = painter.fontMetrics().horizontalAdvance(text) + 4
        x = right + 6 if right + 6 + width <= area.right() else left - 6 - width
        if x < area.left():
            return
        painter.setPen(QColor(self.theme.muted_text))
        painter.drawText(
            QRectF(x, area.top(), width, area.height()), int(Qt.AlignmentFlag.AlignVCenter), text
        )


def size_text(row: RequestRecord) -> str:
    """Bytes that crossed the network, or where the response came from instead."""
    if row.local_source:
        return "cache" if row.local_source == "browser cache" else "worker"
    return NOT_RECORDED if row.wire_bytes < 0 else format_bytes(row.wire_bytes)


def known(value: float) -> float | None:
    """A value for sorting; None (always last) when it was not recorded."""
    return None if value < 0 else value


def details_html(
    row: RequestRecord, theme: Theme, *, show_query: bool, has_http3: bool = False
) -> str:
    """3-column JVM request inspector: Phases + Server-Timing | Tier & Errors | Log Correlation."""

    def pairs(heading: str, items: list[tuple[str, str]]) -> str:
        filtered = [(name, val) for name, val in items if val]
        if not filtered:
            return ""
        cells = "".join(
            f'<tr><td style="color:{theme.muted_text}; padding-right:12px">{escape(name)}</td>'
            f"<td>{escape(value)}</td></tr>"
            for name, value in filtered
        )
        return (
            f'<div style="font-weight:600; margin-bottom:4px">{escape(heading)}</div>'
            f'<table cellspacing="0" cellpadding="2">{cells}</table>'
        )

    def utc(ts: datetime | None) -> str:
        if ts is None:
            return ""
        return ts.astimezone(UTC).isoformat(timespec="milliseconds").replace("+00:00", "Z")

    path = row.path_with_query if show_query else row.path
    source = f"answered by the {row.local_source}" if row.local_source else ""

    phases = "".join(
        f'<tr><td><span style="color:{theme.phases[phase]}">&#9632;</span> '
        f"{escape(phase_label(phase, has_http3=has_http3))}</td>"
        f'<td align="right" style="padding-left:12px">'
        f"{escape(format_duration_ms(row.phases.get(phase, -1.0)))}</td></tr>"
        for phase in Phase
    )
    if row.unexplained_ms >= 1:
        phases += (
            f'<tr><td>Not broken down</td><td align="right" style="padding-left:12px">'
            f"{format_duration_ms(row.unexplained_ms)}</td></tr>"
        )
    server_timing_rows = "".join(
        f'<tr><td style="color:{theme.muted_text}">Server: {escape(name)}</td>'
        f'<td align="right" style="padding-left:12px">{escape(format_duration_ms(value))}</td></tr>'
        for name, value in row.server_timings.items()
    )
    total = escape(format_duration_ms(row.total_ms))
    timing_col = (
        '<div style="font-weight:600; margin-bottom:4px">Timings</div>'
        f'<table cellspacing="0" cellpadding="2">{phases}'
        f'<tr><td><b>Total</b></td><td align="right" style="padding-left:12px">'
        f"<b>{total}</b></td></tr>{server_timing_rows}</table>"
    )

    exception_text = row.error_exception
    if exception_text and row.error_root_cause and row.error_root_cause != exception_text:
        exception_text += f" (root cause {row.error_root_cause})"
    if exception_text and row.error_first_frame:
        exception_text += f" at {row.error_first_frame}"

    tier_col = pairs(
        "Tier & Error Clues",
        [
            ("Status", status_text(row)),
            ("Error", row.error_text),
            ("Responder", row.error_responder),
            ("Proxy reason", row.error_proxy_reason),
            ("Java exception", exception_text),
            ("Protocol", row.protocol),
            ("Type", row.kind),
            ("Source", source),
            ("Transferred", format_bytes(row.wire_bytes)),
            ("Body, decoded", format_bytes(row.body_bytes)),
            (
                "Request body",
                format_bytes(row.request_body_bytes) if row.request_body_bytes > 0 else "",
            ),
            ("Request headers", row.request_header_note),
            ("Connection", row.connection),
            *(("Warning", warning) for warning in row.warnings),
        ],
    )

    offset_note = (
        f"Date header differs {row.clock_offset_seconds:+.0f}s from browser"
        if row.clock_offset_seconds is not None
        else ""
    )
    correlation_col = pairs(
        "Log Correlation (UTC)",
        [
            ("Send estimate", utc(row.sent_at) or utc(row.started)),
            ("First byte", utc(row.headers_at)),
            ("Finished", utc(row.ended_at)),
            ("Server IP", row.server_ip),
            ("Node / route", row.node),
            ("Clock offset", offset_note),
            *sorted(row.correlation.items()),
        ],
    )

    started = row.started.isoformat(timespec="milliseconds")
    return (
        f"<p><b>{escape(row.method)}</b> {escape(row.host)}{escape(path)}<br>"
        f'<span style="color:{theme.muted_text}">HAR entry {row.entry_index}, started {started} '
        f"({format_offset(round(row.offset_ms, 1))} into the capture)</span></p>"
        f'<table><tr><td valign="top" style="padding-right:32px">{timing_col}</td>'
        f'<td valign="top" style="padding-right:32px">{tier_col}</td>'
        f'<td valign="top">{correlation_col}</td></tr></table>'
    )


class WaterfallPage(QWidget):
    """Linked timeline strip, filters, waterfall table, and JVM request inspector."""

    def __init__(self, theme: Theme) -> None:
        """Create an empty Waterfall tab."""
        super().__init__()
        self.theme = theme
        self.show_query = False
        self._has_http3 = False
        self.row_filter = RequestFilter()
        self.time_view = TimeView()
        self._rows: list[RequestRecord] = []
        self._changing_controls = False

        self.timeline_strip = TimelineStrip(theme)
        self.timeline_strip.request_clicked.connect(self.select_request)
        self.timeline_strip.range_selected.connect(self._time_range_brushed)
        self.timeline_strip.range_cleared.connect(self._clear_time_range)

        self.model: RowsModel[RequestRecord] = RowsModel(
            self._columns(),
            color_of=self._text_color,
            tip_of=lambda row: (
                f"<qt>{escape(row.method)} {escape(row.host)}{escape(self._path(row))}"
                f"<br>{escape(status_text(row))}</qt>"
            ),
        )
        self.table = QTableView()
        self.table.setObjectName("waterfall")
        self.header = TimeHeader(self.time_view, self.table)
        self.table.setHorizontalHeader(self.header)
        self.table.setModel(self.model)
        configure_table(self.table)
        self.delegate = WaterfallDelegate(self.model, self.time_view, theme, self.table)
        self.table.setItemDelegateForColumn(WATERFALL_COLUMN, self.delegate)
        for column, width in enumerate(COLUMN_WIDTHS):
            self.table.setColumnWidth(column, width)
        self.header.setStretchLastSection(True)
        self._columns_set_by_hand = False
        self.header.sectionResized.connect(self._section_resized)
        self.table.viewport().installEventFilter(self)
        self.table.selectionModel().selectionChanged.connect(self._selection_changed)
        self.model.modelReset.connect(self._selection_changed)

        self.search = QLineEdit()
        self.host_choice = ChoiceBox()
        self.kind_choice = ChoiceBox()
        self.problems_only = Switch("Failures only")
        self.chosen_button = QPushButton()
        self.range_button = QPushButton()
        self.count_label = plain_label()
        self.legend = Legend()
        self.time_scroll = QScrollBar(Qt.Orientation.Horizontal)
        self.details = text_browser()
        self.copy_button = QPushButton(COPY_TEXT)
        self.copy_button.setToolTip(
            "Copy UTC send/first-byte times, path, status, responder and correlation IDs"
        )
        self.copy_button.clicked.connect(self._copy_for_log_search)
        self.details_side = QWidget()
        self.time_view.changed.connect(self._time_view_changed)
        self.time_scroll.valueChanged.connect(self._scrolled)
        self._build_layout()

    def _build_layout(self) -> None:
        self.search.setPlaceholderText("Find URL, status, IP, node, exception, or correlation ID")
        self.search.setClearButtonEnabled(True)
        self.search.textChanged.connect(self._controls_changed)
        self.host_choice.setSizeAdjustPolicy(QComboBox.SizeAdjustPolicy.AdjustToContents)
        self.host_choice.setMaximumWidth(280)
        self.kind_choice.setSizeAdjustPolicy(QComboBox.SizeAdjustPolicy.AdjustToContents)
        self.host_choice.activated.connect(self._controls_changed)
        self.kind_choice.activated.connect(self._controls_changed)
        self.problems_only.toggled.connect(self._controls_changed)
        self.chosen_button.clicked.connect(self._clear_chosen)
        self.chosen_button.hide()
        self.range_button.clicked.connect(self._clear_time_range)
        self.range_button.hide()

        filters = QHBoxLayout()
        filters.addWidget(self.search, 1)
        for widget in (
            self.host_choice,
            self.kind_choice,
            self.problems_only,
            self.chosen_button,
            self.range_button,
        ):
            filters.addWidget(widget)
        filters.addWidget(self.count_label)

        axis_controls = QHBoxLayout()
        axis_controls.addWidget(self.legend)
        axis_controls.addStretch(1)
        axis_controls.addWidget(hint_label("Click a request for details. Ctrl/⌘ + scroll zooms."))
        actions: tuple[tuple[str, str, Callable[[], None]], ...] = (
            ("-", "Show more time", lambda: self.time_view.zoom(1 / ZOOM_STEP**2)),
            ("+", "Show less time", lambda: self.time_view.zoom(ZOOM_STEP**2)),
            ("Fit", "Show all listed requests", self.fit),
        )
        for text, tip, action in actions:
            button = QToolButton()
            button.setObjectName("small")
            button.setText(text)
            button.setToolTip(tip)
            button.clicked.connect(action)
            axis_controls.addWidget(button)

        table_side = QWidget()
        table_layout = QVBoxLayout(table_side)
        table_layout.setContentsMargins(0, 0, 0, 0)
        table_layout.addWidget(self.table, 1)
        table_layout.addWidget(self.time_scroll)

        details_layout = QHBoxLayout(self.details_side)
        details_layout.setContentsMargins(0, 0, 8, 0)
        details_layout.addWidget(self.details, 1)
        details_layout.addWidget(self.copy_button, 0, Qt.AlignmentFlag.AlignTop)
        self.details_side.hide()

        splitter = QSplitter(Qt.Orientation.Vertical)
        splitter.addWidget(self.timeline_strip)
        splitter.addWidget(table_side)
        splitter.addWidget(self.details_side)
        splitter.setStretchFactor(0, 0)
        splitter.setStretchFactor(1, 1)
        splitter.setSizes([210, 420, 210])

        layout = QVBoxLayout(self)
        layout.setSpacing(6)
        layout.addLayout(filters)
        layout.addLayout(axis_controls)
        layout.addWidget(splitter, 1)

    def _path(self, row: RequestRecord) -> str:
        return row.path_with_query if self.show_query else row.path

    def _name(self, row: RequestRecord) -> str:
        return display_name(row, show_query=self.show_query)

    def _columns(self) -> list[Column[RequestRecord]]:
        return [
            Column("#", lambda r: str(r.entry_index), lambda r: r.entry_index),
            Column("Method", lambda r: r.method, lambda r: r.method, is_number=False),
            Column("Status", status_text, status_text, is_number=False),
            Column("Host", lambda r: r.host, lambda r: r.host, is_number=False),
            Column("Name", self._name, self._name, is_number=False),
            Column("Type", lambda r: r.kind, lambda r: r.kind, is_number=False),
            Column("Transferred", size_text, lambda r: known(r.wire_bytes)),
            Column("Time", lambda r: format_duration_ms(r.total_ms), lambda r: known(r.total_ms)),
            Column("Waterfall", lambda _: "", lambda r: r.offset_ms, is_number=False),
        ]

    def _text_color(self, row: RequestRecord) -> str | None:
        if row.is_problem:
            return self.theme.critical
        is_quiet = row.local_source or row.error_category
        return self.theme.muted_text if is_quiet else None

    # ---------------------------------------------------------------- content

    def show_records(
        self,
        records: list[RequestRecord],
        annotations: tuple[TimeAnnotation, ...] = (),
        *,
        has_http3: bool = False,
    ) -> None:
        """Display a newly opened capture, resetting filters."""
        self._rows = records
        self._has_http3 = has_http3
        self._fill_choice(self.host_choice, ALL_HOSTS, distinct(records, lambda r: r.host))
        self._fill_choice(self.kind_choice, ALL_KINDS, distinct(records, lambda r: r.kind))
        self.timeline_strip.set_data(records, annotations)
        self._refresh_legend()
        self.apply_filter(RequestFilter())

    @staticmethod
    def _fill_choice(choice: QComboBox, everything: str, names: list[str]) -> None:
        choice.clear()
        choice.addItem(everything, "")
        for name in names:
            choice.addItem(name, name)

    def _refresh_legend(self) -> None:
        self.legend.set_items(
            [
                *(
                    (phase_label(phase, has_http3=self._has_http3), self.theme.phases[phase])
                    for phase in Phase
                ),
                ("Failed", self.theme.failed),
            ]
        )

    def set_appearance(self, theme: Theme, *, show_query: bool) -> None:
        """Update theme colors and query-string visibility."""
        query_changed = self.show_query != show_query
        self.theme = self.delegate.theme = theme
        self.show_query = show_query
        self.header.theme = theme
        self.problems_only.set_colors(theme.failed, theme)
        self.timeline_strip.set_theme(theme)
        self._refresh_legend()
        if query_changed:
            self.model.resort()
        self.table.viewport().update()
        self._selection_changed()

    def apply_filter(self, row_filter: RequestFilter, chosen_label: str = "") -> None:
        """Filter the listed requests and fit the waterfall axis to them."""
        self.row_filter = row_filter
        self._changing_controls = True
        self.search.setText(row_filter.text)
        self.host_choice.setCurrentIndex(max(self.host_choice.findData(row_filter.host), 0))
        self.kind_choice.setCurrentIndex(max(self.kind_choice.findData(row_filter.kind), 0))
        self.problems_only.setChecked(row_filter.problems_only)
        self._changing_controls = False

        self.chosen_button.setVisible(row_filter.chosen is not None)
        if chosen_label:
            text = self.fontMetrics().elidedText(chosen_label, Qt.TextElideMode.ElideMiddle, 280)
            self.chosen_button.setText(f"✕  {text}")
            self.chosen_button.setToolTip(
                f"<qt>Only {escape(chosen_label)}. Click to list all requests.</qt>"
            )

        if row_filter.time_range_ms is not None:
            low, high = row_filter.time_range_ms
            self.range_button.setText(f"✕  {format_offset(low)} - {format_offset(high)}")
            self.range_button.show()
        else:
            self.range_button.hide()
            self.timeline_strip.clear_brush()

        shown = [row for row in self._rows if row_filter.matches(row)]
        self.model.set_rows(shown)
        self.count_label.setText(f"{len(shown):,} of {len(self._rows):,} requests")
        self.fit()
        self._selection_changed()

    @Slot()
    def _controls_changed(self) -> None:
        if self._changing_controls:
            return
        self.apply_filter(
            replace(
                self.row_filter,
                text=self.search.text(),
                host=str(self.host_choice.currentData() or ""),
                kind=str(self.kind_choice.currentData() or ""),
                problems_only=self.problems_only.isChecked(),
            )
        )

    @Slot()
    def _clear_chosen(self) -> None:
        self.apply_filter(replace(self.row_filter, chosen=None))

    @Slot(float, float)
    def _time_range_brushed(self, start_ms: float, end_ms: float) -> None:
        self.apply_filter(replace(self.row_filter, time_range_ms=(start_ms, end_ms)))

    @Slot()
    def _clear_time_range(self) -> None:
        if self.row_filter.time_range_ms is not None:
            self.apply_filter(replace(self.row_filter, time_range_ms=None))

    @Slot(int)
    def select_request(self, entry_index: int) -> None:
        """Select one request, clearing filters if needed."""
        if all(row.entry_index != entry_index for row in self.model.rows):
            self.apply_filter(RequestFilter())
        for position, row in enumerate(self.model.rows):
            if row.entry_index == entry_index:
                self.table.selectRow(position)
                self.table.scrollTo(
                    self.model.index(position, 0), QTableView.ScrollHint.PositionAtCenter
                )
                return

    @Slot()
    def _selection_changed(self) -> None:
        indexes: list[QModelIndex] = self.table.selectionModel().selectedRows()
        if indexes:
            row = self.model.rows[indexes[0].row()]
            self.details.setHtml(
                details_html(
                    row,
                    self.theme,
                    show_query=self.show_query,
                    has_http3=self._has_http3,
                )
            )
        self.copy_button.setText(COPY_TEXT)
        self.details_side.setVisible(bool(indexes))

    @Slot()
    def _copy_for_log_search(self) -> None:
        indexes: list[QModelIndex] = self.table.selectionModel().selectedRows()
        if indexes:
            row = self.model.rows[indexes[0].row()]
            QGuiApplication.clipboard().setText(format_log_search(row, show_query=self.show_query))
            self.copy_button.setText("✓ Copied")

    # ---------------------------------------------------------------- time axis

    @Slot()
    def fit(self) -> None:
        """Show the full time span of the listed requests."""
        rows = self.model.rows
        start = min((row.offset_ms for row in rows), default=0.0)
        end = max(
            (max(row.end_ms, row.offset_ms + sum(row.phases.values())) for row in rows),
            default=1000.0,
        )
        self.time_view.fit(start, end)

    @Slot()
    def _time_view_changed(self) -> None:
        view = self.time_view
        full = view.full[1] - view.full[0]
        page = max(round(view.span / full * SCROLL_STEPS), 1)
        self.time_scroll.blockSignals(True)
        self.time_scroll.setPageStep(page)
        self.time_scroll.setSingleStep(max(page // 10, 1))
        self.time_scroll.setRange(0, max(SCROLL_STEPS - page, 0))
        self.time_scroll.setValue(round((view.start - view.full[0]) / full * SCROLL_STEPS))
        self.time_scroll.blockSignals(False)
        self.table.viewport().update()
        self.header.viewport().update()

    @Slot(int)
    def _scrolled(self, value: int) -> None:
        full = self.time_view.full
        self.time_view.move_to(full[0] + value / SCROLL_STEPS * (full[1] - full[0]))

    def _fit_columns(self) -> None:
        if self._columns_set_by_hand:
            return
        room = self.table.viewport().width() * (1 - WATERFALL_MIN_SHARE)
        excess = max(sum(COLUMN_WIDTHS) - room, 0.0)
        spare = sum(COLUMN_WIDTHS[column] - least for column, least in SHRINKING_COLUMNS.items())
        share = min(excess / spare, 1.0)
        for column, least in SHRINKING_COLUMNS.items():
            width = COLUMN_WIDTHS[column]
            self.table.setColumnWidth(column, round(width - (width - least) * share))

    @Slot(int, int, int)
    def _section_resized(self, column: int, _old: int, _new: int) -> None:
        dragging = QGuiApplication.mouseButtons() & Qt.MouseButton.LeftButton
        if dragging and self.header.underMouse() and column != WATERFALL_COLUMN:
            self._columns_set_by_hand = True

    def waterfall_area(self) -> QRectF:
        """Where the waterfall column draws, in table viewport coordinates."""
        left = self.table.columnViewportPosition(WATERFALL_COLUMN)
        return plot_area(QRect(left, 0, self.table.columnWidth(WATERFALL_COLUMN), 1))

    @override
    def eventFilter(self, watched: QObject, event: QEvent) -> bool:
        if watched is self.table.viewport() and event.type() == QEvent.Type.Wheel:
            return self._wheel(cast("QWheelEvent", event))
        if watched is self.table.viewport() and event.type() == QEvent.Type.Resize:
            self._fit_columns()
        return super().eventFilter(watched, event)

    def _wheel(self, event: QWheelEvent) -> bool:
        area = self.waterfall_area()
        x, turned = event.position().x(), event.angleDelta()
        if x < area.left():
            return False
        if event.modifiers() & Qt.KeyboardModifier.ControlModifier:
            factor = ZOOM_STEP ** (turned.y() / WHEEL_NOTCH)
            self.time_view.zoom(factor, self.time_view.time_at(x, area))
            return True
        if abs(turned.x()) > abs(turned.y()):
            moved = turned.x() / WHEEL_NOTCH * self.time_view.span / 10
            self.time_view.move_to(self.time_view.start - moved)
            return True
        return False
