"""The graphs tab: patterns the waterfall cannot show."""

# pyqtgraph ships neither type stubs nor a py.typed marker, so what it returns is unknown to
# the type checker. It is used only in this module, which is why these are off only here.
# pyright: reportUnknownMemberType=false, reportUnknownVariableType=false
# pyright: reportUnknownArgumentType=false, reportMissingTypeStubs=false
# pyright: reportUntypedBaseClass=false, reportAttributeAccessIssue=false

from __future__ import annotations

import math
from typing import Any, override

import pyqtgraph as pg
from PySide6.QtCore import Qt, Signal, Slot
from PySide6.QtWidgets import (
    QHBoxLayout,
    QScrollArea,
    QSplitter,
    QVBoxLayout,
    QWidget,
)

from ..cli import (
    EndpointStats,
    HarAnalysisReport,
    RequestOutcome,
    format_duration_ms,
    known_ms,
    tail_label,
    tail_value,
)
from .rows import Phase, RequestRow, host_phases, time_buckets
from .style import Switch, card
from .theme import Theme
from .waterfall import format_offset, status_text
from .widgets import Bar, BarList, BarSegment, Legend, heading_label, hint_label

BAR_ROWS = 12
LEFT_AXIS_WIDTH = 70
LOG_FLOOR_MS = 0.1  # log scale needs a floor; shorter requests are drawn on it
TIP_LIMIT = 3


class OffsetAxis(pg.AxisItem):
    """Time since the capture started."""

    @override
    def tickStrings(self, values: list[float], scale: float, spacing: float) -> list[str]:
        return [format_offset(round(value, 3)) if value >= 0 else "" for value in values]


class DurationAxis(pg.AxisItem):
    """Response times; on the log scale one label per factor of ten."""

    is_log = False

    @override
    def tickValues(
        self, minVal: float, maxVal: float, size: float
    ) -> list[tuple[float, list[float]]]:
        if not self.is_log:
            return super().tickValues(minVal, maxVal, size)
        return [(1.0, [float(v) for v in range(math.ceil(minVal), math.floor(maxVal) + 1)])]

    @override
    def tickStrings(self, values: list[float], scale: float, spacing: float) -> list[str]:
        if self.is_log:
            return [f"{10**value:g} ms" if value < 3 else f"{10 ** (value - 3):g} s"  # noqa: PLR2004 - 10^3 ms is one second
                    for value in values]  # fmt: skip
        return [format_offset(round(value, 3)) for value in values]


def _titled(title: str, *extra: QWidget) -> QHBoxLayout:
    line = QHBoxLayout()
    line.addWidget(heading_label(title))
    line.addStretch(1)
    for widget in extra:
        line.addWidget(widget)
    return line


class GraphsPage(QWidget):
    """Response times and request counts over time, time per host, slowest endpoints."""

    request_clicked = Signal(int)  # entry index
    host_clicked = Signal(object)  # host name
    endpoint_clicked = Signal(object)  # EndpointStats

    def __init__(self, theme: Theme) -> None:
        """Create an empty page."""
        super().__init__()
        self.theme = theme
        self._rows: list[RequestRow] = []
        self._report: HarAnalysisReport | None = None
        self.log_scale = Switch("Log scale")
        self.scatter_note = hint_label()
        self.outcome_legend = Legend()
        self.phase_legend = Legend()
        self.count_title = heading_label("Requests started")
        self.host_bars = BarList()
        self.host_note = hint_label()
        self.endpoint_bars = BarList()
        self._duration_axis = DurationAxis("left")
        self.time_plot = self._plot({"left": self._duration_axis})
        self.count_plot = self._plot({})
        self.count_plot.setXLink(self.time_plot)
        self.points: dict[str, Any] = {}
        self._build_layout()
        self.log_scale.toggled.connect(self._log_scale_changed)
        self.host_bars.bar_clicked.connect(self.host_clicked)
        self.endpoint_bars.bar_clicked.connect(self.endpoint_clicked)

    # ---------------------------------------------------------------- layout

    @staticmethod
    def _plot(axes: dict[str, Any]) -> Any:
        plot: Any = pg.PlotWidget(axisItems={"bottom": OffsetAxis("bottom"), **axes})
        plot.setMenuEnabled(False)
        plot.hideButtons()
        plot.setMinimumHeight(110)
        plot.setMouseEnabled(x=True, y=False)
        for name in ("left", "bottom"):
            plot.getAxis(name).enableAutoSIPrefix(False)
        plot.getAxis("left").setWidth(LEFT_AXIS_WIDTH)
        return plot

    def _build_layout(self) -> None:
        over_time, time_layout = card(margin=12)
        time_layout.addLayout(
            _titled(
                "Response time by start time",
                self.scatter_note,
                self.outcome_legend,
                self.log_scale,
            )
        )
        time_layout.addWidget(self.time_plot, 3)
        time_layout.addWidget(self.count_title)
        time_layout.addWidget(self.count_plot, 2)

        hosts = self._bars_side(
            _titled("Where the time goes, by host"),
            self.host_note,
            self.phase_legend,
            bars=self.host_bars,
        )
        endpoints = self._bars_side(
            _titled("Slowest endpoints"),
            hint_label("Wait for the first byte: median (solid) and tail (pale). 5xx left out."),
            bars=self.endpoint_bars,
        )
        bars = QSplitter(Qt.Orientation.Horizontal)
        bars.addWidget(hosts)
        bars.addWidget(endpoints)
        bars.setHandleWidth(12)
        bars.setSizes([640, 640])
        whole = QSplitter(Qt.Orientation.Vertical)
        whole.addWidget(over_time)
        whole.addWidget(bars)
        whole.setHandleWidth(12)
        whole.setSizes([440, 340])
        layout = QVBoxLayout(self)
        layout.setContentsMargins(0, 0, 0, 0)
        layout.addWidget(whole)

    @staticmethod
    def _bars_side(title: QHBoxLayout, *notes: QWidget, bars: BarList) -> QWidget:
        area = QScrollArea()
        area.setWidget(bars)
        area.setWidgetResizable(True)
        area.setFrameShape(QScrollArea.Shape.NoFrame)
        area.viewport().setAutoFillBackground(False)
        bars.setAutoFillBackground(False)
        side, layout = card(margin=12)
        layout.addLayout(title)
        for note in notes:
            layout.addWidget(note)
        layout.addWidget(area, 1)
        return side

    # ---------------------------------------------------------------- content

    def show_capture(self, rows: list[RequestRow], report: HarAnalysisReport) -> None:
        """Draw a newly opened capture."""
        self._rows, self._report = rows, report
        self._draw()

    def set_theme(self, theme: Theme) -> None:
        """Change colors."""
        self.theme = theme
        self._draw()

    def _draw(self) -> None:
        theme = self.theme
        self.log_scale.set_colors(theme.answered, theme)
        self.outcome_legend.set_items(
            [
                ("Answered", theme.answered),
                ("Failed", theme.failed),
                ("Cancelled or not sent", theme.informational),
            ],
            marks="●▲■",
        )
        self.phase_legend.set_items([(str(phase), theme.phases[phase]) for phase in Phase])
        for plot in (self.time_plot, self.count_plot):
            plot.setBackground(theme.surface)
            plot.showGrid(x=False, y=True, alpha=0.15)
            for name in ("left", "bottom"):
                plot.getAxis(name).setPen(pg.mkPen(theme.muted_text))
                plot.getAxis(name).setTextPen(pg.mkPen(theme.muted_text))
        self._draw_times()
        self._draw_counts()
        self._draw_hosts()
        self._draw_endpoints()

    def _color(self, row: RequestRow) -> tuple[str, str, str]:
        """Group name, color and shape of a request's point."""
        if row.is_problem:
            return "failed", self.theme.failed, "t1"
        if row.outcome == RequestOutcome.ABORTED:
            return "informational", self.theme.informational, "s"
        return "answered", self.theme.answered, "o"

    @staticmethod
    def _tip(x: float, y: float, data: RequestRow) -> str:
        del x, y
        return (
            f"{data.method} {data.host}{data.path_template}\n"
            f"{status_text(data)}, {format_duration_ms(data.total_ms)}"
        )

    @Slot()
    def _log_scale_changed(self) -> None:
        self._draw_times(reset_x=False)

    def _draw_times(self, *, reset_x: bool = True) -> None:
        is_log = self.log_scale.isChecked()
        requests = [row for row in self._rows if not row.stream_kind]
        drawn = [row for row in requests if row.total_ms >= 0]
        self.time_plot.clear()
        self.points = {}
        self._duration_axis.is_log = is_log
        self._duration_axis.picture = None  # pyqtgraph keeps the drawn axis until told not to
        for group in ("answered", "informational", "failed"):  # failures on top
            members = [row for row in drawn if self._color(row)[0] == group]
            if not members:
                continue
            _, color, symbol = self._color(members[0])
            heights = [
                math.log10(max(row.total_ms, LOG_FLOOR_MS)) if is_log else row.total_ms
                for row in members
            ]
            item = pg.ScatterPlotItem(
                x=[row.offset_ms for row in members],
                y=heights,
                data=members,
                symbol=symbol,
                size=9,
                brush=pg.mkBrush(color),
                pen=pg.mkPen(self.theme.surface, width=1),
                hoverable=True,
                hoverPen=pg.mkPen(self.theme.text, width=2),
                tip=self._tip,
            )
            item.sigClicked.connect(self._point_clicked)
            self.time_plot.addItem(item)
            self.points[group] = item
        longest = max((row.total_ms for row in drawn), default=1.0)
        low = math.log10(LOG_FLOOR_MS) - 0.2 if is_log else 0.0
        high = math.log10(max(longest, 1.0)) + 0.2 if is_log else longest * 1.08 or 1.0
        self.time_plot.setYRange(low, high, padding=0)
        if reset_x:
            buckets, width = time_buckets(self._rows)
            start = min((row.offset_ms for row in requests), default=0.0)
            if buckets:
                start = min(start, buckets[0].start_ms)
            end = max((row.offset_ms for row in requests), default=0.0)
            if buckets:
                end = max(end, buckets[-1].start_ms + width)
            span = max(end - start, 1.0)
            self.time_plot.setLimits(xMin=start - span * 0.03, xMax=end + span * 0.03)
            self.time_plot.setXRange(start - span * 0.01, end + span * 0.03, padding=0)
        missing = len(requests) - len(drawn)
        streams = len(self._rows) - len(requests)
        notes = [f"{missing:,} without a recorded duration"] if missing else []
        notes += [f"{streams:,} long-lived connections"] if streams else []
        self.scatter_note.setText(f"Not drawn: {', '.join(notes)}" if notes else "")

    @Slot(object, object, object)
    def _point_clicked(self, _item: object, points: Any, _event: object) -> None:
        if len(points):
            row: RequestRow = points[0].data()
            self.request_clicked.emit(row.entry_index)

    def _draw_counts(self) -> None:
        self.count_plot.clear()
        buckets, width = time_buckets(self._rows)
        self.count_title.setText(f"Requests started, per {format_offset(width)}")
        floor = [0] * len(buckets)
        for counts, color in (
            ([b.answered for b in buckets], self.theme.answered),
            ([b.informational for b in buckets], self.theme.informational),
            ([b.failed for b in buckets], self.theme.failed),
        ):
            self.count_plot.addItem(
                pg.BarGraphItem(
                    x0=[b.start_ms for b in buckets],
                    width=width,
                    y0=floor,
                    height=counts,
                    brush=pg.mkBrush(color),
                    pen=pg.mkPen(self.theme.surface, width=1),
                )
            )
            floor = [low + count for low, count in zip(floor, counts, strict=True)]
        self.count_plot.setYRange(0, max(floor, default=1) * 1.08, padding=0)

    def _draw_hosts(self) -> None:
        hosts = host_phases(self._rows)
        bars: list[Bar] = []
        for host in hosts[:BAR_ROWS]:
            parts = [(phase, value) for phase, value in host.phase_ms.items() if value > 0]
            tip = "\n".join(f"{phase}: {format_duration_ms(value)}" for phase, value in parts)
            bars.append(
                Bar(
                    label=host.host,
                    segments=tuple(
                        BarSegment(value, self.theme.phases[phase]) for phase, value in parts
                    ),
                    text=f"{format_duration_ms(host.total_ms)} ({host.request_count:,})",
                    tip=f"{host.host}\n{tip}\nClick to list its requests",
                    key=host.host,
                )
            )
        self.host_bars.set_bars(bars)
        note = "Summed over requests answered over the network, which overlap (count in brackets)."
        if len(hosts) > BAR_ROWS:
            note += f" Top {BAR_ROWS} of {len(hosts)} hosts."
        self.host_note.setText(note)

    def _draw_endpoints(self) -> None:
        endpoints = self._report.endpoints if self._report else []  # slowest tail first
        self.endpoint_bars.set_bars(
            [
                self._endpoint_bar(endpoint)
                for endpoint in endpoints
                if endpoint.served_wait_timings.count
            ][:BAR_ROWS]
        )

    def _endpoint_bar(self, endpoint: EndpointStats) -> Bar:
        waits = endpoint.served_wait_timings
        median = known_ms(waits.p50)
        tail = tail_value(waits)
        name = endpoint.url_pattern.partition("://")[2]
        text = format_duration_ms(tail)
        if waits.count > 1:
            text = f"{format_duration_ms(median)} / {text} {tail_label(waits)}"
        return Bar(
            label=name,
            segments=(BarSegment(median, self.theme.phases[Phase.WAIT]),),
            text=text,
            tip=f"{endpoint.method} {name}\n{waits.count:,} measured\nClick to list its requests",
            key=endpoint,
            track=tail,
        )
