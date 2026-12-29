"""Collapsible JVM-aware timeline strip embedded above the Waterfall table.

Plots request latency (Total or Wait/TTFB) over time with:
- Vertical shaded bands for host-wide stalls (STW GC / thread starvation) and error bursts
- Horizontal dashed threshold lines for timeout clusters (and matching config settings)
- X-linked in-flight concurrency curve + failed-request bars underneath
- Optional time-range brush that live-filters the Waterfall table below
"""

# pyqtgraph ships neither type stubs nor a py.typed marker.
# pyright: reportUnknownMemberType=false, reportUnknownVariableType=false
# pyright: reportUnknownArgumentType=false, reportMissingTypeStubs=false
# pyright: reportUntypedBaseClass=false, reportAttributeAccessIssue=false

from __future__ import annotations

import math
from typing import Any, override

import pyqtgraph as pg
from PySide6.QtCore import Qt, Signal, Slot
from PySide6.QtGui import QColor
from PySide6.QtWidgets import QHBoxLayout, QPushButton, QToolButton, QVBoxLayout, QWidget

from ..formatting import format_duration_ms
from ..models import RequestOutcome
from ..presentation import TimeAnnotation
from ..records import RequestRecord, concurrency_series, status_text, time_buckets
from .style import ChoiceBox, Switch
from .theme import Theme
from .widgets import Legend, hint_label

LEFT_AXIS_WIDTH = 66
LOG_FLOOR_MS = 0.1


def format_offset(milliseconds: float) -> str:
    """Time since capture start, concise enough for axis ticks."""
    if abs(milliseconds) < 1000:  # noqa: PLR2004
        return f"{milliseconds:g} ms"
    seconds = milliseconds / 1000
    if seconds < 60:  # noqa: PLR2004
        return f"{seconds:.10g} s"
    minutes, rest = divmod(seconds, 60)
    if minutes < 60:  # noqa: PLR2004
        return f"{minutes:.0f} min {rest:.6g} s"
    hours, rem_minutes = divmod(minutes, 60)
    return f"{hours:.0f} h {rem_minutes:.0f} min {rest:.6g} s"


class _OffsetAxis(pg.AxisItem):
    @override
    def tickStrings(self, values: list[float], scale: float, spacing: float) -> list[str]:
        return [format_offset(round(value, 3)) if value >= 0 else "" for value in values]


class _DurationAxis(pg.AxisItem):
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
            return [
                f"{10**value:g} ms" if value < 3 else f"{10 ** (value - 3):g} s"  # noqa: PLR2004
                for value in values
            ]
        return [format_offset(round(value, 3)) for value in values]


class TimelineStrip(QWidget):
    """Latency scatter + JVM overlays + in-flight concurrency, linked to the Waterfall."""

    request_clicked = Signal(int)  # entry_index
    range_selected = Signal(float, float)  # start_ms, end_ms
    range_cleared = Signal()

    def __init__(self, theme: Theme) -> None:  # noqa: PLR0915
        """Create an empty collapsible timeline strip."""
        super().__init__()
        self.theme = theme
        self._records: list[RequestRecord] = []
        self._annotations: tuple[TimeAnnotation, ...] = ()
        self._brush: Any = None
        self._full_range: tuple[float, float] = (0.0, 1000.0)
        self.points: dict[str, Any] = {}

        self.toggle_button = QToolButton()
        self.toggle_button.setObjectName("small")
        self.toggle_button.setCheckable(True)
        self.toggle_button.setChecked(True)
        self.toggle_button.setText("▾ Timeline & Concurrency")
        self.toggle_button.toggled.connect(self._toggle_collapsed)

        self.metric_choice = ChoiceBox()
        self.metric_choice.addItems(["Total duration", "Wait (TTFB)"])
        self.metric_choice.currentIndexChanged.connect(self._redraw_latency)

        self.log_scale = Switch("Log scale")
        self.log_scale.toggled.connect(self._redraw_latency)

        self.brush_button = QPushButton("Brush range")
        self.brush_button.setObjectName("small")
        self.brush_button.setCheckable(True)
        self.brush_button.setToolTip(
            "Drag a time window on the chart to filter the waterfall below"
        )
        self.brush_button.toggled.connect(self._toggle_brush)

        self.outcome_legend = Legend()
        self.annotation_summary = hint_label()

        self._duration_axis = _DurationAxis("left")
        self.time_plot = self._make_plot({"left": self._duration_axis})
        self.concurrency_plot = self._make_plot({})
        self.concurrency_plot.setXLink(self.time_plot)
        self.time_plot.setMinimumHeight(110)
        self.concurrency_plot.setMinimumHeight(56)
        self.concurrency_plot.setMaximumHeight(82)

        self._plots_container = QWidget()
        plots_layout = QVBoxLayout(self._plots_container)
        plots_layout.setContentsMargins(0, 0, 0, 0)
        plots_layout.setSpacing(4)
        plots_layout.addWidget(self.time_plot, 3)
        plots_layout.addWidget(self.concurrency_plot, 1)

        header = QHBoxLayout()
        header.setSpacing(8)
        header.addWidget(self.toggle_button)
        header.addWidget(self.annotation_summary, 1)
        header.addWidget(self.outcome_legend)
        header.addWidget(self.metric_choice)
        header.addWidget(self.log_scale)
        header.addWidget(self.brush_button)

        layout = QVBoxLayout(self)
        layout.setContentsMargins(0, 0, 0, 0)
        layout.setSpacing(4)
        layout.addLayout(header)
        layout.addWidget(self._plots_container)

    @staticmethod
    def _make_plot(axes: dict[str, Any]) -> Any:
        plot: Any = pg.PlotWidget(axisItems={"bottom": _OffsetAxis("bottom"), **axes})
        plot.setMenuEnabled(False)
        plot.hideButtons()
        plot.setMouseEnabled(x=True, y=False)
        for name in ("left", "bottom"):
            plot.getAxis(name).enableAutoSIPrefix(False)
        plot.getAxis("left").setWidth(LEFT_AXIS_WIDTH)
        return plot

    def set_data(
        self, records: list[RequestRecord], annotations: tuple[TimeAnnotation, ...]
    ) -> None:
        """Render ``records`` with JVM ``annotations``."""
        self._records = records
        self._annotations = annotations
        self.brush_button.setChecked(False)
        self._draw()

    def set_theme(self, theme: Theme) -> None:
        """Apply ``theme`` colors and redraw."""
        self.theme = theme
        self._draw()

    def clear_brush(self) -> None:
        """Deactivate the interactive time brush without re-emitting cleared."""
        if self.brush_button.isChecked():
            self.brush_button.blockSignals(True)
            self.brush_button.setChecked(False)
            self.brush_button.blockSignals(False)
            self._remove_brush()

    @Slot(bool)
    def _toggle_collapsed(self, expanded: bool) -> None:
        self._plots_container.setVisible(expanded)
        self.toggle_button.setText(
            "▾ Timeline & Concurrency" if expanded else "▸ Timeline & Concurrency"
        )

    @Slot(bool)
    def _toggle_brush(self, active: bool) -> None:
        if not active:
            self._remove_brush()
            self.range_cleared.emit()
            return
        start, end = self._full_range
        span = max(end - start, 1.0)
        region: Any = pg.LinearRegionItem(
            values=(start + span * 0.2, start + span * 0.6),
            orientation="vertical",
            bounds=(start, end),
            movable=True,
            swapMode="sort",
        )
        region.sigRegionChangeFinished.connect(self._brush_changed)
        self._brush = region
        self.time_plot.addItem(region)
        low, high = region.getRegion()
        self.range_selected.emit(float(low), float(high))

    def _remove_brush(self) -> None:
        if self._brush is not None:
            self.time_plot.removeItem(self._brush)
            self._brush = None

    @Slot()
    def _brush_changed(self) -> None:
        if self._brush is not None:
            low, high = self._brush.getRegion()
            self.range_selected.emit(float(low), float(high))

    def _draw(self) -> None:
        theme = self.theme
        self.log_scale.set_colors(theme.answered, theme)
        self.outcome_legend.set_items(
            [
                ("Answered", theme.answered),
                ("Failed", theme.failed),
                ("Cancelled", theme.informational),
            ],
            marks="●▲■",
        )
        for plot in (self.time_plot, self.concurrency_plot):
            plot.setBackground(theme.surface)
            plot.showGrid(x=False, y=True, alpha=0.15)
            for name in ("left", "bottom"):
                plot.getAxis(name).setPen(pg.mkPen(theme.muted_text))
                plot.getAxis(name).setTextPen(pg.mkPen(theme.muted_text))
        self._update_summary_note()
        self._draw_latency(reset_x=True)
        self._draw_concurrency()

    def _update_summary_note(self) -> None:
        stalls = sum(1 for a in self._annotations if a.kind == "stall")
        timeouts = sum(1 for a in self._annotations if a.kind == "timeout")
        bursts = sum(1 for a in self._annotations if a.kind == "burst")
        parts: list[str] = []
        if stalls:
            parts.append(f"{stalls} stall(s)")
        if timeouts:
            parts.append(f"{timeouts} timeout cluster(s)")
        if bursts:
            parts.append(f"{bursts} error burst(s)")
        non_stream = [r for r in self._records if not r.stream_kind]
        streams = len(self._records) - len(non_stream)
        if streams:
            parts.append(f"{streams} long-lived omitted")
        self.annotation_summary.setText(" · ".join(parts))

    @Slot()
    def _redraw_latency(self) -> None:
        self._draw_latency(reset_x=False)

    def _metric_value(self, record: RequestRecord) -> float:
        return record.wait_ms if self.metric_choice.currentIndex() == 1 else record.total_ms

    def _point_style(self, record: RequestRecord) -> tuple[str, str, str]:
        if record.is_problem:
            return "failed", self.theme.failed, "t1"
        if record.outcome == RequestOutcome.ABORTED:
            return "informational", self.theme.informational, "s"
        return "answered", self.theme.answered, "o"

    @staticmethod
    def _tip(x: float, y: float, data: RequestRecord) -> str:
        del x, y
        wait = f", wait {format_duration_ms(data.wait_ms)}" if data.wait_ms >= 0 else ""
        return (
            f"#{data.entry_index} {data.method} {data.host}{data.path_template}\n"
            f"{status_text(data)}, total {format_duration_ms(data.total_ms)}{wait}"
        )

    def _draw_latency(self, *, reset_x: bool) -> None:
        is_log = self.log_scale.isChecked()
        requests = [row for row in self._records if not row.stream_kind]
        drawn = [(row, self._metric_value(row)) for row in requests if self._metric_value(row) >= 0]
        self.time_plot.clear()
        self.points = {}
        self._duration_axis.is_log = is_log
        self._duration_axis.picture = None

        # Overlay stall & error-burst vertical bands behind scatter points.
        for ann in self._annotations:
            if ann.kind in ("stall", "burst") and ann.end_ms is not None:
                base_color = QColor(
                    self.theme.warning if ann.kind == "stall" else self.theme.failed
                )
                base_color.setAlpha(45)
                band = pg.LinearRegionItem(
                    values=(ann.start_ms, max(ann.end_ms, ann.start_ms + 1.0)),
                    orientation="vertical",
                    brush=pg.mkBrush(base_color),
                    pen=pg.mkPen(None),
                    movable=False,
                )
                self.time_plot.addItem(band)
            elif ann.kind == "timeout" and ann.threshold_ms is not None and ann.threshold_ms > 0:
                y_pos = (
                    math.log10(max(ann.threshold_ms, LOG_FLOOR_MS)) if is_log else ann.threshold_ms
                )
                line = pg.InfiniteLine(
                    pos=y_pos,
                    angle=0,
                    movable=False,
                    pen=pg.mkPen(self.theme.critical, width=1.2, style=Qt.PenStyle.DashLine),
                    label=ann.label,
                    labelOpts={"color": self.theme.critical, "position": 0.92},
                )
                self.time_plot.addItem(line)

        for group in ("answered", "informational", "failed"):
            members = [(row, val) for row, val in drawn if self._point_style(row)[0] == group]
            if not members:
                continue
            _, color, symbol = self._point_style(members[0][0])
            heights = [math.log10(max(val, LOG_FLOOR_MS)) if is_log else val for _, val in members]
            item = pg.ScatterPlotItem(
                x=[row.offset_ms for row, _ in members],
                y=heights,
                data=[row for row, _ in members],
                symbol=symbol,
                size=8,
                brush=pg.mkBrush(color),
                pen=pg.mkPen(self.theme.surface, width=1),
                hoverable=True,
                hoverPen=pg.mkPen(self.theme.text, width=2),
                tip=self._tip,
            )
            item.sigClicked.connect(self._point_clicked)
            self.time_plot.addItem(item)
            self.points[group] = item

        if self._brush is not None:
            self.time_plot.addItem(self._brush)

        longest = max((val for _, val in drawn), default=1.0)
        for ann in self._annotations:
            if ann.kind == "timeout" and ann.threshold_ms:
                longest = max(longest, ann.threshold_ms)
        low = math.log10(LOG_FLOOR_MS) - 0.2 if is_log else 0.0
        high = math.log10(max(longest, 1.0)) + 0.2 if is_log else longest * 1.1 or 1.0
        self.time_plot.setYRange(low, high, padding=0)

        if reset_x:
            start = min((row.offset_ms for row in requests), default=0.0)
            end = max((row.end_ms for row in requests), default=1.0)
            span = max(end - start, 1.0)
            self._full_range = (start, start + span)
            self.time_plot.setLimits(xMin=start - span * 0.03, xMax=start + span * 1.03)
            self.time_plot.setXRange(start - span * 0.01, start + span * 1.03, padding=0)

    def _draw_concurrency(self) -> None:
        self.concurrency_plot.clear()
        series = concurrency_series(self._records)
        peak = max((pt.in_flight for pt in series), default=0)
        if series:
            fill_color = QColor(self.theme.answered)
            fill_color.setAlpha(45)
            self.concurrency_plot.plot(
                [pt.offset_ms for pt in series],
                [pt.in_flight for pt in series],
                pen=pg.mkPen(self.theme.answered, width=1.6),
                fillLevel=0,
                brush=pg.mkBrush(fill_color),
            )
        buckets, width = time_buckets(self._records)
        failed_buckets = [b for b in buckets if b.failed]
        if failed_buckets:
            self.concurrency_plot.addItem(
                pg.BarGraphItem(
                    x0=[b.start_ms for b in failed_buckets],
                    width=width,
                    y0=[0] * len(failed_buckets),
                    height=[b.failed for b in failed_buckets],
                    brush=pg.mkBrush(self.theme.failed),
                    pen=pg.mkPen(self.theme.surface, width=0.5),
                )
            )
            peak = max(peak, *(b.failed for b in failed_buckets))
        self.concurrency_plot.setYRange(0, max(peak, 1) * 1.15, padding=0)

    @Slot(object, object, object)
    def _point_clicked(self, _item: object, points: Any, _event: object) -> None:
        if len(points):
            record: RequestRecord = points[0].data()
            self.request_clicked.emit(record.entry_index)
