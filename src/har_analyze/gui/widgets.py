"""Shared building blocks for the GUI: sortable tables, phase bar, figures, and legends."""

from __future__ import annotations

from collections.abc import Callable
from dataclasses import dataclass
from html import escape
from typing import cast, override

from PySide6.QtCore import (
    QAbstractTableModel,
    QEvent,
    QModelIndex,
    QPersistentModelIndex,
    QRectF,
    QSize,
    Qt,
    Signal,
    Slot,
)
from PySide6.QtGui import (
    QColor,
    QHelpEvent,
    QPainter,
    QPainterPath,
    QPaintEvent,
    QPalette,
)
from PySide6.QtWidgets import (
    QAbstractItemView,
    QFrame,
    QHBoxLayout,
    QHeaderView,
    QLabel,
    QSizePolicy,
    QTableView,
    QTextBrowser,
    QToolTip,
    QVBoxLayout,
    QWidget,
)

from ..formatting import format_duration_ms
from ..presentation import PhaseShare, TableBlock, TableRow
from .theme import LIGHT, Theme

type AnyIndex = QModelIndex | QPersistentModelIndex
NO_PARENT = QModelIndex()
ROW_PADDING = 14


@dataclass(frozen=True, slots=True)
class Column[Row]:
    """One table column: what a cell shows, and what sorting compares."""

    title: str
    text: Callable[[Row], str]
    sort_key: Callable[[Row], float | str | None]
    is_number: bool = True


class RowsModel[Row](QAbstractTableModel):
    """Rows of any type; cell text is made only when a cell is on screen."""

    def __init__(
        self,
        columns: list[Column[Row]],
        *,
        color_of: Callable[[Row], str | None] | None = None,
        tip_of: Callable[[Row], str] | None = None,
    ) -> None:
        """``color_of`` gives a row's text color, None for the normal one."""
        super().__init__()
        self._columns = columns
        self._color_of = color_of
        self._tip_of = tip_of
        self._sorted_by: tuple[int, Qt.SortOrder] | None = None
        self.rows: list[Row] = []

    def set_rows(self, rows: list[Row]) -> None:
        """Replace the rows, keeping the column they are sorted by."""
        self.beginResetModel()
        self.rows = list(rows)
        self._sort_rows()
        self.endResetModel()

    def _sort_rows(self) -> None:
        if self._sorted_by is None:
            return
        column, order = self._sorted_by
        key = self._columns[column].sort_key
        known = [row for row in self.rows if key(row) is not None]
        missing = [row for row in self.rows if key(row) is None]

        def comparable(row: Row) -> tuple[float, str]:
            value = key(row)
            return (0.0, value.casefold()) if isinstance(value, str) else (value or 0.0, "")

        known.sort(key=comparable, reverse=order == Qt.SortOrder.DescendingOrder)
        self.rows = known + missing  # rows without a value stay last either way

    @override
    def sort(self, column: int, order: Qt.SortOrder = Qt.SortOrder.AscendingOrder, /) -> None:
        self._sorted_by = (column, order) if 0 <= column < len(self._columns) else None
        self.layoutAboutToBeChanged.emit()
        old_persistent = self.persistentIndexList()
        old_rows = [self.rows[idx.row()] for idx in old_persistent]
        self._sort_rows()
        row_positions = {id(row): pos for pos, row in enumerate(self.rows)}
        new_persistent = [
            self.index(row_positions[id(row)], idx.column())
            for idx, row in zip(old_persistent, old_rows, strict=True)
        ]
        self.changePersistentIndexList(old_persistent, new_persistent)
        self.layoutChanged.emit()

    def resort(self) -> None:
        """Re-apply the active sort order without dropping selection."""
        if self._sorted_by is not None:
            self.sort(*self._sorted_by)

    @override
    def rowCount(self, parent: AnyIndex = NO_PARENT, /) -> int:
        return 0 if parent.isValid() else len(self.rows)

    @override
    def columnCount(self, parent: AnyIndex = NO_PARENT, /) -> int:
        return 0 if parent.isValid() else len(self._columns)

    @override
    def data(self, index: AnyIndex, /, role: int = Qt.ItemDataRole.DisplayRole) -> object:
        if not index.isValid() or not (
            0 <= index.row() < len(self.rows) and 0 <= index.column() < len(self._columns)
        ):
            return None
        column, row = self._columns[index.column()], self.rows[index.row()]
        if role == Qt.ItemDataRole.DisplayRole:
            return column.text(row)
        if role == Qt.ItemDataRole.TextAlignmentRole:
            side = Qt.AlignmentFlag.AlignRight if column.is_number else Qt.AlignmentFlag.AlignLeft
            return side | Qt.AlignmentFlag.AlignVCenter
        if role == Qt.ItemDataRole.ForegroundRole and self._color_of:
            color = self._color_of(row)
            return QColor(color) if color else None
        if role == Qt.ItemDataRole.ToolTipRole and self._tip_of:
            return self._tip_of(row)
        return None

    @override
    def headerData(
        self, section: int, orientation: Qt.Orientation, /, role: int = Qt.ItemDataRole.DisplayRole
    ) -> object:
        if orientation == Qt.Orientation.Horizontal and role == Qt.ItemDataRole.DisplayRole:
            return self._columns[section].title
        return None


def configure_table(view: QTableView) -> None:
    """Make ``view`` read-only, with whole rows selected and a click on a header sorting."""
    view.setEditTriggers(QAbstractItemView.EditTrigger.NoEditTriggers)
    view.setSelectionBehavior(QAbstractItemView.SelectionBehavior.SelectRows)
    view.setSelectionMode(QAbstractItemView.SelectionMode.SingleSelection)
    view.setAlternatingRowColors(True)
    view.setShowGrid(False)
    view.setWordWrap(False)
    view.verticalHeader().hide()
    view.verticalHeader().setDefaultSectionSize(view.fontMetrics().height() + ROW_PADDING)
    header = view.horizontalHeader()
    header.setHighlightSections(False)
    header.setSectionResizeMode(QHeaderView.ResizeMode.Interactive)
    header.setSortIndicator(-1, Qt.SortOrder.AscendingOrder)
    header.setSortIndicatorClearable(False)
    view.setSortingEnabled(True)


def table_view[Row](model: RowsModel[Row]) -> QTableView:
    """Create a configured table showing ``model``."""
    view = QTableView()
    view.setModel(model)
    configure_table(view)
    return view


def text_browser() -> QTextBrowser:
    """Create a read-only text area; links open in the system browser."""
    browser = QTextBrowser()
    browser.setOpenExternalLinks(True)
    browser.setFrameShape(QFrame.Shape.NoFrame)
    return browser


def plain_label(text: str = "") -> QLabel:
    """Create a label that never interprets capture content as markup."""
    label = QLabel(text)
    label.setTextFormat(Qt.TextFormat.PlainText)
    return label


def hint_label(text: str = "") -> QLabel:
    """Create a quiet remark."""
    label = plain_label(text)
    label.setObjectName("hint")
    return label


def heading_label(text: str) -> QLabel:
    """Create a bold title for a part of a tab."""
    label = plain_label(text)
    font = label.font()
    font.setBold(True)
    label.setFont(font)
    return label


class FigureTile(QFrame):
    """One headline number with its name above and a remark below."""

    VALUE_SCALE = 1.65

    def __init__(self, title: str) -> None:
        """Create an empty tile named ``title``."""
        super().__init__()
        self.setObjectName("card")
        self.title = plain_label(title)
        self.value = plain_label("-")
        self.remark = hint_label()
        font = self.value.font()
        font.setPointSizeF(font.pointSizeF() * self.VALUE_SCALE)
        font.setBold(True)
        self.value.setFont(font)
        layout = QVBoxLayout(self)
        layout.setContentsMargins(14, 10, 14, 10)
        layout.setSpacing(1)
        layout.addWidget(self.title)
        layout.addWidget(self.value)
        layout.addWidget(self.remark)

    def show_figure(self, value: str, remark: str = "", *, color: str = "") -> None:
        """Set the number, the remark and the number's color (empty for the normal one)."""
        self.value.setText(value)
        self.value.setStyleSheet(f"color: {color}" if color else "")
        self.remark.setText(remark)


class Legend(QWidget):
    """Colored marks with their names, in one line."""

    SWATCH = 14
    GAP = 6
    SPACING = 14

    def __init__(self) -> None:
        """Create an empty legend."""
        super().__init__()
        self.items: list[tuple[str, str]] = []
        self._marks: list[str] = []
        self.setSizePolicy(QSizePolicy.Policy.Fixed, QSizePolicy.Policy.Fixed)

    def set_items(self, items: list[tuple[str, str]], marks: str = "") -> None:
        """Show ``(name, color)`` pairs; ``marks`` has one character each, else squares."""
        self.items = items
        self._marks = list(marks) or ["■"] * len(items)
        self.updateGeometry()
        self.update()

    @override
    def sizeHint(self) -> QSize:
        metrics = self.fontMetrics()
        names = sum(metrics.horizontalAdvance(name) + 2 for name, _ in self.items)
        extra = len(self.items) * (self.SWATCH + self.GAP + self.SPACING)
        return QSize(names + extra, metrics.height() + 6)

    @override
    def paintEvent(self, event: QPaintEvent) -> None:
        painter = QPainter(self)
        ink = self.palette().color(QPalette.ColorRole.WindowText)
        metrics = self.fontMetrics()
        centered = int(Qt.AlignmentFlag.AlignCenter)
        x = 0
        for (name, color), mark in zip(self.items, self._marks, strict=True):
            painter.setPen(QColor(color))
            painter.drawText(QRectF(x, 0, self.SWATCH, self.height()), centered, mark)
            x += self.SWATCH + self.GAP
            width = metrics.horizontalAdvance(name) + 2
            painter.setPen(ink)
            painter.drawText(
                QRectF(x, 0, width, self.height()), int(Qt.AlignmentFlag.AlignVCenter), name
            )
            x += width + self.SPACING
        painter.end()


class _PhaseStrip(QWidget):
    """Proportional stacked horizontal bar for phase shares."""

    BAR_HEIGHT = 12

    def __init__(self) -> None:
        super().__init__()
        self.shares: tuple[PhaseShare, ...] = ()
        self.theme: Theme = LIGHT
        self.setFixedHeight(self.BAR_HEIGHT + 4)
        self.setSizePolicy(QSizePolicy.Policy.Expanding, QSizePolicy.Policy.Fixed)

    def set_data(self, shares: tuple[PhaseShare, ...], theme: Theme) -> None:
        """Update displayed phase shares and theme."""
        self.shares = shares
        self.theme = theme
        self.update()

    @override
    def event(self, event: QEvent) -> bool:
        if event.type() == QEvent.Type.ToolTip and self.shares:
            help_event = cast("QHelpEvent", event)
            tip = "\n".join(
                f"{share.name}: {share.percentage:.1f}% ({format_duration_ms(share.total_ms)})"
                for share in self.shares
            )
            QToolTip.showText(help_event.globalPos(), tip, self)
            return True
        return super().event(event)

    @override
    def paintEvent(self, event: QPaintEvent) -> None:
        if not self.shares:
            return
        total = sum(share.total_ms for share in self.shares)
        if total <= 0:
            return
        painter = QPainter(self)
        painter.setRenderHint(QPainter.RenderHint.Antialiasing)
        top = (self.height() - self.BAR_HEIGHT) / 2
        outline = QPainterPath()
        outline.addRoundedRect(
            QRectF(0, top, float(self.width()), float(self.BAR_HEIGHT)),
            self.BAR_HEIGHT / 2,
            self.BAR_HEIGHT / 2,
        )
        painter.setClipPath(outline)
        x = 0.0
        for share in self.shares:
            width = share.total_ms / total * self.width()
            painter.fillRect(
                QRectF(x, top, width, float(self.BAR_HEIGHT)),
                QColor(self.theme.phase_color(share.name)),
            )
            x += width
        painter.end()


class PhaseAttributionBar(QFrame):
    """Compact card showing where summed request phase time went."""

    def __init__(self) -> None:
        """Create an empty phase attribution bar."""
        super().__init__()
        self.setObjectName("card")
        self.title = heading_label("Time attribution")
        self.legend = Legend()
        self.strip = _PhaseStrip()
        top = QHBoxLayout()
        top.setSpacing(12)
        top.addWidget(self.title)
        top.addWidget(self.legend, 1)
        layout = QVBoxLayout(self)
        layout.setContentsMargins(14, 8, 14, 10)
        layout.setSpacing(6)
        layout.addLayout(top)
        layout.addWidget(self.strip)

    def show_shares(self, shares: tuple[PhaseShare, ...], theme: Theme) -> None:
        """Render ``shares`` using ``theme``; hides itself when empty."""
        shown = tuple(share for share in shares if share.percentage >= 1.0)
        self.setVisible(bool(shown))
        if not shown:
            return
        self.strip.set_data(shown, theme)
        self.legend.set_items(
            [
                (f"{share.name} {share.percentage:.0f}%", theme.phase_color(share.name))
                for share in shown
            ]
        )


_UNIT_MS: tuple[tuple[str, float], ...] = (
    ("ms", 1.0),
    ("s", 1000.0),
    ("min", 60_000.0),
    ("h", 3_600_000.0),
)


def _cell_sort_key(text: str) -> float | str | None:
    """Parse numeric-ish cells (counts, percentages, ms/s) for natural sorting."""
    stripped = text.strip()
    if stripped in ("", "-"):
        return None
    cleaned = stripped.replace(",", "").lstrip("~")
    if cleaned.endswith("%"):
        try:
            return float(cleaned[:-1])
        except ValueError:
            return stripped
    first_token = cleaned.split()[0]
    try:
        num = float(first_token)
    except ValueError:
        return stripped
    rest = cleaned[len(first_token) :].strip()
    multiplier = next((scale for unit, scale in _UNIT_MS if rest.startswith(unit)), 1.0)
    return num * multiplier


class TableBlockView(QWidget):
    """Generic viewer for any ``TableBlock``: sortable table, notes, and evidence blocks."""

    row_activated = Signal(object)  # TableRow

    def __init__(self) -> None:
        """Create an empty table block view."""
        super().__init__()
        self.block: TableBlock | None = None
        self.theme: Theme = LIGHT
        self.note_label = hint_label()
        self.note_label.setWordWrap(True)
        self.model: RowsModel[TableRow] = RowsModel([])
        self.table = QTableView()
        self.table.setModel(self.model)
        configure_table(self.table)
        self.table.horizontalHeader().setStretchLastSection(True)
        self.table.activated.connect(self._activated)
        self.details = text_browser()
        self.details.setMaximumHeight(160)
        self.details.hide()
        layout = QVBoxLayout(self)
        layout.setContentsMargins(0, 0, 0, 0)
        layout.setSpacing(6)
        layout.addWidget(self.note_label)
        layout.addWidget(self.table, 1)
        layout.addWidget(self.details)

    def show_block(self, block: TableBlock | None, theme: Theme) -> None:
        """Render ``block`` directly from ``ReportView``."""
        self.block = block
        self.theme = theme
        if block is None:
            self.note_label.setText("")
            self.model = RowsModel([])
            self.table.setModel(self.model)
            self.details.hide()
            return

        self.note_label.setText(block.note)
        self.note_label.setVisible(bool(block.note))
        columns = [
            Column[TableRow](
                title=col.title,
                text=(lambda row, idx=idx: row.cells[idx]),
                sort_key=(
                    (lambda row, idx=idx: _cell_sort_key(row.cells[idx]))
                    if col.align == "right"
                    else (lambda row, idx=idx: row.cells[idx])
                ),
                is_number=col.align == "right",
            )
            for idx, col in enumerate(block.columns)
        ]
        self.model = RowsModel(
            columns,
            color_of=lambda row: self.theme.tone_color(row.tone),
            tip_of=lambda row: (
                "Double-click to filter Waterfall to these requests."
                if (row.drill_entries or row.drill_host)
                else ""
            ),
        )
        self.model.set_rows(list(block.rows))
        self.table.setModel(self.model)
        self.table.horizontalHeader().setSortIndicator(-1, Qt.SortOrder.AscendingOrder)
        self.table.horizontalHeader().setStretchLastSection(True)
        self.table.resizeColumnsToContents()

        extra_parts: list[str] = []
        if block.footnotes:
            extra_parts.extend(
                f'<p style="color:{theme.muted_text}">{escape(note)}</p>'
                for note in block.footnotes
            )
        for heading, lines in block.blocks:
            items = "".join(f"<li>{escape(line)}</li>" for line in lines)
            extra_parts.append(f"<p><b>{escape(heading)}</b></p><ul>{items}</ul>")
        if extra_parts:
            self.details.setHtml("".join(extra_parts))
            self.details.show()
        else:
            self.details.hide()

    @Slot(QModelIndex)
    def _activated(self, index: QModelIndex) -> None:
        if 0 <= index.row() < len(self.model.rows):
            self.row_activated.emit(self.model.rows[index.row()])
