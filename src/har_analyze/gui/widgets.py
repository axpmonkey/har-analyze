"""Small building blocks the tabs share: sortable tables, bars and figures."""

from __future__ import annotations

from collections.abc import Callable
from dataclasses import dataclass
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
)
from PySide6.QtGui import (
    QColor,
    QHelpEvent,
    QMouseEvent,
    QPainter,
    QPainterPath,
    QPaintEvent,
    QPalette,
)
from PySide6.QtWidgets import (
    QAbstractItemView,
    QFrame,
    QHeaderView,
    QLabel,
    QSizePolicy,
    QTableView,
    QTextBrowser,
    QToolTip,
    QVBoxLayout,
    QWidget,
)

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
    header.setSortIndicator(-1, Qt.SortOrder.AscendingOrder)  # as given until a click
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

    VALUE_SCALE = 1.7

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


@dataclass(frozen=True, slots=True)
class BarSegment:
    """One colored part of a bar."""

    value: float
    color: str


@dataclass(frozen=True, slots=True)
class Bar:
    """One labelled bar. ``key`` is handed back when it is clicked."""

    label: str
    segments: tuple[BarSegment, ...]  # drawn end to end
    text: str
    tip: str
    key: object
    track: float = 0.0  # a paler bar behind the segments, for a larger second value

    @property
    def extent(self) -> float:
        """Length of the longest part."""
        return max(sum(segment.value for segment in self.segments), self.track)


class BarList(QWidget):
    """Horizontal bars, each with its name before it and its value written after it."""

    bar_clicked = Signal(object)

    ROW_HEIGHT = 26
    BAR_HEIGHT = 14
    GAP = 10
    TRACK_ALPHA = 80

    def __init__(self) -> None:
        """Create an empty list."""
        super().__init__()
        self.bars: list[Bar] = []
        self.setSizePolicy(QSizePolicy.Policy.Expanding, QSizePolicy.Policy.Fixed)

    def set_bars(self, bars: list[Bar]) -> None:
        """Show ``bars``, top to bottom."""
        self.bars = bars
        self.setCursor(Qt.CursorShape.PointingHandCursor if bars else Qt.CursorShape.ArrowCursor)
        self.updateGeometry()
        self.update()

    def bar_at(self, y: float) -> Bar | None:
        """Return the bar in the row at height ``y``."""
        index = int(y // self.ROW_HEIGHT)
        return self.bars[index] if 0 <= index < len(self.bars) else None

    @override
    def sizeHint(self) -> QSize:
        return QSize(480, max(1, len(self.bars)) * self.ROW_HEIGHT + self.GAP)

    @override
    def minimumSizeHint(self) -> QSize:
        return QSize(260, self.sizeHint().height())

    @override
    def event(self, event: QEvent) -> bool:
        if event.type() == QEvent.Type.ToolTip:
            help_event = cast("QHelpEvent", event)
            bar = self.bar_at(help_event.pos().y())
            QToolTip.showText(help_event.globalPos(), bar.tip if bar else "", self)
            return True
        return super().event(event)

    @override
    def mouseReleaseEvent(self, event: QMouseEvent) -> None:
        bar = self.bar_at(event.position().y())
        if bar and event.button() == Qt.MouseButton.LeftButton:
            self.bar_clicked.emit(bar.key)

    @override
    def paintEvent(self, event: QPaintEvent) -> None:
        if not self.bars:
            return
        painter = QPainter(self)
        painter.setRenderHint(QPainter.RenderHint.Antialiasing)
        metrics = self.fontMetrics()
        # The advance is rounded to whole pixels; without slack the widest label is cut short
        widest = max(metrics.horizontalAdvance(bar.label) for bar in self.bars) + 4
        label_width = min(widest, self.width() * 2 // 5)
        text_width = max(metrics.horizontalAdvance(bar.text) for bar in self.bars) + 4
        left = float(label_width + self.GAP)
        room = max(20.0, self.width() - left - text_width - 2 * self.GAP)
        scale = room / (max(bar.extent for bar in self.bars) or 1.0)
        ink = self.palette().color(QPalette.ColorRole.WindowText)
        middle = Qt.AlignmentFlag.AlignVCenter
        for index, bar in enumerate(self.bars):
            top = index * self.ROW_HEIGHT
            painter.setPen(ink)
            painter.drawText(
                QRectF(0, top, label_width, self.ROW_HEIGHT),
                int(Qt.AlignmentFlag.AlignRight | middle),
                metrics.elidedText(bar.label, Qt.TextElideMode.ElideMiddle, label_width),
            )
            bar_top = top + (self.ROW_HEIGHT - self.BAR_HEIGHT) / 2
            # One rounded outline cuts the whole bar, so segments still meet edge to edge
            outline = QPainterPath()
            length = bar.extent * scale
            radius = min(length, self.BAR_HEIGHT) / 2
            outline.addRoundedRect(QRectF(left, bar_top, length, self.BAR_HEIGHT), radius, radius)
            painter.save()
            painter.setClipPath(outline)
            if bar.track:
                pale = QColor(bar.segments[0].color)
                pale.setAlpha(self.TRACK_ALPHA)
                painter.fillRect(QRectF(left, bar_top, bar.track * scale, self.BAR_HEIGHT), pale)
            x = left
            for segment in bar.segments:
                width = segment.value * scale
                painter.fillRect(QRectF(x, bar_top, width, self.BAR_HEIGHT), QColor(segment.color))
                x += width
            painter.restore()
            painter.setPen(ink)
            painter.drawText(
                QRectF(left + bar.extent * scale + self.GAP, top, text_width, self.ROW_HEIGHT),
                int(Qt.AlignmentFlag.AlignLeft | middle),
                bar.text,
            )
        painter.end()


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
