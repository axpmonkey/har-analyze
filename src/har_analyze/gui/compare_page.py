"""The compare tab: the open capture next to another one."""

from __future__ import annotations

from html import escape

from PySide6.QtCore import QModelIndex, Signal, Slot
from PySide6.QtWidgets import (
    QGridLayout,
    QHBoxLayout,
    QPushButton,
    QTableView,
    QVBoxLayout,
    QWidget,
)

from ..compare import (
    MIN_CHANGE_MS,
    MIN_CHANGE_RATIO,
    CaptureComparison,
    ChangeKind,
    EndpointChange,
    format_difference,
    format_figure,
    format_wait,
)
from .style import Switch, card
from .theme import Theme
from .widgets import Column, FigureTile, RowsModel, hint_label, plain_label, table_view

EMPTY_TEXT = (
    "See what changed between two captures, such as before and after a fix, or a good and a bad "
    "run. Record both the same way. The open capture counts as the later one until you swap them."
)
CHANGE_TEXT = {
    ChangeKind.NEWLY_FAILING: "✖ Newly failing",
    ChangeKind.STILL_FAILING: "✖ Still failing",
    ChangeKind.SLOWER: "▲ Slower",
    ChangeKind.FIXED: "✓ Fixed",
    ChangeKind.LOCAL: "Served locally",
    ChangeKind.REDIRECT: "Redirected",
    ChangeKind.UNVERIFIED: "Recovery unverified",
    ChangeKind.FASTER: "▼ Faster",
    ChangeKind.ONLY_AFTER: "+ Only after",
    ChangeKind.ONLY_BEFORE: "- Only before",
    ChangeKind.UNCHANGED: "No clear change",
}
CHANGE_RANK = {kind: rank for rank, kind in enumerate(ChangeKind)}
FAILING = frozenset({ChangeKind.NEWLY_FAILING, ChangeKind.STILL_FAILING})
TILE_COLUMNS = 3


class ComparePage(QWidget):
    """Headline figures of both captures and every endpoint that changed."""

    endpoint_chosen = Signal(object)  # EndpointChange
    choose_clicked = Signal()
    swap_clicked = Signal()
    export_clicked = Signal()

    def __init__(self, theme: Theme) -> None:
        """Create an empty page."""
        super().__init__()
        self.theme = theme
        self.comparison: CaptureComparison | None = None
        self.message = plain_label(EMPTY_TEXT)
        self.message.setWordWrap(True)
        self.choose_button = QPushButton("Compare with…")
        self.swap_button = QPushButton("Swap before and after")
        self.export_button = QPushButton("Export comparison…")
        self.all_endpoints = Switch("Show unchanged")
        self.tiles: list[FigureTile] = []
        self.notes = hint_label()
        self.notes.setWordWrap(True)
        self.model: RowsModel[EndpointChange] = RowsModel(
            _columns(),
            color_of=lambda change: self.theme.critical if change.kind in FAILING else None,
            tip_of=_tip,
        )
        self.table: QTableView = table_view(self.model)
        self.table.horizontalHeader().setStretchLastSection(True)
        self._result = QWidget()
        self._tile_grid = QGridLayout()
        self._build_layout()
        self.choose_button.clicked.connect(self.choose_clicked)
        self.swap_button.clicked.connect(self.swap_clicked)
        self.export_button.clicked.connect(self.export_clicked)
        self.all_endpoints.toggled.connect(self._fill_table)
        self.table.doubleClicked.connect(self._row_activated)
        self.table.activated.connect(self._row_activated)
        self.clear()

    def _build_layout(self) -> None:
        controls = QHBoxLayout()
        controls.addWidget(self.message, 1)
        for button in (self.choose_button, self.swap_button, self.export_button):
            controls.addWidget(button)
        table_card, table_layout = card(margin=12)
        above = QHBoxLayout()
        above.addWidget(
            hint_label(
                "Wait is the median network 2xx TTFB. Slower and faster mean at least "
                f"{MIN_CHANGE_MS:.0f} ms and {MIN_CHANGE_RATIO:.0%}. Double-click to see requests."
            ),
            1,
        )
        above.addWidget(self.all_endpoints)
        table_layout.addLayout(above)
        table_layout.addWidget(self.table, 1)
        table_layout.addWidget(self.notes)
        self._tile_grid.setSpacing(12)
        result_layout = QVBoxLayout(self._result)
        result_layout.setContentsMargins(0, 0, 0, 0)
        result_layout.setSpacing(12)
        result_layout.addLayout(self._tile_grid)
        result_layout.addWidget(table_card, 1)
        layout = QVBoxLayout(self)
        layout.setContentsMargins(0, 8, 0, 0)
        layout.setSpacing(12)
        layout.addLayout(controls)
        layout.addWidget(self._result, 1)
        layout.addStretch(0)

    def set_theme(self, theme: Theme) -> None:
        """Change colors."""
        self.theme = theme
        self.all_endpoints.set_colors(theme.answered, theme)
        self.table.viewport().update()

    def show_message(self, text: str) -> None:
        """Say what is happening, above whatever comparison is shown."""
        self.message.setText(text)

    def clear(self) -> None:
        """Forget the comparison."""
        self.comparison = None
        self.model.set_rows([])
        self.show_message(EMPTY_TEXT)
        for widget in (self._result, self.swap_button, self.export_button):
            widget.hide()

    def show_comparison(self, comparison: CaptureComparison) -> None:
        """Show ``comparison``."""
        self.comparison = comparison
        self.show_message(
            f"Before: {comparison.before_name}\nAfter: {comparison.after_name}\n"
            f"Endpoints: {comparison.summary or 'none'}"
        )
        if not self.tiles:
            for index, figure in enumerate(comparison.figures):
                tile = FigureTile(figure.name)
                self.tiles.append(tile)
                self._tile_grid.addWidget(tile, index // TILE_COLUMNS, index % TILE_COLUMNS)
        for tile, figure in zip(self.tiles, comparison.figures, strict=True):
            tile.show_figure(
                f"{format_figure(figure.before, figure.unit)} → "
                f"{format_figure(figure.after, figure.unit)}",
                format_difference(figure.difference, figure.unit),
            )
        self.notes.setText(" ".join(comparison.notes))
        self._fill_table()
        for widget in (self._result, self.swap_button, self.export_button):
            widget.show()

    @Slot()
    def _fill_table(self) -> None:
        if self.comparison is None:
            return
        self.model.set_rows(
            [
                change
                for change in self.comparison.endpoints
                if self.all_endpoints.isChecked() or change.kind != ChangeKind.UNCHANGED
            ]
        )
        self.table.resizeColumnsToContents()

    @Slot(QModelIndex)
    def _row_activated(self, index: QModelIndex) -> None:
        self.endpoint_chosen.emit(self.model.rows[index.row()])


def _tip(change: EndpointChange) -> str:
    few = "<br>Few measured waits, so this can be chance." if change.is_few_samples else ""
    return (
        f"<qt>{escape(change.request)}<br>Network 2xx waits: {change.before_samples} → "
        f"{change.after_samples}{few}</qt>"
    )


def _columns() -> list[Column[EndpointChange]]:
    def failed(failures: int, count: int) -> str:
        return f"{failures:,} of {count:,}" if count else "-"

    return [
        Column(
            "Change", lambda c: CHANGE_TEXT[c.kind], lambda c: CHANGE_RANK[c.kind], is_number=False
        ),
        Column(
            "Failed before",
            lambda c: failed(c.before_failures, c.before_count),
            lambda c: c.before_failures,
        ),
        Column(
            "Failed after",
            lambda c: failed(c.after_failures, c.after_count),
            lambda c: c.after_failures,
        ),
        Column("Wait before", lambda c: format_wait(c.before_wait_ms), lambda c: c.before_wait_ms),
        Column("Wait after", lambda c: format_wait(c.after_wait_ms), lambda c: c.after_wait_ms),
        Column(
            "Difference",
            lambda c: format_difference(c.wait_difference_ms, "ms"),
            lambda c: c.wait_difference_ms,
        ),
        Column(
            "Samples",
            lambda c: "few" if c.is_few_samples else "enough",
            lambda c: min(c.before_count, c.after_count),
            is_number=False,
        ),
        Column("Request", lambda c: c.request, lambda c: c.request, is_number=False),
    ]
