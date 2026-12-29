"""The Triage tab: verdict KPIs, phase attribution, clickable findings, and live evidence tables.

Everything shown here is rendered directly from ``ReportView``; no metrics, counts, or
tables are recomputed by the GUI.
"""

from __future__ import annotations

from html import escape

from PySide6.QtCore import Qt, QUrl, Signal, Slot
from PySide6.QtWidgets import (
    QButtonGroup,
    QHBoxLayout,
    QPushButton,
    QSplitter,
    QVBoxLayout,
    QWidget,
)

from ..models import IssueSeverity
from ..presentation import (
    SEVERITY_BADGE,
    FindingItem,
    ReportView,
    TableBlock,
    TableRow,
)
from .style import ChoiceBox, card
from .theme import LIGHT, Theme
from .widgets import (
    FigureTile,
    PhaseAttributionBar,
    TableBlockView,
    heading_label,
    hint_label,
    text_browser,
)

SERIOUS = frozenset({IssueSeverity.CRITICAL, IssueSeverity.HIGH})


def findings_html(view: ReportView, theme: Theme) -> str:
    """Render backend findings, capture notes, missing evidence, and front-end notes."""

    def render_finding(index: int, item: FindingItem) -> str:
        color = theme.critical if item.severity in SERIOUS else theme.text
        link = (
            f' <a href="finding:{index}" style="color:{theme.answered}">Show requests</a>'
            if item.drill_entries
            else ""
        )
        return (
            f'<p><b><span style="color:{color}">{escape(SEVERITY_BADGE[item.severity])}</span></b> '
            f"{escape(item.summary)}{link}<br>"
            f'<span style="color:{theme.muted_text}">{escape(item.guidance)}</span></p>'
        )

    parts = ["<h3>Key Findings</h3>"]
    backend = [
        render_finding(idx, item) for idx, item in enumerate(view.findings) if not item.frontend
    ]
    parts.extend(backend or ["<p>Nothing stands out in this capture.</p>"])

    if view.frontend_findings:
        parts.append("<h3>Front-end Suggestions</h3>")
        parts.extend(
            render_finding(idx, item) for idx, item in enumerate(view.findings) if item.frontend
        )

    if view.capture_notes:
        parts.append("<h3>Capture Notes</h3>")
        items = "".join(
            f'<li style="color:{theme.muted_text}">{escape(note)}</li>'
            for note in view.capture_notes
        )
        parts.append(f"<ul>{items}</ul>")

    if view.availability_notes:
        parts.append("<h3>Not Recorded in Capture</h3>")
        items = "".join(
            f'<li style="color:{theme.muted_text}">{escape(note)}</li>'
            for note in view.availability_notes
        )
        parts.append(f"<ul>{items}</ul>")

    return "".join(parts)


class TriagePage(QWidget):
    """Single-source-of-truth triage dashboard with drill-down into Waterfall."""

    entries_chosen = Signal(object, str)  # frozenset[int], label
    host_chosen = Signal(str)

    def __init__(self) -> None:
        """Create an empty Triage tab."""
        super().__init__()
        self._view: ReportView | None = None
        self._theme: Theme = LIGHT
        self._section_buttons: list[QPushButton] = []
        self._section_by_id: dict[str, TableBlock] = {}
        self._active_section_id: str = ""

        self.tiles_layout = QHBoxLayout()
        self.tiles_layout.setSpacing(12)
        self.tiles: list[FigureTile] = []

        self.phase_bar = PhaseAttributionBar()
        self.phase_bar.hide()

        self.findings = text_browser()
        self.findings.setOpenLinks(False)
        self.findings.anchorClicked.connect(self._finding_clicked)

        self._triage_group = QButtonGroup(self)
        self._triage_group.setExclusive(True)
        self._switcher_layout = QHBoxLayout()
        self._switcher_layout.setSpacing(6)
        self.evidence_picker = ChoiceBox()
        self.evidence_picker.activated.connect(self._evidence_picked)
        self.section_view = TableBlockView()
        self.section_view.row_activated.connect(self._table_row_activated)
        self.section_title = heading_label("Evidence")
        self.drill_hint = hint_label("Double-click a row to inspect its requests in Waterfall.")

        self._build_layout()

    def _build_layout(self) -> None:
        findings_card, findings_layout = card(margin=10)
        findings_layout.addWidget(self.findings)

        tables_card, tables_layout = card(margin=12)
        switcher_row = QHBoxLayout()
        switcher_row.setSpacing(8)
        switcher_row.addLayout(self._switcher_layout, 1)
        switcher_row.addWidget(self.evidence_picker)
        tables_layout.addLayout(switcher_row)
        tables_layout.addWidget(self.section_title)
        tables_layout.addWidget(self.section_view, 1)
        tables_layout.addWidget(self.drill_hint)

        body = QSplitter(Qt.Orientation.Horizontal)
        body.setHandleWidth(12)
        body.addWidget(findings_card)
        body.addWidget(tables_card)
        body.setSizes([500, 780])

        layout = QVBoxLayout(self)
        layout.setContentsMargins(0, 0, 0, 0)
        layout.setSpacing(10)
        layout.addLayout(self.tiles_layout)
        layout.addWidget(self.phase_bar)
        layout.addWidget(body, 1)

    def show_view(self, view: ReportView, theme: Theme) -> None:
        """Render ``view`` directly without recomputing any figures."""
        self._view = view
        self._theme = theme

        # Update KPI tiles
        if len(self.tiles) != len(view.tiles):
            for tile in self.tiles:
                self.tiles_layout.removeWidget(tile)
                tile.deleteLater()
            self.tiles = []
            for spec in view.tiles:
                tile = FigureTile(spec.label)
                self.tiles.append(tile)
                self.tiles_layout.addWidget(tile, 1)
        for tile, spec in zip(self.tiles, view.tiles, strict=True):
            tile.title.setText(spec.label)
            color = theme.tone_color(spec.tone) or ""
            tile.show_figure(spec.value, spec.detail, color=color)

        self.phase_bar.show_shares(view.phase_shares, theme)
        self.findings.setHtml(findings_html(view, theme))
        self._rebuild_section_switcher(view)

    def select_section(self, section_id: str) -> None:
        """Show the ``TableBlock`` identified by ``section_id``."""
        block = self._section_by_id.get(section_id)
        if block is None:
            return
        self._active_section_id = section_id
        self.section_title.setText(block.title)
        self.section_view.show_block(block, self._theme)
        for btn in self._section_buttons:
            is_match = btn.property("section_id") == section_id
            btn.blockSignals(True)
            btn.setChecked(is_match)
            btn.blockSignals(False)
        picker_idx = self.evidence_picker.findData(section_id)
        self.evidence_picker.blockSignals(True)
        self.evidence_picker.setCurrentIndex(picker_idx if picker_idx >= 0 else 0)
        self.evidence_picker.blockSignals(False)

    def _rebuild_section_switcher(self, view: ReportView) -> None:
        for btn in self._section_buttons:
            self._triage_group.removeButton(btn)
            self._switcher_layout.removeWidget(btn)
            btn.deleteLater()
        self._section_buttons = []
        self._section_by_id = {section.id: section for section in view.sections}

        triage_sections = view.sections_for("triage")
        for section in triage_sections:
            btn = QPushButton(section.label)
            btn.setObjectName("pill")
            btn.setCheckable(True)
            btn.setProperty("section_id", section.id)
            btn.clicked.connect(lambda _checked=False, sid=section.id: self.select_section(sid))
            self._triage_group.addButton(btn)
            self._switcher_layout.addWidget(btn)
            self._section_buttons.append(btn)

        extra_sections = view.sections_for("evidence", "frontend")
        self.evidence_picker.blockSignals(True)
        self.evidence_picker.clear()
        if extra_sections:
            self.evidence_picker.addItem(f"More evidence ({len(extra_sections)})…", "")
            for section in extra_sections:
                self.evidence_picker.addItem(section.label, section.id)
            self.evidence_picker.show()
        else:
            self.evidence_picker.hide()
        self.evidence_picker.blockSignals(False)

        if self._active_section_id in self._section_by_id:
            self.select_section(self._active_section_id)
        elif view.sections:
            self.select_section(view.sections[0].id)
        else:
            self._active_section_id = ""
            self.section_title.setText("No sections")
            self.section_view.show_block(None, self._theme)

    @Slot(int)
    def _evidence_picked(self, index: int) -> None:
        section_id = str(self.evidence_picker.itemData(index) or "")
        if section_id:
            self.select_section(section_id)

    @Slot(QUrl)
    def _finding_clicked(self, url: QUrl) -> None:
        if self._view is None:
            return
        text = url.toString()
        if text.startswith("finding:"):
            try:
                index = int(text.partition(":")[2])
            except ValueError:
                return
            if 0 <= index < len(self._view.findings):
                finding = self._view.findings[index]
                if finding.drill_entries:
                    self.entries_chosen.emit(finding.drill_entries, finding.drill_label)

    @Slot(object)
    def _table_row_activated(self, row: TableRow) -> None:
        if row.drill_entries:
            self.entries_chosen.emit(row.drill_entries, row.drill_label)
        elif row.drill_host:
            self.host_chosen.emit(row.drill_host)
