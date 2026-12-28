"""The main window: open a capture, read the summary, follow it to the requests."""

from __future__ import annotations

from collections.abc import Callable
from dataclasses import dataclass
from pathlib import Path
from typing import override

from PySide6.QtCore import QObject, QRunnable, QSettings, Qt, QThreadPool, Signal, Slot
from PySide6.QtGui import (
    QAction,
    QCloseEvent,
    QColor,
    QDragEnterEvent,
    QDropEvent,
    QGuiApplication,
    QKeySequence,
    QPalette,
    QTextDocument,
)
from PySide6.QtWidgets import (
    QDoubleSpinBox,
    QFileDialog,
    QFrame,
    QHBoxLayout,
    QMainWindow,
    QMessageBox,
    QPushButton,
    QStackedWidget,
    QTabWidget,
    QToolBar,
    QVBoxLayout,
    QWidget,
)

from ..cli import (
    WAIT_PROFILES,
    AnalyzerSettings,
    EndpointStats,
    HarAnalysisReport,
    HarAnalyzer,
    Incident,
    OutputFormatter,
    format_bytes,
    format_duration_ms,
    generate_json_report,
    load_har_file,
    write_text_atomic,
)
from ..compare import (
    EndpointChange,
    compare_reports,
    comparison_json,
    comparison_markdown,
)
from .compare_page import ComparePage
from .graphs import GraphsPage
from .rows import RequestRow, RowFilter, build_rows, endpoint_rows, incident_rows
from .style import ChoiceBox, Switch, card, style_sheet
from .summary import SummaryPage, verdict
from .theme import DARK, LIGHT, Theme
from .waterfall import WaterfallPage
from .widgets import plain_label, text_browser

APP_NAME = "HAR Analyze"
WELCOME_TEXT = "Open a HAR file, or drop one here."
LOG_SCALE_SETTING = "graphs/log_scale"
SLOW_SECONDS_SETTING = "analysis/slow_seconds"
OPEN_FILTER = "HAR files (*.har *.json);;All files (*)"
EXPORT_FORMATS = {
    ".html": "HTML report (*.html)",
    ".md": "Markdown report (*.md)",
    ".json": "JSON data (*.json)",
}


@dataclass(frozen=True, slots=True)
class LoadedCapture:
    """What the worker hands back to the window."""

    path: Path
    report: HarAnalysisReport
    rows: list[RequestRow]

    @property
    def file_name(self) -> str:
        """The capture's name without its folder."""
        return self.path.name


class AnalysisSignals(QObject):
    """Results of ``AnalysisTask``: (request number, capture or error text)."""

    finished = Signal(int, object)
    failed = Signal(int, str)


class AnalysisTask(QRunnable):
    """Read and analyze a capture off the window's thread."""

    def __init__(self, request: int, path: Path, settings: AnalyzerSettings) -> None:
        """Prepare to read ``path``; ``request`` comes back with the result."""
        super().__init__()
        self.setAutoDelete(False)  # the window holds it until its result has been delivered
        self.signals = AnalysisSignals()
        self._request, self._path, self._settings = request, path, settings

    @override
    def run(self) -> None:
        try:
            har = load_har_file(self._path)
            analyzer = HarAnalyzer(self._settings)
            loaded = LoadedCapture(self._path, analyzer.analyze(har), build_rows(har, analyzer))
        except (ValueError, OSError) as exc:
            self.signals.failed.emit(self._request, str(exc))
        except Exception as exc:  # a worker must report every failure or the window waits on
            self.signals.failed.emit(self._request, f"Unexpected {type(exc).__name__}: {exc}")
        else:
            self.signals.finished.emit(self._request, loaded)


_MARKDOWN_FEATURES = (
    QTextDocument.MarkdownFeature.MarkdownDialectGitHub
    | QTextDocument.MarkdownFeature.MarkdownNoHTML
)


def _write_text_report(path: Path, markdown: str) -> None:
    text = markdown
    if path.suffix.lower() in (".html", ".htm"):
        document = QTextDocument()
        document.setMarkdown(markdown, _MARKDOWN_FEATURES)
        text = document.toHtml()
    write_text_atomic(path, text)


def current_theme() -> Theme:
    """Colors matching the system's light or dark appearance."""
    dark = QGuiApplication.styleHints().colorScheme() == Qt.ColorScheme.Dark
    return DARK if dark else LIGHT


class MainWindow(QMainWindow):
    """Tabs over one capture."""

    analysis_shown = Signal()
    analysis_failed = Signal(str)
    comparison_shown = Signal()
    comparison_failed = Signal(str)

    def __init__(self, settings: QSettings | None = None) -> None:
        """Create an empty window; ``settings`` remembers choices between runs."""
        super().__init__()
        self.settings = settings or QSettings("har-analyze", "har-analyze")
        self.theme = current_theme()
        self.loaded: LoadedCapture | None = None
        self.message = plain_label(WELCOME_TEXT)
        self.open_button = QPushButton("Open a HAR file…")
        self.status = plain_label()
        self.headline = plain_label()
        self.summary_page = SummaryPage()
        self.waterfall_page = WaterfallPage(self.theme)
        self.graphs_page = GraphsPage(self.theme)
        self.compare_page = ComparePage(self.theme)
        self.other: LoadedCapture | None = None  # what the open capture is compared with
        self.other_is_before = True
        self.report_text = text_browser()
        self.tabs = QTabWidget()
        self.show_query = Switch("Show query strings")
        self.profile = ChoiceBox()
        self.slow_seconds = QDoubleSpinBox()
        self.export_action = QAction("Export report…", self)
        self._pages = QStackedWidget()
        self._request = 0
        self._compare_request = 0
        self._task_count = 0
        self._pending_path: Path | None = None
        self._tasks: dict[int, AnalysisTask] = {}

        self.setWindowTitle(APP_NAME)
        self.resize(1360, 880)
        self.setAcceptDrops(True)
        self._build_toolbar()
        self._build_body()
        self.graphs_page.log_scale.setChecked(
            self.settings.value(LOG_SCALE_SETTING, "false") == "true"
        )
        self.graphs_page.log_scale.toggled.connect(self._log_scale_toggled)
        self._apply_theme()
        QGuiApplication.styleHints().colorSchemeChanged.connect(self._color_scheme_changed)

    # ---------------------------------------------------------------- layout

    def _build_toolbar(self) -> None:
        toolbar = QToolBar("Main")
        toolbar.setMovable(False)
        self.addToolBar(toolbar)
        open_action = QAction("Open…", self)
        open_action.setShortcut(QKeySequence(QKeySequence.StandardKey.Open))
        open_action.triggered.connect(self.choose_file)
        toolbar.addAction(open_action)
        toolbar.widgetForAction(open_action).setObjectName("primary")
        self.export_action.setShortcut(QKeySequence(QKeySequence.StandardKey.Save))
        self.export_action.setEnabled(False)
        self.export_action.triggered.connect(self.choose_export)
        toolbar.addAction(self.export_action)
        toolbar.addSeparator()
        self.show_query.setToolTip(
            "Query strings can hold passwords and session tokens. They are hidden here and in "
            "exports until this is ticked."
        )
        self.show_query.toggled.connect(self._show_query_toggled)
        toolbar.addWidget(self.show_query)
        toolbar.addSeparator()
        self.profile.addItems(["compatibility", *WAIT_PROFILES])
        self.profile.setToolTip("Wait profile. Compatibility uses the adjacent custom limit.")
        self.profile.currentTextChanged.connect(self._profile_changed)
        toolbar.addWidget(self.profile)
        toolbar.addWidget(plain_label("Slow means over"))
        self.slow_seconds.setRange(0.1, 600)
        self.slow_seconds.setDecimals(1)
        self.slow_seconds.setSuffix(" s")
        self.slow_seconds.setKeyboardTracking(False)
        self.slow_seconds.setButtonSymbols(QDoubleSpinBox.ButtonSymbols.NoButtons)
        self.slow_seconds.setToolTip(
            "An endpoint is slow when its wait for the first byte is longer than this. "
            "Press Enter to analyze the capture again."
        )
        self.slow_seconds.setValue(self._saved_slow_seconds())
        self.slow_seconds.valueChanged.connect(self._slow_seconds_changed)
        toolbar.addWidget(self.slow_seconds)

    def _build_body(self) -> None:
        self.message.setAlignment(Qt.AlignmentFlag.AlignCenter)
        self.message.setWordWrap(True)
        for label, name in (
            *((self.message, "welcome"), (self.status, "status"), (self.headline, "headline")),
        ):
            label.setObjectName(name)
        waterfall_card, waterfall_layout = card(margin=4)
        waterfall_layout.addWidget(self.waterfall_page)
        report_card, report_layout = card()
        report_layout.addWidget(self.report_text)
        self.tabs.addTab(self.summary_page, "Summary")
        self.tabs.addTab(waterfall_card, "Waterfall")
        self.tabs.addTab(self.graphs_page, "Graphs")
        self.tabs.addTab(self.compare_page, "Compare")
        self.tabs.addTab(report_card, "Full report")
        self.tabs.setDocumentMode(True)
        self.tabs.tabBar().setDrawBase(False)
        self.summary_page.incident_chosen.connect(self._show_incident)
        self.summary_page.host_chosen.connect(self._show_host)
        self.graphs_page.host_clicked.connect(self._show_host)
        self.graphs_page.endpoint_clicked.connect(self._show_endpoint)
        self.graphs_page.request_clicked.connect(self._show_request)
        self.compare_page.choose_clicked.connect(self.choose_other)
        self.compare_page.swap_clicked.connect(self._swap_comparison)
        self.compare_page.export_clicked.connect(self.choose_comparison_export)
        self.compare_page.endpoint_chosen.connect(self._show_compared_endpoint)
        tabs_page = QWidget()
        tabs_page.setObjectName("analysis")
        layout = QVBoxLayout(tabs_page)
        layout.setContentsMargins(16, 8, 16, 16)
        layout.setSpacing(10)
        heading = QHBoxLayout()
        heading.setSpacing(12)
        heading.addWidget(self.status)
        heading.addWidget(self.headline, 1)
        layout.addLayout(heading)
        layout.addWidget(self.tabs, 1)
        self._pages.addWidget(self._build_welcome())
        self._pages.addWidget(tabs_page)
        self.setCentralWidget(self._pages)

    def _build_welcome(self) -> QWidget:
        area = QFrame()
        area.setObjectName("dropArea")
        layout = QVBoxLayout(area)
        layout.setContentsMargins(32, 32, 32, 32)
        layout.setSpacing(20)
        self.open_button.setObjectName("primary")
        self.open_button.clicked.connect(self.choose_file)
        layout.addStretch(1)
        layout.addWidget(self.message)
        layout.addWidget(self.open_button, 0, Qt.AlignmentFlag.AlignHCenter)
        layout.addStretch(1)
        page = QWidget()
        page_layout = QVBoxLayout(page)
        page_layout.setContentsMargins(48, 32, 48, 48)
        page_layout.addWidget(area)
        return page

    # ---------------------------------------------------------------- opening a capture

    @Slot()
    def choose_file(self) -> None:
        """Ask for a HAR file."""
        name, _ = QFileDialog.getOpenFileName(self, "Open HAR file", "", OPEN_FILTER)
        if name:
            self.open_capture(Path(name))

    def open_capture(self, path: Path) -> None:
        """Analyze ``path`` in the background and show it when done."""
        task = self._new_task(path)
        self._request = self._task_count
        self._pending_path = path
        self._compare_request = 0
        self.export_action.setEnabled(False)
        task.signals.finished.connect(self._show_capture)
        task.signals.failed.connect(self._show_failure)
        self.message.setText(f"Reading {path.name}…")
        self.open_button.hide()
        self._pages.setCurrentIndex(0)
        QThreadPool.globalInstance().start(task)

    def _new_task(self, path: Path) -> AnalysisTask:
        """Prepare to analyze ``path``; ``_task_count`` is its request number."""
        self._task_count += 1
        settings = AnalyzerSettings(
            profile=self.profile.currentText(), slow_endpoint_ms=self.slow_seconds.value() * 1000
        )
        task = AnalysisTask(self._task_count, path, settings)
        self._tasks[self._task_count] = task
        return task

    @Slot(int, object)
    def _show_capture(self, request: int, loaded: LoadedCapture) -> None:
        self._tasks.pop(request, None)
        if request != self._request:
            return  # another capture was opened in the meantime
        is_same_capture = self.loaded is not None and self.loaded.path == loaded.path
        self._pending_path = None
        self.loaded = loaded
        self.setWindowTitle(f"{loaded.file_name} - {APP_NAME}")
        self.waterfall_page.show_rows(loaded.rows)
        self.graphs_page.show_capture(loaded.rows, loaded.report)
        self._show_texts(loaded)
        text, status = verdict(loaded.report)
        self.status.setText(text)
        self.status.setProperty("status", status)
        self.status.style().polish(self.status)  # style sheet rules depend on the property
        self.headline.setText(describe_capture(loaded.report))
        if is_same_capture:
            self._show_comparison()
        else:
            self._compare_request = 0  # a comparison still being read belongs to the old capture
            self.other = None
            self.compare_page.clear()
            self._show_tab(self.summary_page)
        self._pages.setCurrentIndex(1)
        self.export_action.setEnabled(True)
        self.analysis_shown.emit()

    @Slot(int, str)
    def _show_failure(self, request: int, text: str) -> None:
        self._tasks.pop(request, None)
        if request != self._request:
            return
        self._pending_path = None
        self._compare_request = 0
        self.loaded = None
        self.other = None
        self.compare_page.clear()
        self.open_button.show()
        self.export_action.setEnabled(False)
        self.message.setText(f"Could not analyze this file.\n\n{text}\n\n{WELCOME_TEXT}")
        self.setWindowTitle(APP_NAME)
        self.analysis_failed.emit(text)

    def _show_texts(self, loaded: LoadedCapture) -> None:
        self.summary_page.show_report(
            loaded.report, self.theme, show_query=self.show_query.isChecked()
        )
        self.report_text.document().setMarkdown(self._markdown(loaded), _MARKDOWN_FEATURES)

    def _markdown(self, loaded: LoadedCapture) -> str:
        formatter = OutputFormatter(show_query=self.show_query.isChecked())
        return formatter.generate_markdown_report(loaded.report, loaded.file_name)

    # ---------------------------------------------------------------- comparing

    @Slot()
    def choose_other(self) -> None:
        """Ask for the capture to compare the open one with."""
        name, _ = QFileDialog.getOpenFileName(self, "Compare with", "", OPEN_FILTER)
        if name:
            self.compare_with(Path(name))

    def compare_with(self, path: Path) -> None:
        """Analyze ``path`` in the background and compare the open capture with it."""
        task = self._new_task(path)
        self._compare_request = self._task_count
        task.signals.finished.connect(self._other_loaded)
        task.signals.failed.connect(self._other_failed)
        self.compare_page.show_message(f"Reading {path.name}…")
        QThreadPool.globalInstance().start(task)

    @Slot(int, object)
    def _other_loaded(self, request: int, loaded: LoadedCapture) -> None:
        self._tasks.pop(request, None)
        if request == self._compare_request:
            self.other, self.other_is_before = loaded, True
            self._show_comparison()

    @Slot(int, str)
    def _other_failed(self, request: int, text: str) -> None:
        self._tasks.pop(request, None)
        if request == self._compare_request:
            self.compare_page.show_message(f"Could not compare with this file. {text}")
            self.comparison_failed.emit(text)

    @Slot()
    def _swap_comparison(self) -> None:
        self.other_is_before = not self.other_is_before
        self._show_comparison()

    def _show_comparison(self) -> None:
        if self.loaded is None or self.other is None:
            return
        pair = (self.other, self.loaded) if self.other_is_before else (self.loaded, self.other)
        before, after = pair
        self.compare_page.show_comparison(
            compare_reports(before.report, after.report, before.file_name, after.file_name)
        )
        self.comparison_shown.emit()

    @Slot(object)
    def _show_compared_endpoint(self, change: EndpointChange) -> None:
        if self.loaded is None:
            return
        chosen = endpoint_rows(change.method, change.url_pattern, self.loaded.rows)
        if chosen:
            self._list_requests(RowFilter(chosen=chosen), change.request)
        else:
            self.statusBar().showMessage("The open capture has no request to this endpoint.", 5000)

    # ---------------------------------------------------------------- from one tab to another

    def _show_tab(self, page: QWidget) -> None:
        """Open the tab ``page`` is in; some tabs hold it inside a card."""
        for index in range(self.tabs.count()):
            tab = self.tabs.widget(index)
            if tab is not None and (tab is page or tab.isAncestorOf(page)):
                self.tabs.setCurrentIndex(index)

    def _list_requests(self, row_filter: RowFilter, chosen_label: str = "") -> None:
        self._show_tab(self.waterfall_page)
        self.waterfall_page.apply_filter(row_filter, chosen_label)

    @Slot(object)
    def _show_incident(self, incident: Incident) -> None:
        if self.loaded:
            chosen = incident_rows(incident, self.loaded.rows)
            label = f"{incident.signature} from {incident.domain}{incident.endpoint}"
            self._list_requests(RowFilter(chosen=chosen), label)

    @Slot(object)
    def _show_endpoint(self, endpoint: EndpointStats) -> None:
        if self.loaded:
            chosen = endpoint_rows(endpoint.method, endpoint.url_pattern, self.loaded.rows)
            self._list_requests(
                RowFilter(chosen=chosen), f"{endpoint.method} {endpoint.url_pattern}"
            )

    @Slot(object)
    def _show_host(self, host: str) -> None:
        self._list_requests(RowFilter(host=host))

    @Slot(int)
    def _show_request(self, entry_index: int) -> None:
        self._show_tab(self.waterfall_page)
        self.waterfall_page.select_request(entry_index)

    # ---------------------------------------------------------------- export

    @Slot()
    def choose_export(self) -> None:
        """Ask where to save the report, and in which format."""
        self._choose_export("Export report", "har-report.html", self.export_report)

    @Slot()
    def choose_comparison_export(self) -> None:
        """Ask where to save the comparison, and in which format."""
        self._choose_export("Export comparison", "har-comparison.html", self.export_comparison)

    def _choose_export(self, title: str, suggested: str, export: Callable[[Path], None]) -> None:
        name, chosen = QFileDialog.getSaveFileName(
            self, title, suggested, ";;".join(EXPORT_FORMATS.values())
        )
        if not name:
            return
        path = Path(name)
        if not path.suffix:
            suffix = next((s for s, text in EXPORT_FORMATS.items() if text == chosen), ".html")
            path = path.with_suffix(suffix)
        try:
            export(path)
        except OSError as exc:
            QMessageBox.warning(self, title, str(exc))

    def export_report(self, path: Path) -> None:
        """Write the report as JSON, HTML or Markdown, by the ending of ``path``."""
        if self.loaded is None:
            return
        if path.suffix.lower() == ".json":
            text = generate_json_report(
                self.loaded.report, self.loaded.file_name, show_query=self.show_query.isChecked()
            )
            write_text_atomic(path, text)
        else:
            _write_text_report(path, self._markdown(self.loaded))

    def export_comparison(self, path: Path) -> None:
        """Write the comparison as JSON, HTML or Markdown, by the ending of ``path``."""
        comparison = self.compare_page.comparison
        if comparison is None:
            return
        if path.suffix.lower() == ".json":
            write_text_atomic(path, comparison_json(comparison))
        else:
            _write_text_report(path, comparison_markdown(comparison))

    @override
    def closeEvent(self, event: QCloseEvent) -> None:
        self._request = 0
        self._compare_request = 0
        QThreadPool.globalInstance().waitForDone()
        self._tasks.clear()
        super().closeEvent(event)

    # ---------------------------------------------------------------- appearance

    def _saved_slow_seconds(self) -> float:
        default = AnalyzerSettings().slow_endpoint_ms / 1000
        try:
            return float(str(self.settings.value(SLOW_SECONDS_SETTING, default)))
        except ValueError:
            return default

    def _active_capture_path(self) -> Path | None:
        return self._pending_path or (self.loaded.path if self.loaded else None)

    @Slot(str)
    def _profile_changed(self, profile: str) -> None:
        self.slow_seconds.setEnabled(profile == "compatibility")
        self.slow_seconds.blockSignals(True)
        self.slow_seconds.setValue(
            WAIT_PROFILES[profile][0] / 1000
            if profile in WAIT_PROFILES
            else self._saved_slow_seconds()
        )
        self.slow_seconds.blockSignals(False)
        if path := self._active_capture_path():
            self.open_capture(path)

    @Slot(float)
    def _slow_seconds_changed(self, seconds: float) -> None:
        self.settings.setValue(SLOW_SECONDS_SETTING, seconds)
        if path := self._active_capture_path():
            self.open_capture(path)

    @Slot()
    def _show_query_toggled(self) -> None:
        self.waterfall_page.set_appearance(self.theme, show_query=self.show_query.isChecked())
        if self.loaded:
            self._show_texts(self.loaded)

    def _apply_theme(self) -> None:
        self.setStyleSheet(style_sheet(self.theme))
        palette = QPalette()  # reports take their link color from the application
        palette.setColor(QPalette.ColorRole.Link, QColor(self.theme.answered))
        QGuiApplication.setPalette(palette)
        self.show_query.set_colors(self.theme.answered, self.theme)
        self.compare_page.set_theme(self.theme)
        self.waterfall_page.set_appearance(self.theme, show_query=self.show_query.isChecked())

    @Slot(bool)
    def _log_scale_toggled(self, enabled: bool) -> None:
        self.settings.setValue(LOG_SCALE_SETTING, "true" if enabled else "false")

    @Slot()
    def _color_scheme_changed(self) -> None:
        self.theme = current_theme()
        self._apply_theme()
        self.graphs_page.set_theme(self.theme)
        if self.loaded:
            self._show_texts(self.loaded)

    @override
    def dragEnterEvent(self, event: QDragEnterEvent) -> None:
        if any(url.isLocalFile() for url in event.mimeData().urls()):
            event.acceptProposedAction()

    @override
    def dropEvent(self, event: QDropEvent) -> None:
        paths = [Path(url.toLocalFile()) for url in event.mimeData().urls() if url.isLocalFile()]
        if paths:
            event.acceptProposedAction()
            self.open_capture(paths[0])


def describe_capture(report: HarAnalysisReport) -> str:
    """The capture in one line: size, length, longest request and the tool that made it."""
    parts = [f"{report.total_requests:,} requests"]
    if report.capture_start and report.capture_end:
        length = (report.capture_end - report.capture_start).total_seconds() * 1000
        parts[0] += f" in {format_duration_ms(length)}"
    if report.overall_timings.max is not None:
        parts.append(f"longest {format_duration_ms(report.overall_timings.max)}")
    parts.append(f"{format_bytes(report.total_bytes_transferred)} transferred")
    if report.capture_tool:
        parts.append(report.capture_tool)
    return "  ·  ".join(parts)
