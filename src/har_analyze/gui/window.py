"""The main window: 3 KISS tabs (Triage, Waterfall, Compare) driven by ReportView."""

from __future__ import annotations

from collections.abc import Callable
from dataclasses import dataclass, replace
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
    QDialog,
    QFileDialog,
    QFrame,
    QHBoxLayout,
    QMainWindow,
    QMenu,
    QMessageBox,
    QPushButton,
    QStackedWidget,
    QTabWidget,
    QToolBar,
    QToolButton,
    QVBoxLayout,
    QWidget,
)

from ..analyzer import HarAnalyzer
from ..compare import (
    EndpointChange,
    compare_reports,
    comparison_json,
    comparison_markdown,
)
from ..formatter import (
    OutputFormatter,
    build_events,
    generate_brief_report,
    generate_json_report,
    write_events,
)
from ..formatting import write_text_atomic
from ..loader import load_har_file
from ..models import (
    DEFAULT_EXPECTED_RULES,
    WAIT_PROFILES,
    AnalyzerSettings,
    Har,
    HarAnalysisReport,
    load_config_facts,
)
from ..presentation import ReportView, build_report_view
from ..records import (
    RequestFilter,
    RequestRecord,
    build_request_records,
    endpoint_entry_indexes,
)
from .compare_page import ComparePage
from .options_dialog import AnalysisOptions, OptionsDialog
from .style import ChoiceBox, card, style_sheet
from .theme import DARK, LIGHT, Theme
from .triage_page import TriagePage
from .waterfall import WaterfallPage
from .widgets import plain_label

APP_NAME = "HAR Analyze"
WELCOME_TEXT = "Open a HAR file, or drop one here."
LOG_SCALE_SETTING = "graphs/log_scale"
SLOW_SECONDS_SETTING = "analysis/slow_seconds"
PROFILE_SETTING = "analysis/profile"
TIMEZONE_SETTING = "display/timezone"
SHOW_QUERY_SETTING = "display/show_query"
CONFIG_FACTS_SETTING = "analysis/config_facts"
EXPECTED_RULES_SETTING = "analysis/expected_rules"

OPEN_FILTER = "HAR files (*.har *.json);;All files (*)"
EXPORT_FORMATS = {
    ".html": "HTML report (*.html)",
    ".md": "Markdown report (*.md)",
    ".brief.md": "Brief Markdown (*.md)",
    ".json": "JSON data (*.json)",
    ".jsonl": "Events JSON Lines (*.jsonl)",
}
COMPARE_EXPORT_FORMATS = {
    ".html": "HTML comparison (*.html)",
    ".md": "Markdown comparison (*.md)",
    ".json": "JSON comparison (*.json)",
}


@dataclass(frozen=True, slots=True)
class LoadedCapture:
    """What the background analysis worker hands back to the window."""

    path: Path
    har: Har
    analyzer: HarAnalyzer
    report: HarAnalysisReport
    records: list[RequestRecord]

    @property
    def file_name(self) -> str:
        """The capture's file name without its folder."""
        return self.path.name


class AnalysisSignals(QObject):
    """Results of ``AnalysisTask``: (request number, LoadedCapture or error text)."""

    finished = Signal(int, object)
    failed = Signal(int, str)


class AnalysisTask(QRunnable):
    """Read and analyze a capture off the UI thread."""

    def __init__(
        self,
        request: int,
        path: Path,
        settings: AnalyzerSettings,
        config_facts_path: Path | None = None,
    ) -> None:
        """Prepare to analyze ``path`` with ``settings``."""
        super().__init__()
        self.setAutoDelete(False)
        self.signals = AnalysisSignals()
        self._request = request
        self._path = path
        self._settings = settings
        self._config_facts_path = config_facts_path

    @override
    def run(self) -> None:
        try:
            har = load_har_file(self._path)
            facts = load_config_facts(self._config_facts_path) if self._config_facts_path else None
            analyzer = HarAnalyzer(self._settings, config_facts=facts)
            report = analyzer.analyze(har)
            records = build_request_records(har, analyzer, report)
            loaded = LoadedCapture(self._path, har, analyzer, report, records)
        except (ValueError, OSError) as exc:
            self.signals.failed.emit(self._request, str(exc))
        except Exception as exc:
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
    """3-tab desktop window: Triage, Waterfall (with linked timeline), and Compare."""

    analysis_shown = Signal()
    analysis_failed = Signal(str)
    comparison_shown = Signal()
    comparison_failed = Signal(str)

    def __init__(self, settings: QSettings | None = None) -> None:
        """Create an empty window; ``settings`` remembers choices between runs."""
        super().__init__()
        self.settings = settings or QSettings("har-analyze", "har-analyze")
        self.theme = current_theme()
        self.options = self._load_options()
        self.loaded: LoadedCapture | None = None
        self.current_view: ReportView | None = None
        self.other: LoadedCapture | None = None
        self.other_is_before = True

        self.message = plain_label(WELCOME_TEXT)
        self.open_button = QPushButton("Open a HAR file…")
        self.status = plain_label()
        self.headline = plain_label()

        self.triage_page = TriagePage()
        self.waterfall_page = WaterfallPage(self.theme)
        self.compare_page = ComparePage(self.theme)
        self.tabs = QTabWidget()

        self.profile = ChoiceBox()
        self.export_button = QToolButton()
        self.options_action = QAction("Options…", self)
        self.compare_action = QAction("Compare…", self)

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

        self.waterfall_page.timeline_strip.log_scale.setChecked(
            self.settings.value(LOG_SCALE_SETTING, "false") == "true"
        )
        self.waterfall_page.timeline_strip.log_scale.toggled.connect(self._log_scale_toggled)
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

        self.compare_action.setEnabled(False)
        self.compare_action.triggered.connect(self._open_compare_picker)
        toolbar.addAction(self.compare_action)

        export_menu = QMenu(self)
        export_menu.addAction("HTML report…", lambda: self._choose_export_kind(".html"))
        export_menu.addAction("Markdown report…", lambda: self._choose_export_kind(".md"))
        export_menu.addAction(
            "Brief Markdown (≤5 KiB)…", lambda: self._choose_export_kind(".brief.md")
        )
        export_menu.addAction("JSON data…", lambda: self._choose_export_kind(".json"))
        export_menu.addAction("Events (JSONL)…", lambda: self._choose_export_kind(".jsonl"))
        self.export_button.setText("Export ▾")
        self.export_button.setPopupMode(QToolButton.ToolButtonPopupMode.InstantPopup)
        self.export_button.setMenu(export_menu)
        self.export_button.setEnabled(False)
        toolbar.addWidget(self.export_button)

        toolbar.addSeparator()
        toolbar.addWidget(plain_label("Profile"))
        self.profile.addItems(["compatibility", *WAIT_PROFILES])
        self.profile.setCurrentText(self.options.profile)
        self.profile.setToolTip("Wait threshold profile (same as CLI --profile)")
        self.profile.currentTextChanged.connect(self._profile_changed)
        toolbar.addWidget(self.profile)

        self.options_action.setToolTip(
            "Configure slow threshold, config_facts.json, timezone, expected rules, and redaction"
        )
        self.options_action.triggered.connect(self.open_options)
        toolbar.addAction(self.options_action)

    def _build_body(self) -> None:
        self.message.setAlignment(Qt.AlignmentFlag.AlignCenter)
        self.message.setWordWrap(True)
        for label, name in (
            (self.message, "welcome"),
            (self.status, "status"),
            (self.headline, "headline"),
        ):
            label.setObjectName(name)

        waterfall_card, waterfall_layout = card(margin=6)
        waterfall_layout.addWidget(self.waterfall_page)

        self.tabs.addTab(self.triage_page, "Triage")
        self.tabs.addTab(waterfall_card, "Waterfall")
        self.tabs.addTab(self.compare_page, "Compare")
        self.tabs.setDocumentMode(True)
        self.tabs.tabBar().setDrawBase(False)

        self.triage_page.entries_chosen.connect(self._show_entries)
        self.triage_page.host_chosen.connect(self._show_host)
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

    # ---------------------------------------------------------------- options persistence

    def _load_options(self) -> AnalysisOptions:
        default_slow = AnalyzerSettings().slow_endpoint_ms / 1000
        try:
            slow = float(str(self.settings.value(SLOW_SECONDS_SETTING, default_slow)))
            if slow < 0.1 or slow > 600:  # noqa: PLR2004
                slow = default_slow
        except ValueError:
            slow = default_slow
        profile = str(self.settings.value(PROFILE_SETTING, "compatibility"))
        if profile not in ("compatibility", *WAIT_PROFILES):
            profile = "compatibility"
        raw_rules = str(self.settings.value(EXPECTED_RULES_SETTING, "")).strip()
        rules = (
            tuple(line for line in raw_rules.splitlines() if line.strip())
            if raw_rules
            else DEFAULT_EXPECTED_RULES
        )
        return AnalysisOptions(
            profile=profile,
            slow_seconds=slow,
            show_query=self.settings.value(SHOW_QUERY_SETTING, "false") == "true",
            timezone_name=str(self.settings.value(TIMEZONE_SETTING, "As recorded")),
            config_facts_path=str(self.settings.value(CONFIG_FACTS_SETTING, "")),
            expected_rules=rules,
        )

    def _save_options(self, options: AnalysisOptions) -> None:
        self.settings.setValue(PROFILE_SETTING, options.profile)
        self.settings.setValue(SLOW_SECONDS_SETTING, options.slow_seconds)
        self.settings.setValue(SHOW_QUERY_SETTING, "true" if options.show_query else "false")
        self.settings.setValue(TIMEZONE_SETTING, options.timezone_name)
        self.settings.setValue(CONFIG_FACTS_SETTING, options.config_facts_path)
        self.settings.setValue(EXPECTED_RULES_SETTING, "\n".join(options.expected_rules))

    def apply_options(self, new_options: AnalysisOptions) -> None:
        """Apply ``new_options``, re-analyzing if analyzer settings changed, else re-rendering."""
        old = self.options
        self.options = new_options
        self._save_options(new_options)
        self.profile.blockSignals(True)
        self.profile.setCurrentText(new_options.profile)
        self.profile.blockSignals(False)
        needs_reanalyze = (
            old.profile != new_options.profile
            or old.slow_seconds != new_options.slow_seconds
            or old.config_facts_path != new_options.config_facts_path
            or old.expected_rules != new_options.expected_rules
        )
        if needs_reanalyze and (path := self._active_capture_path()):
            self.open_capture(path)
            return
        self.waterfall_page.set_appearance(self.theme, show_query=new_options.show_query)
        if self.loaded is not None:
            self._render_view(self.loaded)

    @Slot()
    def open_options(self) -> None:
        """Show the modal options dialog."""
        dialog = OptionsDialog(self.options, self.theme, self)
        if dialog.exec() == QDialog.DialogCode.Accepted:
            self.apply_options(dialog.options)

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
        self.export_button.setEnabled(False)
        self.compare_action.setEnabled(False)
        task.signals.finished.connect(self._show_capture)
        task.signals.failed.connect(self._show_failure)
        self.message.setText(f"Reading {path.name}…")
        self.open_button.hide()
        self._pages.setCurrentIndex(0)
        QThreadPool.globalInstance().start(task)

    def _new_task(self, path: Path) -> AnalysisTask:
        self._task_count += 1
        task = AnalysisTask(
            self._task_count,
            path,
            self.options.to_settings(),
            self.options.config_facts_file(),
        )
        self._tasks[self._task_count] = task
        return task

    def _build_view(self, loaded: LoadedCapture) -> ReportView:
        tz, tz_label = self.options.resolve_timezone()
        return build_report_view(
            loaded.report,
            loaded.file_name,
            records=loaded.records,
            timestamp_timezone=tz,
            timestamp_timezone_label=tz_label,
            show_query=self.options.show_query,
            compact_table_times=True,
        )

    def _render_view(self, loaded: LoadedCapture) -> None:
        view = self._build_view(loaded)
        self.current_view = view
        self.status.setText(view.verdict.badge)
        self.status.setProperty("status", view.verdict.status)
        self.status.style().polish(self.status)
        self.headline.setText(view.verdict.capture_meta)
        self.triage_page.show_view(view, self.theme)

    @Slot(int, object)
    def _show_capture(self, request: int, loaded: LoadedCapture) -> None:
        self._tasks.pop(request, None)
        if request != self._request:
            return
        is_same_capture = self.loaded is not None and self.loaded.path == loaded.path
        self._pending_path = None
        self.loaded = loaded
        self.setWindowTitle(f"{loaded.file_name} - {APP_NAME}")
        self._render_view(loaded)
        assert self.current_view is not None
        self.waterfall_page.show_records(
            loaded.records,
            self.current_view.annotations,
            has_http3="HTTP/3" in loaded.report.http_version_distribution,
        )
        if is_same_capture:
            self._show_comparison()
        else:
            self._compare_request = 0
            self.other = None
            self.compare_page.clear()
            self._show_tab(self.triage_page)
        self._pages.setCurrentIndex(1)
        self.export_button.setEnabled(True)
        self.compare_action.setEnabled(True)
        self.analysis_shown.emit()

    @Slot(int, str)
    def _show_failure(self, request: int, text: str) -> None:
        self._tasks.pop(request, None)
        if request != self._request:
            return
        self._pending_path = None
        self._compare_request = 0
        self.loaded = None
        self.current_view = None
        self.other = None
        self.compare_page.clear()
        self.open_button.show()
        self.export_button.setEnabled(False)
        self.compare_action.setEnabled(False)
        self.message.setText(f"Could not analyze this file.\n\n{text}\n\n{WELCOME_TEXT}")
        self.setWindowTitle(APP_NAME)
        self.analysis_failed.emit(text)

    # ---------------------------------------------------------------- comparing

    @Slot()
    def _open_compare_picker(self) -> None:
        self._show_tab(self.compare_page)
        self.choose_other()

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
        before, after = (
            (self.other, self.loaded) if self.other_is_before else (self.loaded, self.other)
        )
        self.compare_page.show_comparison(
            compare_reports(before.report, after.report, before.file_name, after.file_name)
        )
        self.comparison_shown.emit()

    @Slot(object)
    def _show_compared_endpoint(self, change: EndpointChange) -> None:
        if self.loaded is None:
            return
        chosen = endpoint_entry_indexes(change.method, change.url_pattern, self.loaded.records)
        if chosen:
            self._list_requests(RequestFilter(chosen=chosen), change.request)
        else:
            self.statusBar().showMessage("The open capture has no request to this endpoint.", 5000)

    # ---------------------------------------------------------------- drill-down

    def _show_tab(self, page: QWidget) -> None:
        for index in range(self.tabs.count()):
            tab = self.tabs.widget(index)
            if tab is not None and (tab is page or tab.isAncestorOf(page)):
                self.tabs.setCurrentIndex(index)

    def _list_requests(self, row_filter: RequestFilter, chosen_label: str = "") -> None:
        self._show_tab(self.waterfall_page)
        self.waterfall_page.apply_filter(row_filter, chosen_label)

    @Slot(object, str)
    def _show_entries(self, entries: frozenset[int], label: str) -> None:
        self._list_requests(RequestFilter(chosen=entries), label)

    @Slot(str)
    def _show_host(self, host: str) -> None:
        self._list_requests(RequestFilter(host=host))

    # ---------------------------------------------------------------- export

    def _formatter(self) -> OutputFormatter:
        tz, tz_label = self.options.resolve_timezone()
        return OutputFormatter(
            timestamp_timezone=tz,
            timestamp_timezone_label=tz_label,
            show_query=self.options.show_query,
        )

    def _choose_export_kind(self, suffix: str) -> None:
        suggested = f"har-report{suffix}"
        selected_filter = EXPORT_FORMATS[suffix]
        name, _ = QFileDialog.getSaveFileName(self, "Export report", suggested, selected_filter)
        if not name:
            return
        path = Path(name)
        if not path.suffix:
            path = path.with_suffix(".md" if suffix == ".brief.md" else suffix)
        try:
            self.export_report(path, brief=(suffix == ".brief.md"))
        except OSError as exc:
            QMessageBox.warning(self, "Export report", str(exc))

    @Slot()
    def choose_comparison_export(self) -> None:
        """Ask where to save the comparison."""
        self._choose_export(
            "Export comparison",
            "har-comparison.html",
            COMPARE_EXPORT_FORMATS,
            self.export_comparison,
        )

    def _choose_export(
        self,
        title: str,
        suggested: str,
        formats: dict[str, str],
        export: Callable[[Path], None],
    ) -> None:
        name, chosen = QFileDialog.getSaveFileName(
            self, title, suggested, ";;".join(formats.values())
        )
        if not name:
            return
        path = Path(name)
        if not path.suffix:
            suffix = next((s for s, text in formats.items() if text == chosen), ".html")
            path = path.with_suffix(suffix)
        try:
            export(path)
        except OSError as exc:
            QMessageBox.warning(self, title, str(exc))

    def export_report(self, path: Path, *, brief: bool = False) -> None:
        """Write the report as JSON, JSONL events, Brief Markdown, Markdown, or HTML."""
        if self.loaded is None:
            return
        suffix = path.suffix.lower()
        if suffix == ".json":
            text = generate_json_report(
                self.loaded.report,
                self.loaded.file_name,
                show_query=self.options.show_query,
            )
            write_text_atomic(path, text)
        elif suffix == ".jsonl":
            events = build_events(self.loaded.har, self.loaded.analyzer, self.loaded.file_name)
            write_events(events, path)
        elif brief:
            brief_text = generate_brief_report(
                self.loaded.report, self._formatter(), self.loaded.file_name
            )
            write_text_atomic(path, brief_text)
        else:
            markdown = self._formatter().generate_markdown_report(
                self.loaded.report, self.loaded.file_name, records=self.loaded.records
            )
            _write_text_report(path, markdown)

    def export_comparison(self, path: Path) -> None:
        """Write the comparison as JSON, HTML, or Markdown."""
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

    def _active_capture_path(self) -> Path | None:
        return self._pending_path or (self.loaded.path if self.loaded else None)

    @Slot(str)
    def _profile_changed(self, profile: str) -> None:
        if profile != self.options.profile:
            self.apply_options(replace(self.options, profile=profile))

    def _apply_theme(self) -> None:
        self.setStyleSheet(style_sheet(self.theme))
        palette = QPalette()
        palette.setColor(QPalette.ColorRole.Link, QColor(self.theme.answered))
        QGuiApplication.setPalette(palette)
        self.compare_page.set_theme(self.theme)
        self.waterfall_page.set_appearance(self.theme, show_query=self.options.show_query)

    @Slot(bool)
    def _log_scale_toggled(self, enabled: bool) -> None:
        self.settings.setValue(LOG_SCALE_SETTING, "true" if enabled else "false")

    @Slot()
    def _color_scheme_changed(self) -> None:
        self.theme = current_theme()
        self._apply_theme()
        if self.loaded is not None:
            self._render_view(self.loaded)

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
