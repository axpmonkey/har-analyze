"""Analysis options dialog: profile, thresholds, config_facts, timezone, and expected rules."""

from __future__ import annotations

from dataclasses import dataclass
from datetime import UTC, datetime, tzinfo
from pathlib import Path
from zoneinfo import ZoneInfo, ZoneInfoNotFoundError

from PySide6.QtCore import Slot
from PySide6.QtWidgets import (
    QComboBox,
    QDialog,
    QDialogButtonBox,
    QDoubleSpinBox,
    QFileDialog,
    QFormLayout,
    QHBoxLayout,
    QLineEdit,
    QMessageBox,
    QPlainTextEdit,
    QPushButton,
    QVBoxLayout,
    QWidget,
)

from ..models import DEFAULT_EXPECTED_RULES, WAIT_PROFILES, AnalyzerSettings
from .style import ChoiceBox, Switch
from .theme import Theme
from .widgets import hint_label

COMMON_TIMEZONES = (
    "As recorded",
    "UTC",
    "Local",
    "America/New_York",
    "America/Chicago",
    "America/Denver",
    "America/Los_Angeles",
    "Europe/London",
    "Europe/Berlin",
    "Asia/Tokyo",
)


@dataclass(frozen=True, slots=True)
class AnalysisOptions:
    """User-configurable analysis and display options persisted across sessions."""

    profile: str = "compatibility"
    slow_seconds: float = 10.0
    show_query: bool = False
    timezone_name: str = "As recorded"
    config_facts_path: str = ""
    expected_rules: tuple[str, ...] = DEFAULT_EXPECTED_RULES

    def to_settings(self) -> AnalyzerSettings:
        """Build validated ``AnalyzerSettings``."""
        kwargs: dict[str, object] = {
            "profile": self.profile,
            "expected_rules": list(self.expected_rules),
        }
        if self.profile == "compatibility":
            kwargs["slow_endpoint_ms"] = self.slow_seconds * 1000
        return AnalyzerSettings.model_validate(kwargs)

    def resolve_timezone(self) -> tuple[tzinfo | None, str | None]:
        """Return ``(tzinfo, label)`` for ``build_report_view``."""
        name = self.timezone_name.strip()
        if not name or name.lower() == "as recorded":
            return None, None
        if name.lower() == "utc":
            return UTC, "UTC"
        if name.lower() == "local":
            local_tz = datetime.now().astimezone().tzinfo
            return local_tz or UTC, "local"
        return ZoneInfo(name), name

    def config_facts_file(self) -> Path | None:
        """Configured ``config_facts.json`` path, or None."""
        cleaned = self.config_facts_path.strip()
        return Path(cleaned) if cleaned else None


class OptionsDialog(QDialog):
    """Modal dialog for configuring analysis settings, config facts, and display timezone."""

    def __init__(  # noqa: PLR0915
        self, options: AnalysisOptions, theme: Theme, parent: QWidget | None = None
    ) -> None:
        """Populate controls from ``options``."""
        super().__init__(parent)
        self.setWindowTitle("Analysis Options")
        self.resize(520, 420)
        self._result_options = options

        self.profile = ChoiceBox()
        self.profile.addItems(["compatibility", *WAIT_PROFILES])
        self.profile.setCurrentText(options.profile)

        self.slow_seconds = QDoubleSpinBox()
        self.slow_seconds.setRange(0.1, 600.0)
        self.slow_seconds.setDecimals(1)
        self.slow_seconds.setSuffix(" s")
        self.slow_seconds.setValue(options.slow_seconds)

        self.config_facts = QLineEdit(options.config_facts_path)
        self.config_facts.setPlaceholderText("Optional config_facts.json from sas-casefile")
        browse_btn = QPushButton("Browse…")
        clear_btn = QPushButton("Clear")
        browse_btn.clicked.connect(self._browse_facts)
        clear_btn.clicked.connect(self.config_facts.clear)
        facts_row = QHBoxLayout()
        facts_row.addWidget(self.config_facts, 1)
        facts_row.addWidget(browse_btn)
        facts_row.addWidget(clear_btn)

        self.timezone = QComboBox()
        self.timezone.setEditable(True)
        self.timezone.addItems(list(COMMON_TIMEZONES))
        self.timezone.setCurrentText(options.timezone_name or "As recorded")

        self.show_query = Switch("Show query strings (unredacted in views and exports)")
        self.show_query.set_colors(theme.answered, theme)
        self.show_query.setChecked(options.show_query)

        self.expected_rules = QPlainTextEdit("\n".join(options.expected_rules))
        self.expected_rules.setPlaceholderText("One rule per line: STATUS:PATH_GLOB")
        self.expected_rules.setMaximumHeight(110)
        reset_rules_btn = QPushButton("Reset defaults")
        reset_rules_btn.clicked.connect(self._reset_rules)

        form = QFormLayout()
        form.addRow("Wait profile:", self.profile)
        form.addRow("Slow endpoint over:", self.slow_seconds)
        form.addRow("Config facts:", facts_row)
        form.addRow("Display timezone:", self.timezone)
        form.addRow("", self.show_query)
        form.addRow("Expected rules:", self.expected_rules)
        form.addRow("", reset_rules_btn)

        self.profile.currentTextChanged.connect(self._sync_profile)
        self._sync_profile(self.profile.currentText())

        buttons = QDialogButtonBox(
            QDialogButtonBox.StandardButton.Ok | QDialogButtonBox.StandardButton.Cancel
        )
        buttons.accepted.connect(self._validate_and_accept)
        buttons.rejected.connect(self.reject)

        layout = QVBoxLayout(self)
        layout.setSpacing(12)
        layout.addLayout(form)
        layout.addWidget(
            hint_label("Changes re-analyze the open capture using the exact same rules as the CLI.")
        )
        layout.addWidget(buttons)

    @property
    def options(self) -> AnalysisOptions:
        """Validated options after ``exec()`` returns Accepted."""
        return self._result_options

    @Slot(str)
    def _sync_profile(self, profile: str) -> None:
        self.slow_seconds.setEnabled(profile == "compatibility")
        if profile in WAIT_PROFILES:
            self.slow_seconds.setValue(WAIT_PROFILES[profile][0] / 1000)

    @Slot()
    def _browse_facts(self) -> None:
        path, _ = QFileDialog.getOpenFileName(
            self, "Select config_facts.json", "", "JSON files (*.json *.jsonl);;All files (*)"
        )
        if path:
            self.config_facts.setText(path)

    @Slot()
    def _reset_rules(self) -> None:
        self.expected_rules.setPlainText("\n".join(DEFAULT_EXPECTED_RULES))

    @Slot()
    def _validate_and_accept(self) -> None:
        rules = tuple(
            line.strip() for line in self.expected_rules.toPlainText().splitlines() if line.strip()
        )
        candidate = AnalysisOptions(
            profile=self.profile.currentText(),
            slow_seconds=self.slow_seconds.value(),
            show_query=self.show_query.isChecked(),
            timezone_name=self.timezone.currentText().strip() or "As recorded",
            config_facts_path=self.config_facts.text().strip(),
            expected_rules=rules,
        )
        try:
            candidate.to_settings()
            candidate.resolve_timezone()
            facts = candidate.config_facts_file()
            if facts is not None and not facts.is_file():
                raise ValueError(f"Config facts file not found: {facts}")
        except (ValueError, ZoneInfoNotFoundError) as exc:
            QMessageBox.warning(self, "Invalid options", str(exc))
            return
        self._result_options = candidate
        self.accept()
