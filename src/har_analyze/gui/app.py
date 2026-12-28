"""Start the desktop window: ``har-analyze-gui [CAPTURE.har]``."""

from __future__ import annotations

import contextlib
import sys
from pathlib import Path
from typing import TYPE_CHECKING

if TYPE_CHECKING:
    from PySide6.QtWidgets import QApplication

    from .window import MainWindow

SELF_CHECK_OPTION = "--self-check"
SELF_CHECK_ARGUMENT_COUNT = 3
MISSING_GUI_TEXT = (
    "The desktop window needs the 'gui' extra: "
    'uv tool install "har-analyze[gui] @ git+https://github.com/axpmonkey/har-analyze"'
)


def run_self_check(app: QApplication, window: MainWindow, folder: Path, capture: Path) -> int:
    """Show ``capture``, then save a picture of every tab and the reports in ``folder``.

    ``har-analyze-gui --self-check FOLDER CAPTURE`` proves that an installed window starts,
    analyzes and draws. Returns the exit code; ``error.txt`` says what went wrong.
    """

    def save_and_quit() -> None:
        try:
            saved = True
            for index in range(window.tabs.count()):
                window.tabs.setCurrentIndex(index)
                app.processEvents()  # let the tab draw before its picture is taken
                name = window.tabs.tabText(index).lower().replace(" ", "-")
                saved = window.grab().save(str(folder / f"{name}.png")) and saved
            for suffix in ("json", "md", "html"):
                window.export_report(folder / f"report.{suffix}")
        except Exception as exc:
            fail(f"{type(exc).__name__}: {exc}")
            return
        app.exit(0 if saved else 1)

    def fail(text: str) -> None:
        with contextlib.suppress(OSError):
            (folder / "error.txt").write_text(text, encoding="utf-8")
        app.exit(1)

    window.analysis_shown.connect(save_and_quit)
    window.analysis_failed.connect(fail)
    window.open_capture(capture)
    return app.exec()


def main() -> None:
    """Open the window, and the capture named on the command line, if any."""
    try:
        from PySide6.QtWidgets import QApplication  # noqa: PLC0415 - optional extra

        from .window import MainWindow  # noqa: PLC0415 - optional extra
    except ModuleNotFoundError as exc:
        if (exc.name or "").partition(".")[0] not in {"PySide6", "pyqtgraph", "numpy"}:
            raise
        sys.exit(MISSING_GUI_TEXT)

    QApplication.setStyle("Fusion")  # the same base for our style sheet on every system
    app = QApplication(sys.argv)
    window = MainWindow()
    window.show()
    arguments = app.arguments()[1:]
    if arguments[:1] == [SELF_CHECK_OPTION]:
        if len(arguments) != SELF_CHECK_ARGUMENT_COUNT:
            sys.exit(f"Usage: har-analyze-gui {SELF_CHECK_OPTION} OUTPUT_FOLDER CAPTURE.har")
        sys.exit(run_self_check(app, window, Path(arguments[1]), Path(arguments[2])))
    if arguments:
        window.open_capture(Path(arguments[0]))
    sys.exit(app.exec())


if __name__ == "__main__":
    main()
