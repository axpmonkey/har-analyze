"""Start script of the packaged desktop window (PyInstaller needs a script, not a module)."""

from __future__ import annotations

import os
import sys
from pathlib import Path

# A windowed Windows program has no standard streams, and libraries may still write to them
if sys.stdout is None:
    sys.stdout = Path(os.devnull).open("w", encoding="utf-8")  # noqa: SIM115  (open until exit)
if sys.stderr is None:
    sys.stderr = Path(os.devnull).open("w", encoding="utf-8")  # noqa: SIM115  (open until exit)

from har_analyze.gui.app import main

main()
