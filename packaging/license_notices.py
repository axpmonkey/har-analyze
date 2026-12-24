"""Collect the licenses of everything inside the packaged program into one text file.

    python packaging/license_notices.py OUTPUT_FILE

Run it with the Python environment the program was built from. It fails when a package has no
license text, so a new dependency cannot be shipped without one.
"""

from __future__ import annotations

import sys
from importlib.metadata import Distribution, distributions
from pathlib import Path

HERE = Path(__file__).parent
QT_PACKAGES = frozenset({"PySide6_Essentials", "shiboken6"})
LICENSE_NAMES = ("LICENSE", "LICENCE", "COPYING", "NOTICE")
RULE = "=" * 78
INTRODUCTION = """\
THIRD-PARTY LICENSES

This file covers the software of others that the packaged har-analyze program contains,
each under its own license.

Qt and Qt for Python (PySide6, shiboken6), version {qt_version}

  Copyright (C) The Qt Company Ltd. and other contributors.
  Used under the GNU Lesser General Public License version 3, whose text, with the GNU
  General Public License version 3 it refers to, is included below. They are not modified.

  Source code:  https://download.qt.io/official_releases/QtForPython/
                https://download.qt.io/official_releases/qt/
  Third-party code inside Qt:  https://doc.qt.io/qt-6/licenses-used-in-qt.html

  You may replace Qt with a version of your own: the complete source and build files of this
  program are at https://github.com/axpmonkey/har-analyze. Change the PySide6 and shiboken6
  versions in packaging/requirements-exe.txt, or install your own build of them, and run the
  PyInstaller command in .github/workflows/windows-exe.yml.
"""


def license_texts(package: Distribution) -> list[str]:
    """The license files the package installed."""
    paths = [
        Path(str(package.locate_file(file)))
        for file in package.files or []
        if file.name.upper().startswith(LICENSE_NAMES) and file.suffix not in {".py", ".pyc"}
    ]
    return [path.read_text(encoding="utf-8", errors="replace").strip() for path in paths]


def python_license() -> str:
    """Python's own license, wherever this installation keeps it."""
    version = f"python{sys.version_info.major}.{sys.version_info.minor}"
    base = Path(sys.base_prefix)
    for path in (base / "LICENSE.txt", base / "lib" / version / "LICENSE.txt"):
        if path.is_file():
            return path.read_text(encoding="utf-8").strip()
    raise FileNotFoundError(f"No Python license under {base}")


def main() -> int:
    """Write the license texts to the file named on the command line."""
    packages = sorted(distributions(), key=lambda package: package.name.lower())
    versions = {package.name: package.version for package in packages}
    parts = [
        INTRODUCTION.format(qt_version=versions["PySide6_Essentials"]).strip(),
        *(
            (HERE / "licenses" / name).read_text(encoding="utf-8").strip()
            for name in ("LGPL-3.0.txt", "GPL-3.0.txt")
        ),
        f"Python {sys.version.split()[0]}\n\n{python_license()}",
    ]
    missing: list[str] = []
    for package in packages:
        if package.name in QT_PACKAGES:
            continue
        texts = license_texts(package)
        if not texts:
            missing.append(package.name)
        parts.append("\n\n".join([f"{package.name} {package.version}", *texts]))
    if missing:
        print("No license text found for:", ", ".join(missing))
        return 1
    Path(sys.argv[1]).write_text(f"\n\n{RULE}\n".join(parts) + "\n", encoding="utf-8")
    print(f"Wrote the licenses of Python, Qt and {len(packages) - len(QT_PACKAGES)} packages")
    return 0


if __name__ == "__main__":
    sys.exit(main())
