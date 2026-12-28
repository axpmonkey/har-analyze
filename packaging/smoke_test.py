"""Run a packaged har-analyze-gui on a made-up capture and check the figures it reports.

    python packaging/smoke_test.py PROGRAM OUTPUT_FOLDER

The capture is generated here, so every expected figure is known. No real one is involved.
"""

from __future__ import annotations

import json
import subprocess
import sys
from datetime import UTC, datetime, timedelta
from pathlib import Path
from typing import cast

REQUEST_COUNT = 200
FAILED_EVERY = 20
RESPONSE_BYTES = 1200
MILLISECONDS_BETWEEN_REQUESTS = 50
TIME_LIMIT_SECONDS = 180
TOLERANCE = 1e-6  # floating point only
SECRET = "smoke-test-secret"
PICTURES = ("summary.png", "waterfall.png", "graphs.png", "compare.png", "full-report.png")


def total_milliseconds(index: int) -> int:
    """100, 101, ... 109 ms, repeating; the last request takes 900 ms."""
    return 900 if index == REQUEST_COUNT - 1 else 100 + index % 10


def made_up_request(index: int) -> dict[str, object]:
    """One HTTPS request; every 20th is answered with a 500."""
    started = datetime(2026, 1, 1, tzinfo=UTC) + timedelta(
        milliseconds=index * MILLISECONDS_BETWEEN_REQUESTS
    )
    total = total_milliseconds(index)
    return {
        "startedDateTime": started.isoformat(timespec="milliseconds"),
        "time": total,
        "request": {
            "method": "GET",
            "url": f"https://app.example.test/api/items?token={SECRET}",
            "httpVersion": "HTTP/2",
            "headers": [],
            "headersSize": -1,
            "bodySize": 0,
        },
        "response": {
            "status": 500 if index % FAILED_EVERY == 0 else 200,
            "statusText": "",
            "httpVersion": "HTTP/2",
            "headers": [],
            "content": {"size": 4000, "mimeType": "application/json"},
            "redirectURL": "",
            "headersSize": -1,
            "bodySize": -1,
            "_transferSize": RESPONSE_BYTES,
        },
        "cache": {},
        # connect includes the 10 ms of TLS, as HAR 1.2 specifies
        "timings": {
            "blocked": 1,
            "dns": 4,
            "connect": 15,
            "ssl": 10,
            "send": 0,
            "wait": total - 30,
            "receive": 10,
        },
    }


def made_up_capture() -> str:
    """A HAR file with every request."""
    log = {
        "version": "1.2",
        "creator": {"name": "smoke test", "version": "1"},
        "entries": [made_up_request(index) for index in range(REQUEST_COUNT)],
    }
    return json.dumps({"log": log})


def differences(report: dict[str, object]) -> list[str]:
    """Reported figures that are not the ones the made-up capture contains."""
    totals = [total_milliseconds(index) for index in range(REQUEST_COUNT)]
    codes = cast("dict[str, object]", report["status_codes"])
    failed = REQUEST_COUNT // FAILED_EVERY

    def phase(name: str) -> object:
        return cast("dict[str, object]", report[f"{name}_timings"])["total_duration_ms"]

    expected_and_reported: dict[str, tuple[float, object]] = {
        "requests": (REQUEST_COUNT, report["total_requests"]),
        "failed requests": (failed, codes.get("500")),
        "bytes": (REQUEST_COUNT * RESPONSE_BYTES, report["total_bytes_transferred"]),
        "total duration": (sum(totals), report["total_duration_ms"]),
        "TCP connect without TLS": (REQUEST_COUNT * 5, phase("connect")),
        "TLS": (REQUEST_COUNT * 10, phase("ssl")),
        "wait": (sum(totals) - REQUEST_COUNT * 30, phase("ttfb")),
    }
    return [
        f"{name}: expected {expected}, reported {reported}"
        for name, (expected, reported) in expected_and_reported.items()
        if not isinstance(reported, int | float) or abs(reported - expected) > TOLERANCE
    ]


def _check_exports(folder: Path) -> str | None:
    for name in ("report.json", "report.md", "report.html"):
        text = (folder / name).read_text(encoding="utf-8")
        if not text.strip():
            return f"{name} is empty"
        if SECRET in text:
            return f"{name} shows a query string that should be hidden"
        if "app.example.test" not in text:
            return f"{name} is missing expected report content"
    if "&lt;redacted&gt;" not in (folder / "report.html").read_text(encoding="utf-8"):
        return "report.html dropped <redacted> tokens (MarkdownNoHTML missing?)"
    return None


def main() -> int:
    """Run the program on the capture; 0 when its files and figures are right."""
    program, folder = Path(sys.argv[1]).resolve(), Path(sys.argv[2]).resolve()
    folder.mkdir(parents=True, exist_ok=True)
    capture = folder / "made up.har"  # the space is deliberate
    capture.write_text(made_up_capture(), encoding="utf-8")
    finished = subprocess.run(
        [program, "--self-check", folder, capture], check=False, timeout=TIME_LIMIT_SECONDS
    )
    error = folder / "error.txt"
    if finished.returncode != 0:
        details = error.read_text(encoding="utf-8") if error.exists() else "no error text"
        print(f"The program ended with exit code {finished.returncode}: {details}")
        return 1
    if empty := [name for name in PICTURES if (folder / name).stat().st_size == 0]:
        print("Empty pictures:", ", ".join(empty))
        return 1
    if export_error := _check_exports(folder):
        print(export_error)
        return 1
    document = json.loads((folder / "report.json").read_text(encoding="utf-8"))
    if wrong := differences(document["report"]):
        print("Wrong figures:", *wrong, sep="\n  ")
        return 1
    print(f"OK: har-analyze {document['tool_version']} started, drew and reported correctly")
    return 0


if __name__ == "__main__":
    sys.exit(main())
