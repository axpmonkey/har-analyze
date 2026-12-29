"""Colors for the light and dark appearance, shared with gc-analyze's window."""

from __future__ import annotations

from dataclasses import dataclass

from ..presentation import Tone
from ..records import Phase


@dataclass(frozen=True, slots=True)
class Theme:
    """Colors for one appearance. Red is used for failures only."""

    surface: str
    text: str
    muted_text: str
    grid: str
    answered: str
    failed: str
    informational: str
    window: str  # behind the cards
    border: str
    hover: str
    stripe: str
    selection: str
    handle: str
    accent_strong: str
    warning: str
    warning_soft: str
    critical: str
    critical_soft: str
    phases: dict[Phase, str]

    def phase_color(self, phase_name: str) -> str:
        """Color for a phase display name (from ``Phase`` or ``PhaseShare``)."""
        mapping = {
            "Queued": self.phases[Phase.QUEUED],
            "DNS": self.phases[Phase.DNS],
            "TCP connect": self.phases[Phase.TCP],
            "Connect (excl. TLS)": self.phases[Phase.TCP],
            "Connect excl. TLS": self.phases[Phase.TCP],
            "TLS": self.phases[Phase.TLS],
            "Send": self.phases[Phase.SEND],
            "Wait (TTFB)": self.phases[Phase.WAIT],
            "Receive": self.phases[Phase.RECEIVE],
        }
        return mapping.get(phase_name, self.answered)

    def tone_color(self, tone: Tone) -> str | None:
        """Text color for a semantic ``Tone``, or None for normal text."""
        if tone == "critical":
            return self.critical
        if tone == "warning":
            return self.warning
        if tone == "muted":
            return self.muted_text
        return None


# Neighbouring phase colors were checked for color-blind separation in both appearances.
# The two greys are phases in which only the browser is working.
LIGHT = Theme(
    surface="#ffffff",
    text="#191919",
    muted_text="#666666",
    grid="#dddddd",
    answered="#257de0",
    failed="#ec4647",
    informational="#8a8a8a",
    window="#f4f5f7",
    border="#e1e4e9",
    hover="#ebeef2",
    stripe="#f8f9fb",
    selection="#dbe9fb",
    handle="#c4c9d1",
    accent_strong="#1b66bb",
    warning="#8a5a00",
    warning_soft="#fdf0d5",
    critical="#b3261e",
    critical_soft="#fbe4e2",
    phases={
        Phase.QUEUED: "#c4c4c4",
        Phase.DNS: "#f2a600",
        Phase.TCP: "#ee7fac",
        Phase.TLS: "#008a17",
        Phase.SEND: "#707070",
        Phase.WAIT: "#257de0",
        Phase.RECEIVE: "#00b894",
    },
)
DARK = Theme(
    surface="#191919",
    text="#efefef",
    muted_text="#9c9c9c",
    grid="#3a3a3a",
    answered="#338ced",
    failed="#eb6263",
    informational="#8a8a8a",
    window="#0f1012",
    border="#303237",
    hover="#26282c",
    stripe="#1d1e20",
    selection="#23405f",
    handle="#45484f",
    accent_strong="#2673c7",
    warning="#f0b429",
    warning_soft="#3a2e10",
    critical="#ff8a80",
    critical_soft="#421c1a",
    phases={
        Phase.QUEUED: "#5a5a5a",
        Phase.DNS: "#d28e05",
        Phase.TCP: "#e24d8b",
        Phase.TLS: "#0aac23",
        Phase.SEND: "#a8a8a8",
        Phase.WAIT: "#338ced",
        Phase.RECEIVE: "#00a888",
    },
)
