"""Colors for the light and dark appearance."""

from __future__ import annotations

from dataclasses import dataclass

from .rows import Phase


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
    phases: dict[Phase, str]


# Neighbouring phase colors were checked for color-blind separation in both appearances.
# The two greys are phases in which only the browser is working.
LIGHT = Theme(
    surface="#ffffff",
    text="#191919",
    muted_text="#666666",
    grid="#dddddd",
    answered="#257de0",
    failed="#d92f30",
    informational="#8a8a8a",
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
