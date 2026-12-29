"""The look of the window: rounded cards, pill tabs and slim scroll bars, from one theme.

Everything is drawn by Qt style sheets and the two small widgets here, so there are no image
files to ship. The window works the same with or without it.
"""

from __future__ import annotations

from typing import override

from PySide6.QtCore import QPoint, QPointF, QRectF, QSize, Qt
from PySide6.QtGui import QColor, QPainter, QPaintEvent, QPen
from PySide6.QtWidgets import QCheckBox, QComboBox, QFrame, QSizePolicy, QVBoxLayout

from .theme import LIGHT, Theme

CARD_RADIUS = 12
CONTROL_RADIUS = 8
PALE_LIGHTNESS = 0.85  # a white knob would not show on a paler switch


def style_sheet(theme: Theme) -> str:
    """Return the style sheet of the whole window."""
    accent = theme.answered
    return f"""
QMainWindow, QStackedWidget, #analysis {{ background: {theme.window}; }}
QWidget {{ color: {theme.text}; }}
QToolTip {{ background: {theme.surface}; color: {theme.text}; border: 1px solid {theme.border};
  padding: 4px; }}

QToolBar {{ background: {theme.window}; border: none; padding: 10px 12px 4px 12px;
  spacing: 8px; }}
QToolBar::separator {{ background: {theme.border}; width: 1px; margin: 6px 4px; }}
QToolButton, QPushButton {{ background: {theme.surface}; border: 1px solid {theme.border};
  border-radius: {CONTROL_RADIUS}px; padding: 6px 14px; }}
QToolButton:hover, QPushButton:hover, QComboBox:hover {{ background: {theme.hover}; }}
QToolButton:pressed, QPushButton:pressed {{ background: {theme.border}; }}
QToolButton:focus, QPushButton:focus, QComboBox:focus, QLineEdit:focus, QDoubleSpinBox:focus {{
  border-color: {accent}; }}
QToolButton:disabled, QPushButton:disabled, QComboBox:disabled {{ color: {theme.muted_text};
  background: transparent; }}
#primary {{ background: {accent}; border-color: {accent}; color: #ffffff; font-weight: 600; }}
#primary:hover, #primary:pressed {{ background: {theme.accent_strong};
  border-color: {theme.accent_strong}; }}
#pill {{ border-radius: 12px; padding: 4px 12px; background: transparent;
  border: 1px solid {theme.border}; color: {theme.muted_text}; }}
#pill:hover {{ background: {theme.hover}; color: {theme.text}; }}
#pill:checked {{ background: {accent}; border-color: {accent}; color: #ffffff; font-weight: 600; }}

QComboBox, QLineEdit, QDoubleSpinBox {{ background: {theme.surface};
  border: 1px solid {theme.border};
  border-radius: {CONTROL_RADIUS}px; padding: 5px 12px; min-height: 18px;
  selection-background-color: {accent}; selection-color: #ffffff; }}
QComboBox {{ padding-right: 30px; }}
QComboBox::drop-down {{ border: none; width: 26px; }}
QComboBox::down-arrow {{ image: none; }}
QComboBox QAbstractItemView {{ background: {theme.surface}; border: 1px solid {theme.border};
  padding: 4px; outline: none; selection-background-color: {theme.hover};
  selection-color: {theme.text}; }}

QTabWidget::pane {{ border: none; top: 6px; }}
QTabWidget::tab-bar {{ left: 4px; }}
QTabBar {{ background: transparent; }}
QTabBar::tab {{ background: transparent; border: 1px solid transparent; color: {theme.muted_text};
  border-radius: 12px; padding: 6px 16px; margin: 2px 4px 2px 0; }}
QTabBar::tab:hover {{ background: {theme.hover}; color: {theme.text}; }}
QTabBar::tab:selected {{ background: {theme.surface}; border-color: {theme.border};
  color: {theme.text}; }}
QTabBar::tab:focus {{ border-color: {accent}; }}

#card, #dropArea {{ background: {theme.surface}; border: 1px solid {theme.border};
  border-radius: {CARD_RADIUS}px; }}
#dropArea {{ border: 2px dashed {theme.border}; border-radius: 20px; }}
#headline {{ font-size: 14px; }}
#welcome {{ font-size: 16px; color: {theme.muted_text}; }}
#hint {{ color: {theme.muted_text}; }}
#small {{ padding: 4px 10px; }}
#status {{ border-radius: 10px; padding: 4px 12px; font-weight: 600; }}
#status[status="ok"] {{ background: {theme.hover}; color: {theme.text}; }}
#status[status="warning"] {{ background: {theme.warning_soft}; color: {theme.warning}; }}
#status[status="critical"] {{ background: {theme.critical_soft}; color: {theme.critical}; }}

QScrollArea, QTextBrowser {{ background: transparent; border: none; }}
QTableView {{ background: {theme.surface}; alternate-background-color: {theme.stripe};
  border: 1px solid {theme.border}; border-radius: {CONTROL_RADIUS}px; outline: none;
  selection-background-color: {theme.selection}; selection-color: {theme.text}; }}
QTableView::item {{ padding: 4px 10px; border: none; }}
QHeaderView {{ background: transparent; border: none; }}
QHeaderView::section {{ background: {theme.surface}; color: {theme.muted_text}; border: none;
  border-bottom: 1px solid {theme.border}; padding: 7px 18px 7px 10px; font-weight: 600; }}
QHeaderView::section:first {{ border-top-left-radius: {CONTROL_RADIUS - 1}px; }}
QHeaderView::section:last {{ border-top-right-radius: {CONTROL_RADIUS - 1}px; }}
#waterfall::item {{ padding: 4px 6px; }}
#waterfall QHeaderView::section {{ padding: 7px 6px; }}
QAbstractScrollArea::corner {{ background: transparent; border: none; }}
QHeaderView::section:hover {{ color: {theme.text}; }}

QSplitter::handle {{ background: transparent; }}
QScrollBar {{ background: transparent; border: none; }}
QScrollBar:vertical {{ width: 12px; margin: 2px; }}
QScrollBar:horizontal {{ height: 12px; margin: 2px; }}
QScrollBar::handle {{ background: {theme.handle}; border-radius: 4px; }}
QScrollBar::handle:hover {{ background: {theme.muted_text}; }}
QScrollBar::handle:vertical {{ min-height: 32px; }}
QScrollBar::handle:horizontal {{ min-width: 32px; }}
QScrollBar::add-line, QScrollBar::sub-line {{ width: 0; height: 0; border: none; }}
QScrollBar::add-page, QScrollBar::sub-page {{ background: transparent; }}
"""


class Switch(QCheckBox):
    """A checkbox drawn as a sliding switch in a color of its own."""

    TRACK = QSize(30, 17)
    GAP = 9

    def __init__(self, text: str) -> None:
        """Create a switch, off, with ``text`` after it."""
        super().__init__(text)
        self._color = QColor(LIGHT.answered)
        self._theme = LIGHT
        self.setCursor(Qt.CursorShape.PointingHandCursor)
        self.setSizePolicy(QSizePolicy.Policy.Preferred, QSizePolicy.Policy.Fixed)

    def set_colors(self, color: str, theme: Theme) -> None:
        """Color when on, and the theme for everything else."""
        self._color, self._theme = QColor(color), theme
        self.update()

    @override
    def sizeHint(self) -> QSize:
        metrics = self.fontMetrics()
        width = self.TRACK.width() + self.GAP + metrics.horizontalAdvance(self.text()) + 6
        return QSize(width, max(metrics.height(), self.TRACK.height()) + 9)

    @override
    def minimumSizeHint(self) -> QSize:
        return QSize(self.TRACK.width() + self.GAP + 40, self.sizeHint().height())

    @override
    def hitButton(self, pos: QPoint, /) -> bool:
        return self.rect().contains(pos)

    @override
    def paintEvent(self, event: QPaintEvent, /) -> None:
        painter = QPainter(self)
        painter.setRenderHint(QPainter.RenderHint.Antialiasing)
        theme, on = self._theme, self.isChecked() and self.isEnabled()
        width, height = float(self.TRACK.width()), float(self.TRACK.height())
        track = QRectF(2, (self.height() - height) / 2, width, height)
        if self.hasFocus():
            painter.setPen(QPen(QColor(theme.muted_text), 1))
            painter.setBrush(Qt.BrushStyle.NoBrush)
            painter.drawRoundedRect(track.adjusted(-1.5, -1.5, 1.5, 1.5), 10, 10)
        painter.setPen(Qt.PenStyle.NoPen)
        painter.setBrush(self._color if on else QColor(theme.border))
        painter.drawRoundedRect(track, height / 2, height / 2)
        radius = height / 2 - 2.5
        knob_x = track.right() - height / 2 if on else track.left() + height / 2
        on_knob = theme.surface if self._color.lightnessF() > PALE_LIGHTNESS else "#ffffff"
        knob = QColor(on_knob) if on else self._color
        if not self.isEnabled():
            knob = QColor(theme.surface)
        painter.setBrush(knob)
        painter.drawEllipse(QPointF(knob_x, track.center().y()), radius, radius)
        left = track.right() + self.GAP
        room = self.width() - left
        painter.setPen(QColor(theme.text if self.isEnabled() else theme.muted_text))
        text = self.fontMetrics().elidedText(
            self.text(), Qt.TextElideMode.ElideRight, max(0, int(room))
        )
        middle = int(Qt.AlignmentFlag.AlignLeft | Qt.AlignmentFlag.AlignVCenter)
        painter.drawText(QRectF(left, 0, room, self.height()), middle, text)
        painter.end()


class ChoiceBox(QComboBox):
    """A drop-down list with a chevron (style sheets can only show an arrow from a file)."""

    @override
    def paintEvent(self, e: QPaintEvent, /) -> None:
        super().paintEvent(e)
        painter = QPainter(self)
        painter.setRenderHint(QPainter.RenderHint.Antialiasing)
        painter.setPen(
            QPen(
                self.palette().color(self.foregroundRole()),
                1.6,
                Qt.PenStyle.SolidLine,
                Qt.PenCapStyle.RoundCap,
                Qt.PenJoinStyle.RoundJoin,
            )
        )
        x, y = self.width() - 17.0, self.height() / 2
        painter.drawPolyline([QPointF(x - 4, y - 2), QPointF(x, y + 2), QPointF(x + 4, y - 2)])
        painter.end()


def card(*, margin: int = 10) -> tuple[QFrame, QVBoxLayout]:
    """Create a rounded panel and its layout."""
    frame = QFrame()
    frame.setObjectName("card")
    layout = QVBoxLayout(frame)
    layout.setContentsMargins(margin, margin, margin, margin)
    return frame, layout
