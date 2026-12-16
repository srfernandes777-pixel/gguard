"""Tema neon do GGUARD: cores, ícones vetoriais e peças desenhadas à mão.

Tudo é desenhado com QPainter (sem imagens externas), então fica nítido em
qualquer escala de tela e não depende de fontes de ícones instaladas.
"""

from __future__ import annotations

import math

from PySide6.QtCore import QPointF, QRectF, QSize, Qt
from PySide6.QtGui import (
    QBrush,
    QColor,
    QFont,
    QIcon,
    QLinearGradient,
    QPainter,
    QPainterPath,
    QPen,
    QPixmap,
    QRadialGradient,
)
from PySide6.QtWidgets import (
    QFrame,
    QGraphicsDropShadowEffect,
    QLabel,
    QListWidget,
    QWidget,
)

NEON = "#2ff59a"
NEON_SOFT = "#20c97c"
NEON_DIM = "#1a7a52"
NEON_TEXT = "#d9fbe9"
INK = "#06140f"
CARD_FILL = "rgba(6, 26, 20, 225)"
DANGER = "#ff4d6d"
MAGENTA = "#ff4fa3"


# ---------------------------------------------------------------- ícones
def _stroke(painter: QPainter, color: QColor, width: float) -> None:
    pen = QPen(color, width)
    pen.setCapStyle(Qt.PenCapStyle.RoundCap)
    pen.setJoinStyle(Qt.PenJoinStyle.RoundJoin)
    painter.setPen(pen)
    painter.setBrush(Qt.BrushStyle.NoBrush)


def _shield_path(left: float, top: float, width: float, height: float) -> QPainterPath:
    path = QPainterPath()
    cx = left + width / 2
    path.moveTo(cx, top)
    path.cubicTo(cx + width * 0.22, top + height * 0.08, left + width, top + height * 0.1,
                 left + width, top + height * 0.16)
    path.lineTo(left + width, top + height * 0.48)
    path.cubicTo(left + width, top + height * 0.76, cx + width * 0.18, top + height * 0.9,
                 cx, top + height)
    path.cubicTo(cx - width * 0.18, top + height * 0.9, left, top + height * 0.76,
                 left, top + height * 0.48)
    path.lineTo(left, top + height * 0.16)
    path.cubicTo(left, top + height * 0.1, cx - width * 0.22, top + height * 0.08, cx, top)
    path.closeSubpath()
    return path


def _draw_icon(painter: QPainter, name: str, color: QColor) -> None:
    """Desenha o ícone ``name`` numa grade de 24×24."""
    fill = QColor(color)
    fill.setAlphaF(0.22)
    _stroke(painter, color, 2.0)
    if name == "folder":
        path = QPainterPath()
        path.moveTo(3, 7)
        path.lineTo(3, 18.5)
        path.quadTo(3, 20, 4.5, 20)
        path.lineTo(19.5, 20)
        path.quadTo(21, 20, 21, 18.5)
        path.lineTo(21, 9.5)
        path.quadTo(21, 8, 19.5, 8)
        path.lineTo(11.5, 8)
        path.lineTo(9.5, 5)
        path.lineTo(4.5, 5)
        path.quadTo(3, 5, 3, 7)
        painter.setBrush(fill)
        painter.drawPath(path)
        painter.drawLine(QPointF(3, 11), QPointF(21, 11))
    elif name == "file":
        path = QPainterPath()
        path.moveTo(6, 3)
        path.lineTo(14, 3)
        path.lineTo(19, 8)
        path.lineTo(19, 21)
        path.lineTo(6, 21)
        path.closeSubpath()
        painter.setBrush(fill)
        painter.drawPath(path)
        painter.drawPolyline([QPointF(14, 3), QPointF(14, 8), QPointF(19, 8)])
        for y in (12, 15, 18):
            painter.drawLine(QPointF(9, y), QPointF(16, y))
    elif name == "play":
        path = QPainterPath()
        path.moveTo(7, 4)
        path.lineTo(20, 12)
        path.lineTo(7, 20)
        path.closeSubpath()
        painter.setBrush(color)
        painter.drawPath(path)
    elif name == "gear":
        center = QPointF(12, 12)
        teeth = QPainterPath()
        for index in range(16):
            angle = index * math.pi / 8
            radius = 10 if index % 2 == 0 else 7.6
            point = QPointF(12 + radius * math.cos(angle), 12 + radius * math.sin(angle))
            if index == 0:
                teeth.moveTo(point)
            else:
                teeth.lineTo(point)
        teeth.closeSubpath()
        painter.setBrush(color)
        painter.drawPath(teeth)
        painter.setBrush(QColor(INK))
        painter.drawEllipse(center, 3.2, 3.2)
    elif name == "bolt":
        path = QPainterPath()
        path.moveTo(13.5, 2)
        path.lineTo(5, 13.5)
        path.lineTo(11.5, 13.5)
        path.lineTo(10, 22)
        path.lineTo(19, 10)
        path.lineTo(12.5, 10)
        path.closeSubpath()
        painter.setBrush(color)
        painter.drawPath(path)
    elif name in ("shield", "shield_check", "shield_power"):
        painter.setBrush(fill)
        painter.drawPath(_shield_path(4, 2.5, 16, 19))
        if name == "shield_check":
            painter.drawPolyline([QPointF(8.3, 12), QPointF(11, 14.8), QPointF(16, 9.2)])
        elif name == "shield_power":
            painter.drawArc(QRectF(8.5, 8, 7, 7), 120 * 16, 300 * 16)
            painter.drawLine(QPointF(12, 6.8), QPointF(12, 11))
    elif name == "search":
        painter.drawEllipse(QPointF(10, 10), 6, 6)
        painter.drawLine(QPointF(14.5, 14.5), QPointF(20.5, 20.5))
    elif name == "report":
        _draw_icon(painter, "file", color)
    elif name == "save":
        path = QPainterPath()
        path.moveTo(4, 4)
        path.lineTo(17, 4)
        path.lineTo(20, 7)
        path.lineTo(20, 20)
        path.lineTo(4, 20)
        path.closeSubpath()
        painter.setBrush(fill)
        painter.drawPath(path)
        painter.drawRect(QRectF(8, 4, 7, 5))
        painter.drawRect(QRectF(7.5, 13, 9, 7))
    elif name == "biohazard":
        for index in range(3):
            angle = math.radians(-90 + index * 120)
            painter.drawEllipse(
                QPointF(12 + 5.2 * math.cos(angle), 12 + 5.2 * math.sin(angle)), 4.6, 4.6
            )
        painter.setBrush(color)
        painter.drawEllipse(QPointF(12, 12), 1.9, 1.9)
    elif name == "cube":
        top = QPainterPath()
        top.moveTo(12, 3)
        top.lineTo(20, 7.5)
        top.lineTo(12, 12)
        top.lineTo(4, 7.5)
        top.closeSubpath()
        painter.setBrush(color)
        painter.drawPath(top)
        painter.setBrush(fill)
        side = QPainterPath()
        side.moveTo(4, 7.5)
        side.lineTo(4, 16.5)
        side.lineTo(12, 21)
        side.lineTo(20, 16.5)
        side.lineTo(20, 7.5)
        painter.drawPath(side)
        painter.drawLine(QPointF(12, 12), QPointF(12, 21))
    elif name == "info":
        painter.drawEllipse(QPointF(12, 12), 9, 9)
        painter.drawLine(QPointF(12, 11), QPointF(12, 16.5))
        painter.setBrush(color)
        painter.setPen(Qt.PenStyle.NoPen)
        painter.drawEllipse(QPointF(12, 7.6), 1.3, 1.3)
    elif name == "check_circle":
        painter.setPen(Qt.PenStyle.NoPen)
        painter.setBrush(color)
        painter.drawEllipse(QPointF(12, 12), 10, 10)
        _stroke(painter, QColor(INK), 2.4)
        painter.drawPolyline([QPointF(7.5, 12.2), QPointF(10.6, 15.2), QPointF(16.5, 9)])
    elif name == "x":
        _stroke(painter, color, 2.6)
        painter.drawLine(QPointF(6, 6), QPointF(18, 18))
        painter.drawLine(QPointF(18, 6), QPointF(6, 18))
    elif name == "radio_on":
        painter.drawEllipse(QPointF(12, 12), 8, 8)
        painter.setBrush(color)
        painter.setPen(Qt.PenStyle.NoPen)
        painter.drawEllipse(QPointF(12, 12), 4.2, 4.2)
    elif name == "radio_off":
        painter.drawEllipse(QPointF(12, 12), 8, 8)


def icon_pixmap(name: str, color: str = NEON, size: int = 18) -> QPixmap:
    ratio = 2.0  # nítido também em telas com escala 150–200%
    pixmap = QPixmap(int(size * ratio), int(size * ratio))
    pixmap.fill(Qt.GlobalColor.transparent)
    painter = QPainter(pixmap)
    painter.setRenderHint(QPainter.RenderHint.Antialiasing)
    painter.scale(size * ratio / 24.0, size * ratio / 24.0)
    _draw_icon(painter, name, QColor(color))
    painter.end()
    pixmap.setDevicePixelRatio(ratio)
    return pixmap


def make_icon(name: str, color: str = NEON, disabled: str = "#3c5a4c") -> QIcon:
    icon = QIcon()
    icon.addPixmap(icon_pixmap(name, color, 18), QIcon.Mode.Normal)
    icon.addPixmap(icon_pixmap(name, disabled, 18), QIcon.Mode.Disabled)
    return icon


def icon_label(name: str, color: str = NEON, size: int = 18) -> QLabel:
    label = QLabel()
    label.setPixmap(icon_pixmap(name, color, size))
    label.setFixedSize(size, size)
    label.setAccessibleName("")
    label.setAttribute(Qt.WidgetAttribute.WA_TransparentForMouseEvents)
    return label


def glow(widget: QWidget, color: str = NEON, radius: float = 18, alpha: float = 0.55) -> None:
    effect = QGraphicsDropShadowEffect(widget)
    shade = QColor(color)
    shade.setAlphaF(alpha)
    effect.setColor(shade)
    effect.setBlurRadius(radius)
    effect.setOffset(0, 0)
    widget.setGraphicsEffect(effect)


# ---------------------------------------------------------------- peças
class NeonCard(QFrame):
    """Cartão escuro com borda neon; ``accent`` desenha o “///” do canto."""

    def __init__(self, accent: bool = False, parent: QWidget | None = None) -> None:
        super().__init__(parent)
        self.setObjectName("glassCard")
        self._accent = accent

    def paintEvent(self, event: object) -> None:
        super().paintEvent(event)  # type: ignore[arg-type]
        if not self._accent:
            return
        painter = QPainter(self)
        painter.setRenderHint(QPainter.RenderHint.Antialiasing)
        painter.setPen(Qt.PenStyle.NoPen)
        right = self.width() - 18
        for index in range(4):
            color = QColor(NEON)
            color.setAlphaF(0.85 - index * 0.18)
            painter.setBrush(color)
            x = right - index * 11
            path = QPainterPath()
            path.moveTo(x, 10)
            path.lineTo(x + 6, 10)
            path.lineTo(x - 1, 22)
            path.lineTo(x - 7, 22)
            path.closeSubpath()
            painter.drawPath(path)


class GradientTitle(QWidget):
    """“GGUARD” grande, com degradê branco → menta e brilho."""

    def __init__(self, text: str, parent: QWidget | None = None) -> None:
        super().__init__(parent)
        self._text = text
        self.setAccessibleName(text)
        font = QFont("Segoe UI", 1)
        font.setPixelSize(42)
        font.setWeight(QFont.Weight.Black)
        font.setLetterSpacing(QFont.SpacingType.AbsoluteSpacing, 1.5)
        self.setFont(font)
        self.setFixedHeight(50)

    def text(self) -> str:
        return self._text

    def sizeHint(self) -> QSize:
        return QSize(self.fontMetrics().horizontalAdvance(self._text) + 8, 50)

    def paintEvent(self, event: object) -> None:
        del event
        painter = QPainter(self)
        painter.setRenderHint(QPainter.RenderHint.Antialiasing)
        painter.setRenderHint(QPainter.RenderHint.TextAntialiasing)
        path = QPainterPath()
        baseline = self.fontMetrics().ascent() + 2
        path.addText(QPointF(2, baseline), self.font(), self._text)
        halo = QColor(NEON)
        for width, alpha in ((7, 0.10), (4, 0.18)):
            halo.setAlphaF(alpha)
            painter.strokePath(path, QPen(halo, width))
        gradient = QLinearGradient(0, 4, 0, 48)
        gradient.setColorAt(0.0, QColor("#ffffff"))
        gradient.setColorAt(0.55, QColor("#dff9ee"))
        gradient.setColorAt(1.0, QColor("#7fe8c0"))
        painter.fillPath(path, QBrush(gradient))
        painter.strokePath(path, QPen(QColor(255, 255, 255, 60), 0.8))


class ResultsList(QListWidget):
    """Lista de resultados com aviso “Pronto para iniciar…” quando vazia."""

    PLACEHOLDER = "Pronto para iniciar uma verificação…"

    def paintEvent(self, event: object) -> None:
        super().paintEvent(event)  # type: ignore[arg-type]
        if self.count():
            return
        painter = QPainter(self.viewport())
        painter.setRenderHint(QPainter.RenderHint.Antialiasing)
        painter.drawPixmap(14, 14, icon_pixmap("file", NEON_SOFT, 20))
        font = QFont(self.font())
        font.setItalic(True)
        font.setPixelSize(14)
        painter.setFont(font)
        painter.setPen(QColor(NEON))
        painter.drawText(QPointF(46, 30), self.PLACEHOLDER)


def paint_neon_background(widget: QWidget, heartbeat_y: float | None) -> None:
    """Fundo da janela: degradê, traços de circuito, bordas e “batimento”."""
    painter = QPainter(widget)
    painter.setRenderHint(QPainter.RenderHint.Antialiasing)
    width, height = widget.width(), widget.height()

    background = QLinearGradient(0, 0, width, height)
    background.setColorAt(0.0, QColor("#04120d"))
    background.setColorAt(0.5, QColor("#061a13"))
    background.setColorAt(1.0, QColor("#03100b"))
    painter.fillRect(widget.rect(), background)

    aura = QRadialGradient(QPointF(width * 0.82, 70), 230)
    aura.setColorAt(0.0, QColor(47, 245, 154, 46))
    aura.setColorAt(1.0, QColor(47, 245, 154, 0))
    painter.fillRect(widget.rect(), aura)

    # Traços de circuito no canto superior direito
    trace = QColor(NEON)
    for index in range(7):
        trace.setAlphaF(0.10 + 0.05 * (index % 3))
        painter.setPen(QPen(trace, 1.1))
        y = 22 + index * 13
        x0 = width * 0.55 + index * 14
        points = [
            QPointF(x0, y),
            QPointF(x0 + 46, y),
            QPointF(x0 + 60, y + 12),
            QPointF(width - 10, y + 12),
        ]
        painter.drawPolyline(points)
        painter.setBrush(trace)
        painter.drawEllipse(points[0], 1.8, 1.8)
        painter.setBrush(Qt.BrushStyle.NoBrush)

    # Moldura neon
    frame = QColor(NEON)
    frame.setAlphaF(0.35)
    painter.setPen(QPen(frame, 1.2))
    painter.drawRoundedRect(QRectF(1.5, 1.5, width - 3, height - 3), 10, 10)

    # Linha de batimento acima do aviso final
    if heartbeat_y is not None:
        line = QColor(NEON)
        center = width / 2
        for pen_width, alpha in ((5, 0.12), (1.6, 0.85)):
            line.setAlphaF(alpha)
            painter.setPen(QPen(line, pen_width))
            path = QPainterPath()
            path.moveTo(12, heartbeat_y)
            path.lineTo(center - 30, heartbeat_y)
            path.lineTo(center - 20, heartbeat_y - 3)
            path.lineTo(center - 11, heartbeat_y + 6)
            path.lineTo(center - 2, heartbeat_y - 11)
            path.lineTo(center + 7, heartbeat_y + 9)
            path.lineTo(center + 15, heartbeat_y)
            path.lineTo(width - 12, heartbeat_y)
            painter.drawPath(path)
    painter.end()
