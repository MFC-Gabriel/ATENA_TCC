# ui/widgets.py - Componentes reutilizáveis (SVG render com cor)

import os
import sys

from PySide6.QtCore import Qt, QSize, QByteArray
from PySide6.QtGui import QPixmap, QPainter, QIcon
from PySide6.QtSvg import QSvgRenderer
from PySide6.QtWidgets import (
    QFrame, QLabel, QPushButton, QVBoxLayout, QHBoxLayout, QWidget,
)


# ──────────────────────────────────────────────
# RESOLUÇÃO DE CAMINHO
# ──────────────────────────────────────────────

def resource_path(*parts: str) -> str:
    """Resolve caminho de asset — funciona em dev e em .exe."""
    base = getattr(sys, "_MEIPASS", os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
    return os.path.join(base, *parts)


def icon_path(name: str) -> str:
    return resource_path("assets", "icons", f"{name}.svg")


# ──────────────────────────────────────────────
# RENDER SVG COM COR
# ──────────────────────────────────────────────

def svg_pixmap(name: str, size: int, color: str = "#10b981") -> QPixmap:
    """
    Renderiza um SVG do Lucide com cor sólida.

    Lucide usa stroke="currentColor". Substituímos essa string pela cor
    desejada antes de renderizar — QSvgRenderer entende cor hex direta.
    """
    path = icon_path(name)

    if not os.path.exists(path):
        # Retorna pixmap vazio para não quebrar a UI
        empty = QPixmap(size, size)
        empty.fill(Qt.transparent)
        print(f"[ícone faltando] {path}")
        return empty

    with open(path, "r", encoding="utf-8") as f:
        svg_data = f.read()

    # Substitui currentColor pela cor desejada
    svg_data = svg_data.replace("currentColor", color)

    renderer = QSvgRenderer(QByteArray(svg_data.encode("utf-8")))
    pixmap = QPixmap(size, size)
    pixmap.fill(Qt.transparent)

    painter = QPainter(pixmap)
    painter.setRenderHint(QPainter.Antialiasing, True)
    painter.setRenderHint(QPainter.SmoothPixmapTransform, True)
    renderer.render(painter)
    painter.end()

    return pixmap


def svg_icon(name: str, size: int, color: str = "#10b981") -> QIcon:
    """QIcon com SVG colorido (para uso em QPushButton)."""
    return QIcon(svg_pixmap(name, size, color))


# ──────────────────────────────────────────────
# BUILDERS
# ──────────────────────────────────────────────

def make_card(parent: QWidget = None, elevated: bool = False) -> QFrame:
    card = QFrame(parent)
    card.setObjectName("cardElevated" if elevated else "card")
    return card


def make_title(text: str, kind: str = "title") -> QLabel:
    """kind: 'titleXL', 'title', 'subtitle', 'textBody', 'textMuted', 'accent'."""
    lbl = QLabel(text)
    lbl.setObjectName(kind)
    return lbl


def make_icon_label(icon_name: str, size: int = 24,
                    color: str = "#10b981") -> QLabel:
    """QLabel exibindo um SVG colorido."""
    lbl = QLabel()
    lbl.setPixmap(svg_pixmap(icon_name, size, color))
    lbl.setFixedSize(size, size)
    lbl.setStyleSheet("background: transparent;")
    return lbl


def make_icon_button(icon_name: str, text: str, kind: str = "btnPrimary",
                     icon_size: int = 18, icon_color: str = "#ffffff",
                     parent: QWidget = None) -> QPushButton:
    """Botão com ícone SVG + texto."""
    btn = QPushButton(text, parent)
    btn.setObjectName(kind)
    btn.setIcon(svg_icon(icon_name, icon_size, icon_color))
    btn.setIconSize(QSize(icon_size, icon_size))
    btn.setCursor(Qt.PointingHandCursor)
    return btn


def make_divider() -> QFrame:
    div = QFrame()
    div.setObjectName("divider")
    div.setFixedHeight(1)
    return div


def make_vbox(widget: QWidget, spacing: int = 12,
              margins: tuple = (0, 0, 0, 0)) -> QVBoxLayout:
    layout = QVBoxLayout(widget)
    layout.setSpacing(spacing)
    layout.setContentsMargins(*margins)
    return layout


def make_hbox(widget: QWidget, spacing: int = 12,
              margins: tuple = (0, 0, 0, 0)) -> QHBoxLayout:
    layout = QHBoxLayout(widget)
    layout.setSpacing(spacing)
    layout.setContentsMargins(*margins)
    return layout

from PySide6.QtCore import Signal as _Signal
class SelectableCard(QFrame):
    """Card clicável com estilo compartilhado e seleção explícita."""
    clicked = _Signal()

    def __init__(self, hover_color: str = "#3d4560", parent=None):
        super().__init__(parent)
        self.setObjectName("card")
        self.setCursor(Qt.PointingHandCursor)
        self.setAttribute(Qt.WA_Hover, True)
        self._hover_color = hover_color
        self._selected = False

    # ──────────────────────────────────────────────
    # ESTILOS
    # ──────────────────────────────────────────────

    def _style_normal(self) -> str:
        return (
            "QFrame#card {"
            "  background-color: #131824;"
            "  border: 1px solid #232a3a;"
            "  border-radius: 12px;"
            "}"
        )

    def _style_hover(self) -> str:
        return (
            "QFrame#card {"
            "  background-color: #161c2a;"
            f"  border: 1px solid {self._hover_color};"
            "  border-radius: 12px;"
            "}"
        )

    def _style_selected(self) -> str:
        return (
            "QFrame#card {"
            "  background-color: #131824;"
            "  border: 2px solid #e8ecf3;"
            "  border-radius: 12px;"
            "}"
        )

    def _aplicar(self, qss: str):
        self.setStyleSheet(qss)
        self.style().unpolish(self)
        self.style().polish(self)
        self.update()

    # ──────────────────────────────────────────────
    # EVENTOS
    # ──────────────────────────────────────────────

    def enterEvent(self, event):
        if not self._selected:
            self._aplicar(self._style_hover())
        super().enterEvent(event)

    def leaveEvent(self, event):
        if not self._selected:
            self._aplicar(self._style_normal())
        super().leaveEvent(event)

    def mousePressEvent(self, event):
        if event.button() == Qt.LeftButton:
            self.clicked.emit()
        super().mousePressEvent(event)

    # ──────────────────────────────────────────────
    # API PÚBLICA
    # ──────────────────────────────────────────────

    def set_selected(self, selected: bool):
        self._selected = selected
        self._aplicar(self._style_selected() if selected else self._style_normal())