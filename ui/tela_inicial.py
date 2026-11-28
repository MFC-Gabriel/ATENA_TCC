# ui/tela_inicial.py - Tela 1: boas-vindas (hero section)

from PySide6.QtCore import Qt, Signal
from PySide6.QtWidgets import (
    QWidget, QVBoxLayout, QHBoxLayout, QLabel, QFrame,
)

from ui.widgets import (
    make_card, make_title, make_icon_label, make_icon_button,
    make_vbox, make_hbox, svg_pixmap,
)


class TelaInicial(QWidget):
    """Tela de boas-vindas com apresentação do scanner."""

    solicitou_iniciar = Signal()
    solicitou_config  = Signal()

    def __init__(self, ip_local: str = "", parent=None):
        super().__init__(parent)
        self.setObjectName("page")
        self.ip_local = ip_local or "não detectado"
        self._build_ui()

    def _build_ui(self):
        root = QVBoxLayout(self)
        root.setContentsMargins(60, 30, 60, 20)
        root.setSpacing(0)

        # ══════════════════════════════════════════
        # HEADER — ícone + título + subtítulo
        # ══════════════════════════════════════════
        header = QWidget()
        header_layout = QVBoxLayout(header)
        header_layout.setSpacing(10)
        header_layout.setAlignment(Qt.AlignCenter)

        icon_lbl = QLabel()
        icon_lbl.setPixmap(svg_pixmap("shield", 64, "#10b981"))
        icon_lbl.setAlignment(Qt.AlignCenter)
        icon_lbl.setStyleSheet("background: transparent;")
        header_layout.addWidget(icon_lbl)

        title = make_title("Diagnóstico técnico de cibersegurança", "titleXL")
        title.setAlignment(Qt.AlignCenter)
        header_layout.addWidget(title)

        subtitle = make_title(
            "Exposição de rede e configurações locais para PMEs brasileiras",
            "subtitle"
        )
        subtitle.setAlignment(Qt.AlignCenter)
        header_layout.addWidget(subtitle)

        root.addStretch(1)
        root.addWidget(header)
        root.addSpacing(24)

        # ══════════════════════════════════════════
        # CARD — proposta de valor + features
        # ══════════════════════════════════════════
        card = make_card()
        card.setFixedWidth(760)
        card_layout = make_vbox(card, spacing=0, margins=(32, 24, 32, 24))

        # Intro
        desc = make_title(
            "A ferramenta identifica serviços acessíveis, consulta possíveis CVEs e reúne "
            "indícios técnicos em um painel e em relatório PDF. A duração varia conforme "
            "a rede e o perfil escolhido.",
            "textBody"
        )
        desc.setWordWrap(True)
        card_layout.addWidget(desc)
        card_layout.addSpacing(18)

        # Divisor fino
        div = QFrame()
        div.setFixedHeight(1)
        div.setStyleSheet("background-color: #232a3a; border: none;")
        card_layout.addWidget(div)
        card_layout.addSpacing(18)

        # Features
        features = [
            ('network', 'Descoberta e serviços', 'Identificação dos hosts que respondem à descoberta e das portas examinadas no perfil escolhido.'),
            ('lock', 'Possíveis correspondências CVE', 'Nos perfis Padrão e Completo, consulta à NVD por produto e versão. A aplicabilidade exige confirmação.'),
            ('shield-check', 'Proteção de dados', 'Marcadores indicativos de relevância para proteção de dados. Não certificam conformidade com a LGPD.'),
        ]

        for i, (ico, titulo, descr) in enumerate(features):
            if i > 0:
                card_layout.addSpacing(16)

            row = QWidget()
            row_layout = make_hbox(row, spacing=16)

            # Ícone
            icon_wrap = QWidget()
            icon_wrap_layout = QVBoxLayout(icon_wrap)
            icon_wrap_layout.setContentsMargins(0, 2, 0, 0)
            icon_wrap_layout.setAlignment(Qt.AlignTop | Qt.AlignHCenter)
            icon_wrap_layout.addWidget(make_icon_label(ico, size=26, color="#10b981"))
            icon_wrap.setFixedWidth(30)
            row_layout.addWidget(icon_wrap)

            # Textos
            texts = QWidget()
            texts_layout = QVBoxLayout(texts)
            texts_layout.setContentsMargins(0, 0, 0, 0)
            texts_layout.setSpacing(3)

            t = make_title(titulo, "textBody")
            t.setStyleSheet(
                "color: #e8ecf3; font-weight: 600; font-size: 14px;"
                "background: transparent;"
            )
            d = make_title(descr, "textMuted")
            d.setWordWrap(True)
            d.setStyleSheet(
                "color: #8892a6; font-size: 12px; background: transparent;"
            )
            texts_layout.addWidget(t)
            texts_layout.addWidget(d)
            row_layout.addWidget(texts, stretch=1)
            card_layout.addWidget(row)

        # Centraliza o card
        card_row = QWidget()
        card_row_layout = make_hbox(card_row, spacing=0)
        card_row_layout.addStretch(1)
        card_row_layout.addWidget(card)
        card_row_layout.addStretch(1)

        root.addWidget(card_row)
        root.addSpacing(24)

        # ══════════════════════════════════════════
        # IP LOCAL
        # ══════════════════════════════════════════
        ip_wrap = QWidget()
        ip_layout = make_hbox(ip_wrap, spacing=8)
        ip_layout.setAlignment(Qt.AlignCenter)

        dot = QLabel("●")
        dot.setStyleSheet(
            "color: #10b981; font-size: 10px; background: transparent;"
        )
        ip_layout.addWidget(dot)

        ip_lbl = QLabel(f"IP local detectado: {self.ip_local}")
        ip_lbl.setStyleSheet(
            "color: #10b981; font-size: 12px; font-weight: 600;"
            "background: transparent;"
        )
        ip_layout.addWidget(ip_lbl)

        root.addWidget(ip_wrap)
        root.addSpacing(20)

        # ══════════════════════════════════════════
        # BOTÕES
        # ══════════════════════════════════════════
        btn_row = QWidget()
        btn_layout = make_hbox(btn_row, spacing=14)
        btn_layout.setAlignment(Qt.AlignCenter)

        btn_iniciar = make_icon_button(
            "play", "Iniciar Scan", "btnPrimary",
            icon_size=18, icon_color="#ffffff"
        )
        btn_iniciar.setMinimumHeight(48)
        btn_iniciar.setMinimumWidth(220)
        btn_iniciar.clicked.connect(self.solicitou_iniciar.emit)
        btn_layout.addWidget(btn_iniciar)

        btn_config = make_icon_button(
            "settings", "Configurações", "btnGhost",
            icon_size=16, icon_color="#8892a6"
        )
        btn_config.setMinimumHeight(48)
        btn_config.setMinimumWidth(170)
        btn_config.clicked.connect(self.solicitou_config.emit)
        btn_layout.addWidget(btn_config)

        root.addWidget(btn_row)

        root.addStretch(1)

        # ══════════════════════════════════════════
        # ASSINATURA
        # ══════════════════════════════════════════
        assinatura = QLabel("Developed by PRO Campos Informática")
        assinatura.setAlignment(Qt.AlignCenter)
        assinatura.setStyleSheet(
            "color: #5a6478; font-size: 10px; letter-spacing: 1px;"
            "background: transparent;"
        )
        root.addWidget(assinatura)