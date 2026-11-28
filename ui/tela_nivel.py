# ui/tela_nivel.py - Tela 3: seleção de nível de scan

from PySide6.QtCore import Qt, Signal
from PySide6.QtWidgets import (
    QWidget, QVBoxLayout, QHBoxLayout, QLabel, QFrame,
)

from ui.widgets import (
    make_title, make_icon_button, make_hbox,
    svg_pixmap, SelectableCard,
)


# ──────────────────────────────────────────────
# CONFIGURAÇÃO DOS NÍVEIS
# ──────────────────────────────────────────────
NIVEIS = [
    {
        "id":       "rapido",
        "icone":    "zap",
        "titulo":   "Rápido",
        "cor":      "#22c55e",
        "tag":      None,
        "tempo":    "Duração variável",
        "resumo":   "Verificação inicial e leve, ideal para checagens periódicas.",
        "inclui": [
            ("check", "Descoberta de hosts ativos"),
            ("check", "Portas mais comuns"),
            ("check", "Detecção básica de serviços"),
            ("x",     "Consulta de CVEs (NVD)"),
            ("x",     "Detecção profunda de versões"),
        ],
        "ideal":    "Verificação rápida do estado atual da rede.",
    },
    {
        "id":       "padrao",
        "icone":    "target",
        "titulo":   "Padrão",
        "cor":      "#10b981",
        "tag":      "Recomendado",
        "tempo":    "Duração variável",
        "resumo":   "Equilíbrio entre profundidade e tempo. Verificação das portas selecionadas.",
        "inclui": [
            ("check", "Descoberta de hosts ativos"),
            ("check", "Portas críticas e médias"),
            ("check", "Detecção de versões de serviços"),
            ("check", "Consulta NVD com cache de 1 hora"),
            ("check", "Verificações da máquina local"),
        ],
        "ideal":    "Diagnóstico técnico orientativo para PMEs.",
    },
    {
        "id":       "completo",
        "icone":    "radar",
        "titulo":   "Completo",
        "cor":      "#f97316",
        "tag":      None,
        "tempo":    "Duração variável",
        "resumo":   "Maior amostra de portas TCP. Não examina todas as portas.",
        "inclui": [
            ("check", "Top 1000 portas do Nmap"),
            ("check", "Detecção profunda de versões"),
            ("check", "Consulta NVD de todos os candidatos CVE"),
            ("check", "Verificações da máquina local"),
            ("check", "Maior cobertura de superfície"),
        ],
        "ideal":    "Uma única rede /24 com maior amostra de portas.",
    },
]


# Altura fixa dos cards — mantém os 3 alinhados linha a linha
_ALTURA_CARD = 510


class TelaNivel(QWidget):
    solicitou_voltar  = Signal()
    solicitou_iniciar = Signal(str)

    def __init__(self, parent=None):
        super().__init__(parent)
        self.setObjectName("page")
        self._cards = {}
        self._selecionado = "padrao"
        self._build_ui()

    def _build_ui(self):
        root = QVBoxLayout(self)
        root.setContentsMargins(40, 30, 40, 20)
        root.setSpacing(0)

        root.addStretch(1)

        # ══════════════════════════════════════════
        # HEADER
        # ══════════════════════════════════════════
        header = QWidget()
        header_layout = QVBoxLayout(header)
        header_layout.setSpacing(8)
        header_layout.setAlignment(Qt.AlignCenter)

        title = make_title("Escolha o Nível de Análise", "titleXL")
        title.setAlignment(Qt.AlignCenter)
        header_layout.addWidget(title)

        subtitle = make_title(
            "Cada nível oferece um equilíbrio diferente entre profundidade e tempo de execução.",
            "subtitle"
        )
        subtitle.setAlignment(Qt.AlignCenter)
        header_layout.addWidget(subtitle)

        root.addWidget(header)
        root.addSpacing(28)

        # ══════════════════════════════════════════
        # CARDS
        # ══════════════════════════════════════════
        cards_row = QWidget()
        cards_layout = make_hbox(cards_row, spacing=18)
        cards_layout.setAlignment(Qt.AlignCenter)

        for nivel in NIVEIS:
            card = self._build_card(nivel)
            cards_layout.addWidget(card)
            self._cards[nivel["id"]] = card

        root.addWidget(cards_row)
        root.addSpacing(28)

        # ══════════════════════════════════════════
        # BOTÕES
        # ══════════════════════════════════════════
        btn_row = QWidget()
        btn_layout = make_hbox(btn_row, spacing=14)
        btn_layout.setAlignment(Qt.AlignCenter)

        btn_voltar = make_icon_button(
            "arrow-left", "Voltar", "btnGhost",
            icon_size=16, icon_color="#8892a6"
        )
        btn_voltar.setMinimumHeight(46)
        btn_voltar.setMinimumWidth(140)
        btn_voltar.clicked.connect(self.solicitou_voltar.emit)
        btn_layout.addWidget(btn_voltar)

        btn_iniciar = make_icon_button(
            "play", "Iniciar Scan", "btnPrimary",
            icon_size=18, icon_color="#ffffff"
        )
        btn_iniciar.setMinimumHeight(46)
        btn_iniciar.setMinimumWidth(200)
        btn_iniciar.clicked.connect(
            lambda: self.solicitou_iniciar.emit(self._selecionado)
        )
        btn_layout.addWidget(btn_iniciar)

        root.addWidget(btn_row)
        root.addStretch(1)

        self._atualizar_selecao()

    # ──────────────────────────────────────────────
    # CARD
    # ──────────────────────────────────────────────

    def _build_card(self, nivel: dict) -> SelectableCard:
        card = SelectableCard(hover_color=nivel["cor"])
        card.setFixedSize(280, _ALTURA_CARD)

        layout = QVBoxLayout(card)
        layout.setContentsMargins(20, 22, 20, 22)
        layout.setSpacing(0)
        layout.setAlignment(Qt.AlignTop)

        # ── Ícone ──
        icon_lbl = QLabel()
        icon_lbl.setPixmap(svg_pixmap(nivel["icone"], 52, nivel["cor"]))
        icon_lbl.setAlignment(Qt.AlignCenter)
        icon_lbl.setStyleSheet("background: transparent;")
        layout.addWidget(icon_lbl, alignment=Qt.AlignHCenter)

        layout.addSpacing(14)

        # ── Título ──
        title = QLabel(nivel["titulo"])
        title.setAlignment(Qt.AlignCenter)
        title.setStyleSheet(
            f"color: {nivel['cor']}; font-size: 20px; font-weight: 700;"
            "background: transparent;"
        )
        layout.addWidget(title)

        layout.addSpacing(10)

        # ── Área do badge: altura RESERVADA mesmo quando vazia ──
        # Isso garante que os 3 cards fiquem alinhados linha a linha.
        badge_area = QWidget()
        badge_area.setFixedHeight(24)
        badge_area.setStyleSheet("background: transparent;")
        badge_layout = make_hbox(badge_area, spacing=0)
        badge_layout.setAlignment(Qt.AlignCenter)

        if nivel["tag"]:
            badge = QLabel(nivel["tag"].upper())
            badge.setStyleSheet(
                f"background-color: {nivel['cor']};"
                "color: #0a0e1a;"
                "padding: 3px 10px;"
                "border-radius: 9px;"
                "font-size: 10px;"
                "font-weight: 700;"
                "letter-spacing: 0.5px;"
            )
            badge_layout.addWidget(badge)

        layout.addWidget(badge_area)
        layout.addSpacing(6)

        # ── Tempo (fonte maior, mais destaque) ──
        tempo_lbl = QLabel(nivel["tempo"])
        tempo_lbl.setAlignment(Qt.AlignCenter)
        tempo_lbl.setStyleSheet(
            "color: #8892a6; font-size: 12px; font-weight: 600;"
            "background: transparent;"
        )
        layout.addWidget(tempo_lbl)

        layout.addSpacing(12)

        # ── Divisor ──
        div = QFrame()
        div.setFixedHeight(1)
        div.setStyleSheet("background-color: #232a3a; border: none;")
        layout.addWidget(div)

        layout.addSpacing(14)

        # ── Resumo ──
        resumo = QLabel(nivel["resumo"])
        resumo.setAlignment(Qt.AlignCenter)
        resumo.setWordWrap(True)
        resumo.setStyleSheet(
            "color: #8892a6; font-size: 11px;"
            "background: transparent;"
        )
        layout.addWidget(resumo)

        layout.addSpacing(16)

        # ── Features com ícones ALINHADOS em coluna fixa ──
        for i, (status, texto) in enumerate(nivel["inclui"]):
            if i > 0:
                layout.addSpacing(6)

            row = QWidget()
            row_layout = make_hbox(row, spacing=8)

            # Wrapper de largura fixa → alinha ✓ e ✗ na mesma coluna X
            icon_wrap = QWidget()
            icon_wrap.setFixedWidth(18)
            icon_wrap.setStyleSheet("background: transparent;")
            iw_layout = QVBoxLayout(icon_wrap)
            iw_layout.setContentsMargins(0, 0, 0, 0)
            iw_layout.setAlignment(Qt.AlignLeft | Qt.AlignVCenter)

            item_icon = QLabel()
            if status == "check":
                item_icon.setPixmap(svg_pixmap("check", 13, "#10b981"))
            else:
                item_icon.setPixmap(svg_pixmap("x", 13, "#5a6478"))
            item_icon.setFixedSize(14, 14)
            item_icon.setStyleSheet("background: transparent;")
            iw_layout.addWidget(item_icon)

            row_layout.addWidget(icon_wrap)

            item = QLabel(texto)
            item.setStyleSheet(
                f"color: {'#e8ecf3' if status == 'check' else '#5a6478'};"
                "font-size: 11px; background: transparent;"
            )
            item.setWordWrap(True)
            row_layout.addWidget(item, stretch=1)
            layout.addWidget(row)

        layout.addSpacing(16)

        # ── Divisor ──
        div2 = QFrame()
        div2.setFixedHeight(1)
        div2.setStyleSheet("background-color: #232a3a; border: none;")
        layout.addWidget(div2)

        layout.addSpacing(10)

        # ── Ideal para ──
        ideal_lbl = QLabel("Ideal para:")
        ideal_lbl.setStyleSheet(
            "color: #5a6478; font-size: 10px;"
            "font-weight: 700; letter-spacing: 0.5px;"
            "background: transparent;"
        )
        layout.addWidget(ideal_lbl)

        layout.addSpacing(4)

        ideal_txt = QLabel(nivel["ideal"])
        ideal_txt.setWordWrap(True)
        ideal_txt.setStyleSheet(
            "color: #8892a6; font-size: 11px;"
            "background: transparent;"
        )
        layout.addWidget(ideal_txt)

        layout.addStretch(1)

        card.clicked.connect(lambda: self._selecionar(nivel["id"]))
        return card

    # ──────────────────────────────────────────────
    # SELEÇÃO
    # ──────────────────────────────────────────────

    def _selecionar(self, nivel_id: str):
        self._selecionado = nivel_id
        self._atualizar_selecao()

    def _atualizar_selecao(self):
        for nid, card in self._cards.items():
            card.set_selected(nid == self._selecionado)