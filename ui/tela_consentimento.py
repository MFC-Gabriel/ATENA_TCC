# ui/tela_consentimento.py - Tela 2: consentimento

from PySide6.QtCore import Qt, Signal, QTimer
from PySide6.QtWidgets import (
    QWidget,
    QVBoxLayout,
    QHBoxLayout,
    QLabel,
    QTextEdit,
    QCheckBox,
    QFrame,
)

from ui.widgets import (
    make_card,
    make_title,
    make_icon_button,
    make_hbox,
    svg_pixmap,
)


TEXTO_CONSENTIMENTO = """TERMO DE USO E AUTORIZAÇÃO

A Atena realiza diagnóstico técnico defensivo na faixa privada /24 selecionada.
Use a ferramenta somente quando possuir autorização do responsável pelos
sistemas e pela rede. O aceite não substitui essa autorização nem constitui
assinatura eletrônica ou registro persistente de consentimento.

OPERAÇÕES
• Descoberta de hosts e varredura TCP com Nmap.
• Identificação de produtos e versões quando observáveis.
• Consulta NVD nos perfis Padrão e Completo.
• Verificações apenas da máquina local: portas, firewall e compartilhamentos;
  no Windows, também grupo de administradores e data do último hotfix.
• Avaliações CVSS publicadas, barras por IP e relatório PDF.

LIMITES
A ferramenta não explora vulnerabilidades, não modifica configurações e não
aplica correções. Portas abertas e correspondências CVE são indícios sujeitos
a validação. CVSS indica gravidade técnica dos candidatos, sem medir o risco
da rede ou maturidade organizacional. Os marcadores
sobre dados pessoais não certificam conformidade com a LGPD. Falhas de coleta
reduzem a cobertura. Ausência de achados não garante segurança.

DADOS E CONEXÕES
Dados da execução permanecem em memória e no PDF salvo pelo usuário. A consulta
NVD transmite produto, versão ou identificador CPE; o serviço externo também
recebe o IP de origem da conexão. O cache em memória expira em uma hora.
Não há histórico interno de avaliações ou persistência do aceite.
O usuário deve proteger o relatório, que pode conter IPs e nomes de contas.

CANCELAMENTO
Cancelar solicita o encerramento dos processos de coleta. A tela aguarda a
finalização da tarefa antes de retornar. A operação pode levar alguns segundos.

ACEITE
Ao continuar, declaro possuir autorização para analisar a faixa selecionada e
estar ciente do alcance e das limitações do diagnóstico.
"""


class TelaConsentimento(QWidget):
    solicitou_voltar = Signal()
    solicitou_continuar = Signal()

    def __init__(self, range_rede: str = "", parent=None):
        super().__init__(parent)
        self.setObjectName("page")
        self.range_rede = range_rede
        self._leu_ate_fim = False
        self._build_ui()

    def _build_ui(self):
        root = QVBoxLayout(self)
        root.setContentsMargins(60, 30, 60, 20)
        root.setSpacing(0)

        root.addStretch(1)

        # ══════════════════════════════════════════
        # HEADER
        # ══════════════════════════════════════════
        header = QWidget()
        header_layout = QVBoxLayout(header)
        header_layout.setSpacing(8)
        header_layout.setAlignment(Qt.AlignCenter)

        icon_lbl = QLabel()
        icon_lbl.setPixmap(svg_pixmap("file-text", 48, "#10b981"))
        icon_lbl.setAlignment(Qt.AlignCenter)
        icon_lbl.setStyleSheet("background: transparent;")
        header_layout.addWidget(icon_lbl)

        title = make_title("Termo de Consentimento", "titleXL")
        title.setAlignment(Qt.AlignCenter)
        header_layout.addWidget(title)

        subtitle = make_title(
            "Leia atentamente antes de prosseguir. Role o texto até o final.", "subtitle"
        )
        subtitle.setAlignment(Qt.AlignCenter)
        header_layout.addWidget(subtitle)

        root.addWidget(header)
        root.addSpacing(10)

        if self.range_rede:
            lbl_faixa = QLabel(f"Faixa a ser analisada: {self.range_rede}")
            lbl_faixa.setAlignment(Qt.AlignCenter)
            lbl_faixa.setStyleSheet(
                "color: #10b981; font-size: 13px; font-weight: 700;" "background: transparent;"
            )
            lbl_faixa.setTextFormat(Qt.PlainText)
            root.addWidget(lbl_faixa)
        root.addSpacing(12)

        # ══════════════════════════════════════════
        # CARD COM O TEXTO (mesma largura do card inicial: 760px)
        # ══════════════════════════════════════════
        card = make_card()
        card.setFixedWidth(760)
        card_layout = QVBoxLayout(card)
        card_layout.setContentsMargins(24, 20, 24, 20)
        card_layout.setSpacing(0)

        self.textbox = QTextEdit()
        self.textbox.setPlainText(TEXTO_CONSENTIMENTO)
        self.textbox.setReadOnly(True)
        self.textbox.setFixedHeight(280)
        card_layout.addWidget(self.textbox)

        # Centraliza o card
        card_row = QWidget()
        card_row_layout = make_hbox(card_row, spacing=0)
        card_row_layout.addStretch(1)
        card_row_layout.addWidget(card)
        card_row_layout.addStretch(1)

        root.addWidget(card_row)
        root.addSpacing(14)

        # ══════════════════════════════════════════
        # STATUS DE LEITURA
        # ══════════════════════════════════════════
        self.lbl_status = QLabel("Role o termo até o final para habilitar o aceite.")
        self.lbl_status.setAlignment(Qt.AlignCenter)
        self.lbl_status.setStyleSheet(
            "color: #f97316; font-size: 11px; font-weight: 600;" "background: transparent;"
        )
        root.addWidget(self.lbl_status)
        root.addSpacing(12)

        # ══════════════════════════════════════════
        # CHECKBOX
        # ══════════════════════════════════════════
        self.check = QCheckBox(
            "  Eu li, compreendi e assumo responsabilidade pelo uso da ferramenta"
        )
        self.check.setEnabled(False)
        self.check.stateChanged.connect(self._atualizar_botao)

        check_row = QWidget()
        check_row_layout = make_hbox(check_row, spacing=0)
        check_row_layout.addStretch(1)
        check_row_layout.addWidget(self.check)
        check_row_layout.addStretch(1)
        root.addWidget(check_row)

        root.addSpacing(20)

        # ══════════════════════════════════════════
        # BOTÕES
        # ══════════════════════════════════════════
        btn_row = QWidget()
        btn_layout = make_hbox(btn_row, spacing=14)
        btn_layout.setAlignment(Qt.AlignCenter)

        btn_voltar = make_icon_button(
            "arrow-left", "Voltar", "btnGhost", icon_size=16, icon_color="#8892a6"
        )
        btn_voltar.setMinimumHeight(46)
        btn_voltar.setMinimumWidth(140)
        btn_voltar.clicked.connect(self.solicitou_voltar.emit)
        btn_layout.addWidget(btn_voltar)

        self.btn_continuar = make_icon_button(
            "arrow-right", "Aceitar e Continuar", "btnPrimary", icon_size=16, icon_color="#ffffff"
        )
        self.btn_continuar.setMinimumHeight(46)
        self.btn_continuar.setMinimumWidth(220)
        self.btn_continuar.setEnabled(False)
        self.btn_continuar.clicked.connect(self.solicitou_continuar.emit)
        btn_layout.addWidget(self.btn_continuar)

        root.addWidget(btn_row)
        root.addStretch(1)

        # ══════════════════════════════════════════
        # CONEXÕES DE SCROLL
        # ══════════════════════════════════════════
        bar = self.textbox.verticalScrollBar()
        bar.valueChanged.connect(self._on_value_changed)
        bar.rangeChanged.connect(self._on_range_changed)

    # ──────────────────────────────────────────────
    # DETECÇÃO DE LEITURA
    # ──────────────────────────────────────────────

    def showEvent(self, event):
        """Reavalia após o layout ser calculado."""
        super().showEvent(event)
        QTimer.singleShot(80, self._checar_fim_do_texto)

    def _on_value_changed(self, _value):
        self._checar_fim_do_texto()

    def _on_range_changed(self, _min, _max):
        self._checar_fim_do_texto()

    def _checar_fim_do_texto(self):
        """
        Libera o aceite quando o scroll chega ao final.

        Só considera válido se:
          • o layout já calculou o range (maximum > 0), E
          • o valor atual está no máximo (com tolerância de 2px)
        """
        if self._leu_ate_fim:
            return

        bar = self.textbox.verticalScrollBar()

        # Layout ainda não pronto — ignora
        if not self.isVisible():
            return

        if bar.value() >= bar.maximum() - 2:
            self._leu_ate_fim = True
            self.check.setEnabled(True)
            self.lbl_status.setText("Leitura concluída. Você pode aceitar os termos.")
            self.lbl_status.setStyleSheet(
                "color: #10b981; font-size: 11px; font-weight: 600;" "background: transparent;"
            )

    def _atualizar_botao(self):
        self.btn_continuar.setEnabled(self.check.isChecked())
