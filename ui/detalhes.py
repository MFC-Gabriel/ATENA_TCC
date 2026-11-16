"""Componentes compartilhados pelas telas de inventário e diagnóstico."""

from html import escape

from PySide6.QtCore import Qt
from PySide6.QtGui import QTextOption
from PySide6.QtWidgets import QDialog, QHBoxLayout, QListWidget, QPushButton, QTextBrowser, QVBoxLayout

from ui.widgets import make_title


ESTADOS = {
    "concluido": "Concluída",
    "falha": "Falha",
    "parcial": "Parcial",
    "nao_aplicavel": "Dispensada",
    "nao_analisado": "Não realizada",
    "nao_verificado": "Não verificada",
    "sem_servicos": "Sem portas abertas no escopo",
    "sem_hosts": "Sem equipamentos descobertos",
    "em_execucao": "Em andamento",
}

ESTILO_TEXTO = """
    h3 { color: #f1f5f9; font-size: 15px; margin: 0 0 6px; }
    h4 { color: #a7f3d0; font-size: 13px; margin: 10px 0 5px; }
    p { color: #e2e8f0; font-size: 13px; margin: 3px 0 5px; }
    p.detalhe { color: #b9c5d6; }
    p.aviso { color: #fcd34d; }
"""


def rotulo_estado(valor):
    return ESTADOS.get(valor, "Não verificada")


def paragrafo(texto, classe=""):
    conteudo = escape(str(texto)).replace("\n", "<br>")
    return f'<p class="{classe}">{conteudo}</p>'


def cartao(titulo, conteudo):
    return (
        '<table width="100%" cellspacing="0" cellpadding="10" bgcolor="#171f2f">'
        f"<tr><td><h3>{escape(titulo)}</h3>{conteudo}</td></tr></table>"
        '<p style="font-size: 7px; margin: 0;">&nbsp;</p>'
    )


def criar_painel_texto(nome):
    painel = QTextBrowser()
    painel.setObjectName("textoDetalhes")
    painel.setAccessibleName(nome)
    painel.setOpenLinks(False)
    painel.setWordWrapMode(QTextOption.WrapMode.WrapAtWordBoundaryOrAnywhere)
    painel.document().setDefaultStyleSheet(ESTILO_TEXTO)
    painel.document().setDocumentMargin(12)
    return painel


class DialogoDetalhes(QDialog):
    def __init__(self, titulo, titulo_lista, parent=None):
        super().__init__(parent)
        self.setWindowTitle(titulo)
        self.resize(1010, 660)
        self.setMinimumSize(760, 500)

        layout = QVBoxLayout(self)
        layout.setContentsMargins(20, 18, 20, 16)
        layout.setSpacing(12)
        colunas = QHBoxLayout()
        colunas.setSpacing(18)
        navegacao = QVBoxLayout()
        navegacao.setSpacing(8)
        navegacao.addWidget(make_title(titulo_lista, "subtitle"))
        self.lista = QListWidget()
        self.lista.setObjectName("listaDetalhes")
        self.lista.setAccessibleName(titulo_lista)
        self.lista.setFixedWidth(192)
        navegacao.addWidget(self.lista)
        colunas.addLayout(navegacao)

        self.conteudo = QVBoxLayout()
        self.conteudo.setSpacing(8)
        self.titulo = make_title("", "title")
        self.titulo.setTextFormat(Qt.TextFormat.PlainText)
        self.conteudo.addWidget(self.titulo)
        self.cobertura = make_title("", "subtitle")
        self.cobertura.setTextFormat(Qt.TextFormat.PlainText)
        self.cobertura.setWordWrap(True)
        self.conteudo.addWidget(self.cobertura)
        colunas.addLayout(self.conteudo, 1)
        layout.addLayout(colunas, 1)

        fechar = QPushButton("Fechar")
        fechar.setObjectName("btnGhost")
        fechar.setAutoDefault(False)
        fechar.clicked.connect(self.accept)
        layout.addWidget(fechar, alignment=Qt.AlignmentFlag.AlignRight)
