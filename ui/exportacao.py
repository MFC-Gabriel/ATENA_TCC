"""Exportação em tarefa separada para manter o processamento de eventos Qt."""

from copy import deepcopy
from PySide6.QtCore import QThread, Signal
from report_generator import gerar_pdf


class ExportThread(QThread):
    sucesso = Signal(str)
    erro = Signal(str)

    def __init__(self, resultado, hosts, caminho, parent=None):
        super().__init__(parent)
        self.resultado = deepcopy(resultado)
        self.hosts = deepcopy(hosts)
        self.caminho = caminho

    def run(self):
        try:
            self.sucesso.emit(gerar_pdf(self.resultado, self.hosts, self.caminho))
        except Exception as exc:
            self.erro.emit(str(exc))
