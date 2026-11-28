# app.py - Navegação da Atena e exportação PDF

import os
import sys

from PySide6.QtCore import Qt, QUrl
from PySide6.QtGui import QDesktopServices, QFontDatabase, QIcon
from PySide6.QtWidgets import (
    QApplication,
    QMainWindow,
    QStackedWidget,
    QWidget,
    QVBoxLayout,
    QFileDialog,
    QMessageBox,
    QInputDialog,
)

from ui.widgets import resource_path
from ui.tela_inicial import TelaInicial
from ui.tela_consentimento import TelaConsentimento
from ui.tela_nivel import TelaNivel
from ui.tela_scan import TelaScan
from ui.tela_resultado import TelaResultado

from utils import obter_ip_local, obter_range_rede, validar_rede
from version import VERSION
import multiprocessing
from ui.exportacao import ExportThread


def load_qss() -> str:
    qss_path = resource_path("styles.qss")
    if not os.path.exists(qss_path):
        print(f"[aviso] styles.qss não encontrado em {qss_path}")
        return ""
    with open(qss_path, "r", encoding="utf-8") as f:
        qss = f.read()

    # Substitui placeholder pelo caminho absoluto dos ícones
    icons_dir = resource_path("assets", "icons").replace("\\", "/")
    qss = qss.replace("@ICONS_DIR@", icons_dir)
    return qss


def aplicar_fonte(app):
    regular = QFontDatabase.addApplicationFont(resource_path("assets", "fonts", "OpenSans-Regular.ttf"))
    QFontDatabase.addApplicationFont(resource_path("assets", "fonts", "OpenSans-Bold.ttf"))
    familias = QFontDatabase.applicationFontFamilies(regular) if regular >= 0 else []
    if familias:
        fonte = app.font()
        fonte.setFamily(familias[0])
        app.setFont(fonte)


class AtenaApp(QMainWindow):
    def __init__(self, ip_local=None):
        super().__init__()
        self.setWindowTitle(f"Atena {VERSION} — Diagnóstico técnico de segurança")
        self.setMinimumSize(1000, 700)
        self.resize(1100, 760)
        self.setWindowIcon(QIcon(resource_path("assets", "icons", "shield.svg")))

        # Estado compartilhado
        self.ip_local = obter_ip_local() if ip_local is None else ip_local
        self.range_rede = obter_range_rede(self.ip_local)
        self.nivel = "padrao"
        self.resultado = None
        self.hosts = []
        self._closing = False
        self._pdf_thread = None

        # Container
        root = QWidget()
        root.setObjectName("rootWidget")
        self.setCentralWidget(root)
        layout = QVBoxLayout(root)
        layout.setContentsMargins(0, 0, 0, 0)

        self.stack = QStackedWidget()
        layout.addWidget(self.stack)

        self._ir_para_inicial()
        self._center()

    # ──────────────────────────────────────────────
    # Navegação
    # ──────────────────────────────────────────────

    def _limpar_stack(self):
        while self.stack.count():
            w = self.stack.widget(0)
            self.stack.removeWidget(w)
            w.deleteLater()

    def _ir_para_inicial(self):
        self._limpar_stack()
        tela = TelaInicial(ip_local=self.ip_local)
        tela.solicitou_iniciar.connect(self._ir_para_consentimento)
        tela.solicitou_config.connect(self._ir_para_config)
        self.stack.addWidget(tela)

    def _nmap_disponivel(self) -> bool:
        try:
            import nmap

            nmap.PortScanner()
            return True
        except Exception:
            QMessageBox.warning(
                self,
                "Nmap não encontrado",
                "A Atena precisa do Nmap (com Npcap, no Windows) instalado.\n"
                "Instale-o e confirme que o comando nmap --version funciona.",
            )
            return False

    def _ir_para_consentimento(self):
        if not self._nmap_disponivel():
            return
        try:
            self.range_rede = validar_rede(self.range_rede)
        except ValueError:
            self._ir_para_config()
            return
        self._limpar_stack()
        tela = TelaConsentimento(self.range_rede)
        tela.solicitou_voltar.connect(self._ir_para_inicial)
        tela.solicitou_continuar.connect(self._ir_para_nivel)
        self.stack.addWidget(tela)

    def _ir_para_config(self):
        valor, aceito = QInputDialog.getText(
            self, "Configurar rede", "Faixa IPv4 privada /24 autorizada:", text=self.range_rede
        )
        if aceito:
            try:
                self.range_rede = validar_rede(valor)
            except ValueError as exc:
                QMessageBox.warning(self, "Faixa inválida", str(exc))
            else:
                QMessageBox.information(
                    self, "Configuração salva", f"Faixa que será analisada: {self.range_rede}"
                )

    def _ir_para_nivel(self):
        self._limpar_stack()
        tela = TelaNivel()
        tela.solicitou_voltar.connect(self._ir_para_consentimento)
        tela.solicitou_iniciar.connect(self._ir_para_scan)
        self.stack.addWidget(tela)

    def _ir_para_scan(self, nivel: str):
        self.nivel = nivel
        self._limpar_stack()
        tela = TelaScan(validar_rede(self.range_rede), self.nivel)
        tela.solicitou_concluido.connect(self._ir_para_resultado)
        tela.solicitou_cancelar.connect(self._apos_cancelar)
        self.stack.addWidget(tela)

    def _ir_para_resultado(self, resultado: dict, hosts: list):
        self.resultado = resultado
        self.hosts = hosts
        self._limpar_stack()
        tela = TelaResultado(resultado, hosts)
        tela.solicitou_nova.connect(self._ir_para_inicial)
        tela.solicitou_gerar_pdf.connect(self._gerar_pdf)
        self.stack.addWidget(tela)

    # ──────────────────────────────────────────────
    # Ações
    # ──────────────────────────────────────────────

    def _apos_cancelar(self):
        self._ir_para_inicial()
        if self._closing:
            self.close()

    def closeEvent(self, event):
        if self._pdf_thread and self._pdf_thread.isRunning():
            self._closing = True
            event.ignore()
            return
        tela = self.stack.currentWidget()
        if isinstance(tela, TelaScan) and tela._thread and tela._thread.isRunning():
            self._closing = True
            tela._cancelar()
            event.ignore()
            return
        event.accept()

    def _gerar_pdf(self):
        if not self.resultado:
            return
        caminho, _ = QFileDialog.getSaveFileName(
            self, "Salvar relatório", "relatorio_seguranca.pdf", "PDF (*.pdf)"
        )
        if not caminho:
            return
        if self._pdf_thread and self._pdf_thread.isRunning():
            return
        self._pdf_ok = None
        self._pdf_erro = None
        self._pdf_thread = ExportThread(self.resultado, self.hosts, caminho, self)
        self._pdf_thread.sucesso.connect(self._pdf_sucesso)
        self._pdf_thread.erro.connect(self._pdf_falha)
        self._pdf_thread.finished.connect(self._pdf_finalizado)
        self._pdf_thread.start()
        tela = self.stack.currentWidget()
        if isinstance(tela, TelaResultado):
            tela.btn_pdf.setEnabled(False)
            tela.btn_pdf.setText("Gerando PDF…")

    def _pdf_sucesso(self, caminho):
        self._pdf_ok = caminho

    def _pdf_falha(self, erro):
        self._pdf_erro = erro

    def _pdf_finalizado(self):
        tela = self.stack.currentWidget()
        if isinstance(tela, TelaResultado):
            tela.btn_pdf.setEnabled(True)
            tela.btn_pdf.setText("Gerar relatório PDF")
        self._pdf_thread.deleteLater()
        self._pdf_thread = None
        if self._closing:
            self.close()
        elif self._pdf_erro:
            QMessageBox.critical(self, "Erro", f"Falha ao gerar PDF:\n{self._pdf_erro}")
        elif self._pdf_ok:
            self._confirmar_abertura_pdf(self._pdf_ok)

    def _confirmar_abertura_pdf(self, caminho):
        caminho = os.path.abspath(caminho)
        dialogo = QMessageBox(self)
        dialogo.setWindowTitle("Relatório gerado")
        dialogo.setIcon(QMessageBox.Icon.Information)
        dialogo.setTextFormat(Qt.TextFormat.PlainText)
        dialogo.setText(f"Relatório salvo com sucesso.\n\n{caminho}\n\nClique em OK para abrir o PDF.")
        ok = QMessageBox.StandardButton.Ok
        fechar = QMessageBox.StandardButton.Close
        dialogo.setStandardButtons(ok | fechar)
        dialogo.button(fechar).setText("Fechar")
        dialogo.setDefaultButton(ok)
        dialogo.setEscapeButton(fechar)
        if dialogo.exec() == ok and not QDesktopServices.openUrl(QUrl.fromLocalFile(caminho)):
            QMessageBox.warning(
                self, "Não foi possível abrir o PDF", f"O arquivo está salvo em\n{caminho}"
            )

    def _center(self):
        screen = QApplication.primaryScreen().availableGeometry()
        size = self.geometry()
        self.move(
            (screen.width() - size.width()) // 2,
            (screen.height() - size.height()) // 2,
        )


def main():
    multiprocessing.freeze_support()
    app = QApplication(sys.argv)
    app.setApplicationName("Atena")
    aplicar_fonte(app)
    app.setStyleSheet(load_qss())
    window = AtenaApp()
    window.show()
    sys.exit(app.exec())


if __name__ == "__main__":
    main()
