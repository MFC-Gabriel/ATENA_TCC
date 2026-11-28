from PySide6.QtCore import QRectF, Qt
from PySide6.QtGui import QPainter, QColor, QFont
from PySide6.QtWidgets import QWidget
from result_sections import configuracao_grafico


class BarrasPorIP(QWidget):
    """Uma linha por host, inclusive quando a coleta falhou ou não houve CVEs."""

    def __init__(self, linhas, parent=None, modo="cves"):
        super().__init__(parent)
        self.linhas = linhas
        self.modo = modo
        self.setMinimumWidth(610)
        self.setFixedHeight(max(100, len(linhas) * 48 + 40))

    def set_dados(self, linhas, modo):
        self.linhas = linhas
        self.modo = modo
        self.setFixedHeight(max(100, len(linhas) * 48 + 40))
        self.update()

    def paintEvent(self, event):
        config = configuracao_grafico(self.modo)
        p = QPainter(self)
        p.setRenderHint(QPainter.Antialiasing)
        fonte = QFont(self.font())
        fonte.setPointSize(10)
        fonte_estado = QFont(fonte)
        fonte_estado.setPointSize(9)
        p.setFont(fonte)
        inicio, largura = 127, max(100, self.width() - 355)
        total_max = max(1, max((r["total"] for r in self.linhas), default=0))
        for i in range(6):
            x = inicio + largura * i / 5
            p.setPen(QColor("#293244"))
            p.drawLine(int(x), 5, int(x), self.height() - 30)
        if not self.linhas:
            p.setPen(QColor("#94a3b8"))
            p.drawText(
                self.rect(), Qt.AlignCenter, "Nenhum host descoberto. Diagnóstico inconclusivo."
            )
        for i, r in enumerate(self.linhas):
            y = 12 + i * 48
            p.setPen(QColor("#e2e8f0"))
            p.drawText(QRectF(3, y, 120, 28), Qt.AlignVCenter | Qt.AlignLeft, r["ip"])
            x = float(inicio)
            for s in config["chaves"]:
                w = largura * r["contagens"][s] / total_max
                if w:
                    p.fillRect(QRectF(x, y + 4, w, 19), QColor(config["cores"][s]))
                x += w
            p.setPen(QColor("#cbd5e1"))
            p.drawText(
                QRectF(x + 5, y, 38, 28), Qt.AlignVCenter, r.get("valor_exibido", str(r["total"]))
            )
            p.setPen(QColor("#94a3b8"))
            p.setFont(fonte_estado)
            p.drawText(
                QRectF(inicio + largura + 42, y - 2, 174, 38),
                Qt.AlignVCenter | Qt.TextWordWrap,
                r["estado"],
            )
            p.setFont(fonte)
        p.setPen(QColor("#94a3b8"))
        p.drawText(
            QRectF(inicio, self.height() - 27, self.width() - inicio - 12, 24),
            Qt.AlignCenter,
            f"{config['eixo']} · escala automática de 0 a {total_max}",
        )
