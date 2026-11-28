"""Painel de CVSS por versão, barras por IP e consulta do inventário."""

from PySide6.QtCore import Qt, Signal, QRectF
from PySide6.QtGui import QPainter, QPen, QColor, QFont
from PySide6.QtWidgets import (
    QWidget,
    QVBoxLayout,
    QHBoxLayout,
    QLabel,
    QFrame,
    QScrollArea,
    QComboBox,
)
from cvss import CORES, ROTULOS, texto_nota
from result_sections import ORDEM, acao, configuracao_grafico
from ui.charts import BarrasPorIP
from ui.diagnostico import DialogoDiagnostico
from ui.inventario import DialogoInventario
from ui.widgets import make_icon_button, make_title


def label(text, size=12, color="#cbd5e1"):
    l = QLabel(text)
    l.setWordWrap(True)
    l.setTextFormat(Qt.PlainText)
    l.setStyleSheet(f"color:{color};font-size:{size}px;background:transparent;")
    return l


class ScoreGauge(QWidget):
    def __init__(self, avaliacao=None, parent=None):
        super().__init__(parent)
        self.avaliacao = avaliacao
        self.setFixedSize(240, 170)

    def set_avaliacao(self, avaliacao):
        self.avaliacao = avaliacao
        self.update()

    def paintEvent(self, event):
        p = QPainter(self)
        p.setRenderHint(QPainter.Antialiasing)
        a = self.avaliacao
        cor = CORES[a["severidade"]] if a else CORES["sem_nota"]
        rect = QRectF(43, 8, 154, 154)
        pen = QPen(QColor("#263144"), 15)
        p.setPen(pen)
        p.drawArc(rect, 225 * 16, -270 * 16)
        pen.setColor(QColor(cor))
        pen.setCapStyle(Qt.RoundCap)
        p.setPen(pen)
        if a and a["score"] > 0:
            p.drawArc(rect, 225 * 16, int(-270 * 16 * a["score"] / 10))
        fonte = QFont(self.font())
        fonte.setPixelSize(28)
        fonte.setWeight(QFont.Weight.Bold)
        p.setPen(QColor(cor))
        p.setFont(fonte)
        nota = f"{texto_nota(a['score'])} / 10" if a else "—"
        p.drawText(QRectF(0, 50, 240, 60), Qt.AlignCenter, nota)
        fonte = QFont(self.font())
        fonte.setPixelSize(13)
        p.setFont(fonte)
        p.drawText(
            QRectF(0, 112, 240, 30),
            Qt.AlignCenter,
            ROTULOS[a["severidade"]] if a else "Sem nota CVSS",
        )


class TelaResultado(QWidget):
    solicitou_nova = Signal()
    solicitou_gerar_pdf = Signal()

    def __init__(self, resultado, hosts, parent=None):
        super().__init__(parent)
        self.setObjectName("page")
        self.resultado, self.hosts = resultado, hosts
        self._build_ui()

    def _build_ui(self):
        root = QVBoxLayout(self)
        root.setContentsMargins(26, 20, 26, 18)
        root.setSpacing(12)
        head = QHBoxLayout()
        head.addWidget(make_title("Resultado da análise", "title"))
        head.addStretch()
        btn = make_icon_button("arrow-left", "Nova análise", "btnGhost")
        btn.clicked.connect(self.solicitou_nova.emit)
        head.addWidget(btn)
        root.addLayout(head)
        root.addWidget(label(self.resultado["interpretacao"], 12, "#fbbf24"))
        content = QScrollArea()
        content.setWidgetResizable(True)
        content.setFrameShape(QFrame.NoFrame)
        body = QWidget()
        columns = QHBoxLayout(body)
        columns.setContentsMargins(0, 0, 0, 0)
        columns.setSpacing(18)
        left = QWidget()
        left.setFixedWidth(270)
        lv = QVBoxLayout(left)
        lv.setContentsMargins(0, 0, 0, 0)
        card = QFrame()
        card.setObjectName("card")
        cl = QVBoxLayout(card)
        cl.addWidget(label("Maior nota CVSS", 15, "#e2e8f0"))
        self.seletor_versao = QComboBox()
        self.seletor_versao.setObjectName("cvssVersion")
        for v in self.resultado["maximos_por_versao"]:
            self.seletor_versao.addItem(f"Versão CVSS {v}", v)
        tem_notas = bool(self.seletor_versao.count())
        if not tem_notas:
            self.seletor_versao.addItem("Sem avaliação CVSS recebida", None)
        self.seletor_versao.setEnabled(tem_notas)
        cl.addWidget(self.seletor_versao)
        self.gauge = ScoreGauge(self.resultado["cvss_maximo"])
        cl.addWidget(self.gauge, alignment=Qt.AlignCenter)
        self.origem = label("", 11)
        cl.addWidget(self.origem)
        lv.addWidget(card)
        r = self.resultado
        portas_abertas = sum(linha["total"] for linha in r["graficos_por_ip"]["portas"])
        ocorrencias_cve = len(r["cves_encontrados"])
        total_achados = len(r["detalhes"])
        portas_sinalizadas = sum(d.get("tipo") == "rede" for d in r["detalhes"])
        achados_locais = total_achados - ocorrencias_cve - portas_sinalizadas
        lv.addWidget(label(f"Total de achados técnicos: {total_achados}", 13, "#e2e8f0"))
        lv.addWidget(
            label(
                f"Ocorrências CVE: {ocorrencias_cve} · Portas sinalizadas: {portas_sinalizadas}"
                f" · Observações locais: {achados_locais}",
                12,
            )
        )
        cobertura = (
            "N/D" if r["cobertura_portas_pct"] is None else f"{r['cobertura_portas_pct']:g}%"
        )
        for titulo, valor in [
            ("Portas abertas observadas", portas_abertas),
            ("Identificadores CVE distintos", r["cves_unicos"]),
            ("Hosts descobertos", r["total_hosts"]),
            ("Coletas de portas concluídas", r["hosts_concluidos"]),
            ("Coletas de portas com falha", r["hosts_falha"]),
            ("Cobertura de portas", cobertura),
        ]:
            lv.addWidget(label(f"{titulo}: {valor}", 12))
        cont_achados = r["contagens_achados"]
        self.resumo_achados = label(
            " · ".join(f"{ROTULOS[s]}: {cont_achados[s]}" for s in ORDEM), 11
        )
        lv.addWidget(self.resumo_achados)
        lv.addWidget(label("Somente candidatos CVE", 12, "#e2e8f0"))
        cont = r["contagens_cve"]
        self.resumo_cves = label(
            (
                " · ".join(f"{ROTULOS[s]}: {cont[s]}" for s in ORDEM)
                if r["cves_encontrados"]
                else "Nenhum CVE recuperado; confira o estado das consultas NVD."
            ),
            11,
        )
        lv.addWidget(self.resumo_cves)
        nr = r["nvd_resumo"]
        lv.addWidget(
            label(
                f"Consultas NVD: {nr['concluidas']} concluídas · {nr['falhas']} falhas · {nr['sem_cpe']} sem CPE · {nr['servicos_sem_versao']} serviço(s) sem produto/versão",
                11,
            )
        )
        lv.addStretch()
        columns.addWidget(left)
        right = QWidget()
        rv = QVBoxLayout(right)
        rv.setContentsMargins(0, 0, 0, 0)
        self.titulo_grafico = label("Achados técnicos por IP", 17, "#e2e8f0")
        rv.addWidget(self.titulo_grafico)
        self.seletor_grafico = QComboBox()
        self.seletor_grafico.setObjectName("cvssVersion")
        for titulo, modo in [
            ("Achados técnicos", "achados"),
            ("Portas abertas", "portas"),
            ("Somente CVEs", "cves"),
        ]:
            self.seletor_grafico.addItem(titulo, modo)
        rv.addWidget(self.seletor_grafico)
        self.legenda_grafico = QLabel()
        self.legenda_grafico.setWordWrap(True)
        rv.addWidget(self.legenda_grafico)
        self.barras = BarrasPorIP(r["graficos_por_ip"]["achados"], modo="achados")
        rv.addWidget(self.barras)
        self.nota_grafico = label("", 11)
        rv.addWidget(self.nota_grafico)
        self.seletor_grafico.currentIndexChanged.connect(self._mudar_grafico)
        self._mudar_grafico()
        btn_diagnostico = make_icon_button("info", "Diagnóstico NVD e cobertura", "btnGhost")
        btn_diagnostico.clicked.connect(self._mostrar_diagnostico)
        rv.addWidget(btn_diagnostico)
        rv.addWidget(label("Candidatos e observações técnicas", 17, "#e2e8f0"))
        detalhes = sorted(
            r["detalhes"],
            key=lambda d: ORDEM.index(d["severidade"]) if d["severidade"] in ORDEM else 9,
        )
        for item in detalhes[:60]:
            frame = QFrame()
            frame.setObjectName("card")
            fl = QVBoxLayout(frame)
            fl.addWidget(
                label(item.get("titulo", ""), 13, CORES.get(item["severidade"], "#94a3b8"))
            )
            if item.get("tipo") == "cve":
                fl.addWidget(
                    label(
                        f"Candidato a validar · CVSS {item.get('cvss_versao') or 'N/D'}: {texto_nota(item['score'])}",
                        11,
                    )
                )
            fl.addWidget(label((item.get("descricao") or "")[:380], 11))
            fl.addWidget(label(acao(item), 11, "#7dd3fc"))
            rv.addWidget(frame)
        if len(detalhes) > 60:
            rv.addWidget(
                label(
                    f"{len(detalhes)-60} item(ns) adicional(is) disponíveis no detalhamento e no PDF.",
                    11,
                )
            )
        if not detalhes:
            rv.addWidget(
                label("Nenhum achado observado. Verifique a cobertura e o perfil utilizado.", 12)
            )
        rv.addStretch()
        columns.addWidget(right, 1)
        content.setWidget(body)
        root.addWidget(content, 1)
        foot = QHBoxLayout()
        self.btn_inventario = make_icon_button("server", "Inventário e detalhes", "btnGhost")
        self.btn_inventario.clicked.connect(self._mostrar_inventario)
        foot.addWidget(self.btn_inventario)
        foot.addStretch()
        self.btn_pdf = make_icon_button("file-text", "Gerar relatório PDF", "btnPrimary")
        self.btn_pdf.clicked.connect(self.solicitou_gerar_pdf.emit)
        foot.addWidget(self.btn_pdf)
        root.addLayout(foot)
        self.seletor_versao.currentIndexChanged.connect(self._mudar_versao)
        self._mudar_versao()

    def _mudar_grafico(self, *_):
        modo = self.seletor_grafico.currentData() or "achados"
        c = configuracao_grafico(modo)
        self.titulo_grafico.setText(c["titulo"])
        self.legenda_grafico.setText(
            " &nbsp; ".join(
                f'<span style="color:{c["cores"][s]}">■ {c["rotulos"][s]}</span>'
                for s in c["chaves"]
            )
        )
        self.barras.set_dados(self.resultado["graficos_por_ip"][modo], modo)
        nota = c["nota"]
        if modo == "achados":
            nota = (
                "Cada barra conta ocorrências CVE, portas sinalizadas por regras e observações locais. "
                "Confira todas as portas detectadas em Portas abertas. "
                "* indica contagem observada em coleta parcial."
            )
        self.nota_grafico.setText(nota)

    def _mudar_versao(self, *_):
        a = self.resultado["maximos_por_versao"].get(self.seletor_versao.currentData())
        self.gauge.set_avaliacao(a)
        self.origem.setText(
            (
                f"{a['id']} · {a['host']}:{a.get('porta','?')}\nFonte: {a['fonte']}\nVetor: {a.get('vetor') or 'Não informado'}"
            )
            if a
            else "Sem CVEs com avaliação numérica disponível. Consulte portas, achados técnicos e avisos de coleta; isso não representa nota zero."
        )

    def _mostrar_diagnostico(self):
        dialogo = DialogoDiagnostico(self.resultado, self.hosts, self)
        dialogo.exec()
        dialogo.deleteLater()

    def _mostrar_inventario(self):
        dialogo = DialogoInventario(self.resultado, self.hosts, self)
        dialogo.exec()
        dialogo.deleteLater()
