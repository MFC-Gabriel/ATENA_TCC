# ui/tela_scan.py - Tela 4: progresso do scan

import re
import time
from threading import Event
from execution import ScanCancelled

from PySide6.QtCore import Qt, Signal, QThread, QTimer
from PySide6.QtWidgets import (
    QWidget,
    QVBoxLayout,
    QLabel,
    QPlainTextEdit,
    QProgressBar,
    QFrame,
)

from ui.widgets import (
    make_title,
    make_icon_button,
    make_hbox,
    make_vbox,
    svg_pixmap,
)


# ──────────────────────────────────────────────
# FASES
# ──────────────────────────────────────────────

FASES = [
    {"id": "descoberta", "label": "Descoberta", "cor": "#3b82f6"},
    {"id": "portas", "label": "Portas", "cor": "#10b981"},
    {"id": "cves", "label": "CVEs", "cor": "#8b5cf6"},
    {"id": "local", "label": "Análise Local", "cor": "#f97316"},
    {"id": "relatorio", "label": "Síntese CVSS", "cor": "#10b981"},
]

_COR_FASE = {f["id"]: f["cor"] for f in FASES}


# ──────────────────────────────────────────────
# REGEX PARA EXTRAÇÃO DO LOG
# ──────────────────────────────────────────────

_RE_HOSTS = re.compile(r"(\d+)\s+host", re.IGNORECASE)
_RE_PORTAS = re.compile(r":\s+(\d+)\s+porta", re.IGNORECASE)
_RE_CVE_PROG = re.compile(r"CVE\s+(\d+)/(\d+)", re.IGNORECASE)


def _detectar_fase(msg: str) -> str:
    low = msg.lower()
    if "consolidando cvss" in low or "relatório" in low or "relatorio" in low:
        return "relatorio"
    if (
        "análise local" in low
        or "analise local" in low
        or "configurações locais" in low
        or "configuracoes locais" in low
    ):
        return "local"
    if "consultando cves" in low or "cve " in low:
        return "cves"
    if low.startswith("analisando "):
        return "portas"
    if "descobrindo" in low or "host(s) encontrado" in low:
        return "descoberta"
    return ""


# ──────────────────────────────────────────────
# THREAD DE SCAN
# ──────────────────────────────────────────────


class ScanThread(QThread):
    progresso = Signal(str, int)
    concluido = Signal(dict, list)
    erro = Signal(str)

    def __init__(self, range_rede: str, nivel: str, parent=None):
        super().__init__(parent)
        self.range_rede = range_rede
        self.nivel = nivel
        self._cancelado = False
        self.cancel_event = Event()

    def cancelar(self):
        self._cancelado = True
        self.cancel_event.set()

    def run(self):
        try:
            from scanner_network import scan_rede
            from scanner_local import analisar_maquina_local
            from utils import resumir_resultados, identificar_ip_no_alvo

            def cb(msg: str, pct: int = None):
                if self._cancelado:
                    return
                self.progresso.emit(msg, pct if pct is not None else -1)

            cb(f"Nivel selecionado: {self.nivel.upper()}", 3)
            cb("Iniciando scan...", 3)

            diagnostico = {}
            inicio = time.monotonic()
            hosts = scan_rede(
                self.range_rede,
                nivel=self.nivel,
                callback_progresso=cb,
                cancel_event=self.cancel_event,
                diagnostico=diagnostico,
            )

            if self._cancelado:
                return

            problemas = analisar_maquina_local(
                callback_progresso=cb, cancel_event=self.cancel_event, diagnostico=diagnostico
            )

            if self._cancelado:
                return

            cb("Consolidando CVSS e cobertura...", 99)
            ip_local = identificar_ip_no_alvo(self.range_rede)
            diagnostico["local"]["ip"] = ip_local
            resultado = resumir_resultados(
                hosts, problemas, cobertura=diagnostico, ip_local=ip_local
            )
            from datetime import datetime, timezone

            resultado["execucao"] = {
                "faixa": self.range_rede,
                "perfil": self.nivel,
                "ip_local": ip_local,
                "referencia_utc": datetime.now(timezone.utc).isoformat(),
                "duracao_segundos": round(time.monotonic() - inicio, 2),
            }
            cb("Analise concluida!", 100)

            if not self._cancelado:
                self.concluido.emit(resultado, hosts)

        except ScanCancelled:
            return
        except Exception as e:
            if not self._cancelado:
                self.erro.emit(str(e))


# ──────────────────────────────────────────────
# INDICADOR DE FASES
# ──────────────────────────────────────────────


class IndicadorFases(QWidget):
    def __init__(self, parent=None):
        super().__init__(parent)
        self._steps = {}
        self._build()

    def _build(self):
        layout = make_hbox(self, spacing=0)
        layout.setContentsMargins(0, 0, 0, 0)

        for i, fase in enumerate(FASES):
            if i > 0:
                sep = QLabel("—")
                sep.setStyleSheet(
                    "color: #232a3a; font-size: 14px; padding: 0 8px;" "background: transparent;"
                )
                sep.setAlignment(Qt.AlignCenter)
                layout.addWidget(sep)

            step = QWidget()
            step_layout = make_hbox(step, spacing=6)

            dot = QLabel("●")
            dot.setStyleSheet("color: #232a3a; font-size: 12px; background: transparent;")
            step_layout.addWidget(dot)

            lbl = QLabel(fase["label"])
            lbl.setStyleSheet("color: #5a6478; font-size: 11px; background: transparent;")
            step_layout.addWidget(lbl)

            self._steps[fase["id"]] = {"dot": dot, "label": lbl, "cor": fase["cor"]}
            layout.addWidget(step)

    def set_fase(self, fase_id: str):
        if fase_id not in self._steps:
            return
        ids = [f["id"] for f in FASES]
        idx_atual = ids.index(fase_id)

        for i, fid in enumerate(ids):
            info = self._steps[fid]
            if i < idx_atual:
                info["dot"].setText("●")
                info["dot"].setStyleSheet(
                    "color: #10b981; font-size: 12px; background: transparent;"
                )
                info["label"].setStyleSheet(
                    "color: #8892a6; font-size: 11px; background: transparent;"
                )
            elif i == idx_atual:
                info["dot"].setText("●")
                info["dot"].setStyleSheet(
                    f"color: {info['cor']}; font-size: 14px; background: transparent;"
                )
                info["label"].setStyleSheet(
                    f"color: {info['cor']}; font-size: 11px; font-weight: 700;"
                    "background: transparent;"
                )
            else:
                info["dot"].setText("○")
                info["dot"].setStyleSheet(
                    "color: #232a3a; font-size: 12px; background: transparent;"
                )
                info["label"].setStyleSheet(
                    "color: #5a6478; font-size: 11px; background: transparent;"
                )


# ──────────────────────────────────────────────
# CARD DE CONTADOR
# ──────────────────────────────────────────────


class ContadorCard(QFrame):
    def __init__(self, icone: str, label: str, cor: str, parent=None):
        super().__init__(parent)
        self.setObjectName("card")
        self.setFixedHeight(72)

        layout = make_hbox(self, spacing=14)
        layout.setContentsMargins(16, 12, 16, 12)

        icon = QLabel()
        icon.setPixmap(svg_pixmap(icone, 24, cor))
        icon.setFixedSize(28, 28)
        icon.setStyleSheet("background: transparent;")
        layout.addWidget(icon)

        texts = QWidget()
        texts_layout = make_vbox(texts, spacing=2)

        self.valor = QLabel("0")
        self.valor.setStyleSheet(
            f"color: {cor}; font-size: 20px; font-weight: 700;" "background: transparent;"
        )
        texts_layout.addWidget(self.valor)

        lbl = QLabel(label)
        lbl.setStyleSheet(
            "color: #5a6478; font-size: 10px; letter-spacing: 0.5px;" "background: transparent;"
        )
        texts_layout.addWidget(lbl)

        layout.addWidget(texts, stretch=1)

    def set_valor(self, valor):
        self.valor.setText(str(valor))


# ──────────────────────────────────────────────
# TELA PRINCIPAL
# ──────────────────────────────────────────────


class TelaScan(QWidget):
    solicitou_concluido = Signal(dict, list)
    solicitou_cancelar = Signal()

    def __init__(self, range_rede: str, nivel: str, parent=None):
        super().__init__(parent)
        self.setObjectName("page")
        self.range_rede = range_rede
        self.nivel = nivel

        self._thread = None
        self._cancelado = False

        # Estado dos contadores
        self._n_hosts = 0
        self._n_portas = 0
        self._n_cves = 0

        # Fases
        self._fase_atual = ""

        # Tempo
        self._inicio = time.time()
        self._timer = QTimer(self)
        self._timer.timeout.connect(self._atualizar_tempo)

        self._build_ui()
        self._iniciar_scan()

    # ──────────────────────────────────────────────
    # LAYOUT
    # ──────────────────────────────────────────────

    def _build_ui(self):
        root = QVBoxLayout(self)
        root.setContentsMargins(50, 24, 50, 20)
        root.setSpacing(0)

        root.addStretch(1)

        # ── Header ──
        header = QWidget()
        header_layout = QVBoxLayout(header)
        header_layout.setSpacing(6)
        header_layout.setAlignment(Qt.AlignCenter)

        icon_lbl = QLabel()
        icon_lbl.setPixmap(svg_pixmap("scan-line", 44, "#10b981"))
        icon_lbl.setAlignment(Qt.AlignCenter)
        icon_lbl.setStyleSheet("background: transparent;")
        header_layout.addWidget(icon_lbl)

        title = make_title("Analisando sua rede...", "titleXL")
        title.setAlignment(Qt.AlignCenter)
        header_layout.addWidget(title)

        self.subtitle = make_title(
            "Isso pode levar alguns minutos. Por favor, aguarde.", "subtitle"
        )
        self.subtitle.setAlignment(Qt.AlignCenter)
        header_layout.addWidget(self.subtitle)

        root.addWidget(header)
        root.addSpacing(18)

        # ── Indicador de fases ──
        self.indicador = IndicadorFases()
        ind_row = QWidget()
        ind_layout = make_hbox(ind_row, spacing=0)
        ind_layout.setAlignment(Qt.AlignCenter)
        ind_layout.addWidget(self.indicador)
        root.addWidget(ind_row)
        root.addSpacing(16)

        # ── Contadores ──
        counters_row = QWidget()
        counters_layout = make_hbox(counters_row, spacing=12)

        self.card_hosts = ContadorCard("server", "HOSTS", "#3b82f6")
        self.card_portas = ContadorCard("network", "PORTAS", "#10b981")
        self.card_cves = ContadorCard("lock", "Consultas NVD", "#8b5cf6")

        counters_layout.addWidget(self.card_hosts, stretch=1)
        counters_layout.addWidget(self.card_portas, stretch=1)
        counters_layout.addWidget(self.card_cves, stretch=1)

        root.addWidget(counters_row)
        root.addSpacing(18)

        # ── Barra de progresso ──
        self.progress = QProgressBar()
        self.progress.setRange(0, 100)
        self.progress.setValue(0)
        self.progress.setTextVisible(False)
        self.progress.setFixedHeight(14)
        root.addWidget(self.progress)
        root.addSpacing(6)

        # ── Linha de info: pct + tempo ──
        info_row = QWidget()
        info_layout = make_hbox(info_row, spacing=0)

        self.lbl_pct = QLabel("0%")
        self.lbl_pct.setStyleSheet(
            "color: #10b981; font-size: 12px; font-weight: 700;" "background: transparent;"
        )
        info_layout.addWidget(self.lbl_pct)
        info_layout.addStretch(1)

        self.lbl_tempo = QLabel("00:00")
        self.lbl_tempo.setStyleSheet(
            "color: #8892a6; font-size: 12px; font-weight: 600;" "background: transparent;"
        )
        info_layout.addWidget(self.lbl_tempo)

        self.lbl_restante = QLabel("")
        self.lbl_restante.setStyleSheet("color: #5a6478; font-size: 11px; background: transparent;")
        info_layout.addWidget(self.lbl_restante)

        root.addWidget(info_row)
        root.addSpacing(10)

        # ── Log ──
        self.log = QPlainTextEdit()
        self.log.setObjectName("logBox")
        self.log.setReadOnly(True)
        self.log.setMinimumHeight(240)
        root.addWidget(self.log, stretch=1)
        root.addSpacing(14)

        # ── Botão Cancelar ──
        btn_row = QWidget()
        btn_layout = make_hbox(btn_row, spacing=10)
        btn_layout.setAlignment(Qt.AlignCenter)

        self.btn_cancelar = make_icon_button(
            "x", "Cancelar", "btnGhost", icon_size=14, icon_color="#ef4444"
        )
        self.btn_cancelar.setMinimumHeight(40)
        self.btn_cancelar.setMinimumWidth(140)
        self.btn_cancelar.setStyleSheet(
            "QPushButton#btnGhost {"
            "  border: 1px solid #3f1d1d;"
            "  color: #ef4444;"
            "  background: transparent;"
            "  border-radius: 10px;"
            "  padding: 11px 24px;"
            "  font-size: 13px;"
            "  font-weight: 600;"
            "}"
            "QPushButton#btnGhost:hover {"
            "  background-color: #3f1d1d;"
            "}"
        )
        self.btn_cancelar.clicked.connect(self._cancelar)
        btn_layout.addWidget(self.btn_cancelar)

        root.addWidget(btn_row)
        root.addStretch(1)

        # Timer para tempo decorrido
        self._timer.start(1000)

    # ──────────────────────────────────────────────
    # CONTROLE DO SCAN
    # ──────────────────────────────────────────────

    def _iniciar_scan(self):
        if self._cancelado or self._thread is not None:
            return
        self._pendente = None
        self._thread = ScanThread(self.range_rede, self.nivel, parent=self)
        self._thread.progresso.connect(self._on_progresso)
        self._thread.concluido.connect(self._on_concluido)
        self._thread.erro.connect(self._on_erro)
        self._thread.finished.connect(self._on_thread_finished)
        self._thread.start()

    def _cancelar(self):
        self._cancelado = True
        self.btn_cancelar.setEnabled(False)
        self.btn_cancelar.setText("Cancelando…")
        self._timer.stop()
        if self._thread and self._thread.isRunning():
            self._thread.cancelar()
        else:
            self.solicitou_cancelar.emit()

    def _on_thread_finished(self):
        self._timer.stop()
        if self._cancelado:
            self.solicitou_cancelar.emit()
        elif self._pendente:
            resultado, hosts = self._pendente
            self.solicitou_concluido.emit(resultado, hosts)

    # ──────────────────────────────────────────────
    # SLOTS
    # ──────────────────────────────────────────────

    def _on_progresso(self, msg: str, pct: int):
        if self._cancelado:
            return

        # 1. Timestamp
        agora = time.time()
        decorrido = int(agora - self._inicio)
        timestamp = f"[{decorrido // 60:02d}:{decorrido % 60:02d}]"

        # 2. Detecta mudança de fase
        fase = _detectar_fase(msg)
        if fase and fase != self._fase_atual:
            self._fase_atual = fase
            self.indicador.set_fase(fase)
            rotulo = next((f["label"].upper() for f in FASES if f["id"] == fase), "")
            self.log.appendPlainText("")
            self.log.appendPlainText(f"─── FASE · {rotulo} ───────────────────")

        # 3. Log com timestamp
        self.log.appendPlainText(f"{timestamp}  {msg}")
        self.log.verticalScrollBar().setValue(self.log.verticalScrollBar().maximum())

        # 4. Extrai contadores
        m = _RE_HOSTS.search(msg)
        if m and "host(s) encontrado" in msg.lower():
            self._n_hosts = int(m.group(1))
            self.card_hosts.set_valor(self._n_hosts)

        m = _RE_PORTAS.search(msg)
        if m:
            self._n_portas += int(m.group(1))
            self.card_portas.set_valor(self._n_portas)

        m = _RE_CVE_PROG.search(msg)
        if m:
            self._n_cves = int(m.group(1))
            self.card_cves.set_valor(self._n_cves)

        # 5. Progresso
        if pct >= 0:
            self.progress.setValue(pct)
            self.lbl_pct.setText(f"{pct}%")

    def _on_concluido(self, resultado: dict, hosts: list):
        if not self._cancelado:
            self._pendente = (resultado, hosts)

    def _on_erro(self, msg: str):
        if self._cancelado:
            return
        self._timer.stop()
        self.log.appendPlainText(f"ERRO: {msg}")
        self.lbl_pct.setText("Análise não concluída")
        self.btn_cancelar.setText("Voltar")

    # ──────────────────────────────────────────────
    # TEMPO
    # ──────────────────────────────────────────────

    def _atualizar_tempo(self):
        decorrido = int(time.time() - self._inicio)
        minutos = decorrido // 60
        segundos = decorrido % 60
        self.lbl_tempo.setText(f"{minutos:02d}:{segundos:02d}")

        pct = self.progress.value()
        if pct >= 5 and pct < 100:
            restante = int(decorrido * (100 - pct) / pct)
            r_min = restante // 60
            r_seg = restante % 60
            if r_min > 0:
                self.lbl_restante.setText(f"  ·  ~{r_min}min restantes")
            else:
                self.lbl_restante.setText(f"  ·  ~{r_seg}s restantes")
        elif pct >= 100:
            self.lbl_restante.setText("")
