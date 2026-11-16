"""Consulta do inventário e dos achados por equipamento."""

from collections import defaultdict

from PySide6.QtWidgets import QCheckBox, QTabWidget, QVBoxLayout, QWidget

from cvss import ROTULOS, texto_nota
from orientacoes_lgpd import descrever_efeito_cve
from ui.detalhes import DialogoDetalhes, criar_painel_texto
from ui.detalhes import cartao as _cartao, paragrafo as _paragrafo, rotulo_estado as _estado


TIPOS_FONTE = {"primary": "Primária", "secondary": "Secundária"}


class DialogoInventario(DialogoDetalhes):
    def __init__(self, resultado, hosts, parent=None):
        super().__init__("Inventário da análise", "Equipamentos", parent)
        self._hosts = {host["ip"]: host for host in hosts}
        self._cves = defaultdict(list)
        for candidato in resultado["cves_encontrados"]:
            self._cves[candidato["host"]].append(candidato)
        self._observacoes = defaultdict(list)
        for item in resultado["detalhes"]:
            if item.get("tipo") != "cve":
                self._observacoes[item["host"]].append(item)
        self._enderecos = [linha["ip"] for linha in resultado["graficos_por_ip"]["achados"]]
        local = resultado.get("cobertura", {}).get("local", {})
        self._ip_local = resultado.get("ip_local") or local.get("ip")

        for ip in self._enderecos:
            self.lista.addItem(f"{ip} · Local" if ip == self._ip_local else ip)
        self.abas = QTabWidget()
        self.abas.setObjectName("abasDetalhes")
        self.portas = criar_painel_texto("Portas e serviços")
        self.candidatos = criar_painel_texto("Candidatos CVE")
        self.observacoes = criar_painel_texto("Observações")
        aba_cves = QWidget()
        layout_cves = QVBoxLayout(aba_cves)
        layout_cves.setContentsMargins(0, 0, 0, 0)
        layout_cves.setSpacing(0)
        self.mostrar_original = QCheckBox("Mostrar descrição original da fonte")
        self.mostrar_original.setObjectName("descricaoOriginal")
        self.mostrar_original.toggled.connect(self._atualizar_candidatos)
        layout_cves.addWidget(self.mostrar_original)
        layout_cves.addWidget(self.candidatos, 1)
        self.abas.addTab(self.portas, "Portas e serviços")
        self.abas.addTab(aba_cves, "Candidatos CVE")
        self.abas.addTab(self.observacoes, "Observações")
        self.conteudo.addWidget(self.abas, 1)

        self.lista.currentRowChanged.connect(self._exibir_equipamento)
        if self._enderecos:
            self.lista.setCurrentRow(0)
        else:
            self.titulo.setText("Nenhum equipamento no inventário")
            self.cobertura.hide()
            self.abas.hide()
            self.conteudo.addStretch()

    def _exibir_equipamento(self, linha):
        if linha < 0:
            return
        ip = self._enderecos[linha]
        host = self._hosts.get(ip)
        self.titulo.setText(f"{ip} · Máquina local" if ip == self._ip_local else ip)
        if host is None:
            self.cobertura.setText("Verificações locais")
        else:
            self.cobertura.setText(
                f"Coleta de portas: {_estado(host.get('status_portas'))}   ·   "
                f"Consulta NVD: {_estado(host.get('status_nvd'))}"
            )
        self.portas.setHtml(self._portas_html(host))
        self._atualizar_candidatos()
        self.observacoes.setHtml(self._observacoes_html(self._observacoes[ip]))
        for texto in (self.portas, self.candidatos, self.observacoes):
            texto.verticalScrollBar().setValue(0)

    def _atualizar_candidatos(self):
        linha = self.lista.currentRow()
        if linha < 0:
            return
        ip = self._enderecos[linha]
        candidatos = self._cves[ip]
        self.mostrar_original.setVisible(
            any(c.get("descricao") and c["descricao"] != c.get("descricao_pt") for c in candidatos)
        )
        self.candidatos.setHtml(self._cves_html(self._hosts.get(ip), candidatos))

    def _portas_html(self, host):
        if host is None:
            return _paragrafo("Esta entrada reúne verificações da máquina local.")
        portas = host.get("portas", [])
        secoes = []
        if host.get("erro"):
            secoes.append(_paragrafo(host["erro"], "aviso"))
        if not portas:
            mensagem = (
                "Nenhuma porta aberta foi observada neste equipamento."
                if host.get("status_portas") == "concluido"
                else "A coleta de portas ficou incompleta. Confira o estado acima."
            )
            secoes.append(_paragrafo(mensagem))
        for porta in sorted(portas, key=lambda p: (p["porta"], p.get("proto", "tcp"))):
            servico = porta.get("servico") or "Serviço não identificado"
            titulo = f"{porta['porta']}/{porta.get('proto', 'tcp')} · {servico}"
            produto = porta.get("produto") or "Produto não identificado"
            versao = porta.get("versao") or "Versão não identificada"
            info = [_paragrafo(f"{produto} · {versao}")]
            consulta = porta.get("consulta_nvd")
            if consulta:
                estado = _estado(consulta.get("status"))
                cpe = consulta.get("cpe") or "Não resolvido"
                candidatos = consulta.get("candidatos")
                total = "N/D" if candidatos is None else candidatos
                info.append(_paragrafo(f"Consulta NVD: {estado} · Candidatos: {total}"))
                info.append(_paragrafo(f"CPE: {cpe}", "detalhe"))
                if consulta.get("motivo"):
                    info.append(_paragrafo(consulta["motivo"], "detalhe"))
                if consulta.get("erro"):
                    info.append(_paragrafo(consulta["erro"], "aviso"))
            elif host.get("status_nvd") == "nao_aplicavel":
                info.append(_paragrafo("Consulta NVD dispensada no perfil Rápido.", "detalhe"))
            elif not porta.get("produto") or not porta.get("versao"):
                info.append(
                    _paragrafo(
                        "Para a consulta à NVD, faltou identificar o produto ou a versão.",
                        "detalhe",
                    )
                )
            else:
                info.append(_paragrafo("Consulta NVD sem registro para este serviço.", "detalhe"))
            secoes.append(_cartao(titulo, "".join(info)))
        return "".join(secoes)

    def _cves_html(self, host, candidatos):
        if not candidatos:
            estado = (host or {}).get("status_nvd")
            mensagens = {
                "concluido": "Nenhum candidato CVE retornado pelas consultas deste equipamento.",
                "sem_servicos": "Nenhuma porta aberta foi observada para consulta à NVD.",
                "nao_aplicavel": "Consulta NVD dispensada no perfil Rápido.",
            }
            return _paragrafo(
                mensagens.get(estado, "Nenhum candidato CVE listado. Confira o estado da coleta acima.")
            )
        secoes = []
        for c in candidatos:
            porta = f"{c.get('porta', '?')}/{c.get('proto', 'tcp')}"
            descricao_pt = c.get("descricao_pt")
            original = c.get("descricao")
            if descricao_pt:
                info = [_paragrafo(descricao_pt)]
            else:
                info = [
                    "<h4>Resumo em português</h4>",
                    _paragrafo(descrever_efeito_cve(c)),
                ]
            if self.mostrar_original.isChecked() and original and original != descricao_pt:
                info.extend(("<h4>Descrição original</h4>", _paragrafo(original, "detalhe")))
            avaliacoes = c.get("cvss_avaliacoes", [])
            if avaliacoes:
                info.append("<h4>Avaliações CVSS publicadas</h4>")
            for a in avaliacoes:
                faixa = ROTULOS.get(a.get("severidade"), "Sem classificação")
                tipo = TIPOS_FONTE.get(str(a.get("tipo", "")).casefold(), "Não informado")
                info.append(
                    _paragrafo(
                        f"CVSS {a['versao']} · {texto_nota(a['score'])} / 10 · {faixa}\n"
                        f"Fonte: {a['fonte']} ({tipo})\n"
                        f"Vetor: {a.get('vetor') or 'Não informado'}",
                        "detalhe",
                    )
                )
            if not avaliacoes:
                info.append(_paragrafo("Sem nota CVSS publicada para este candidato.", "detalhe"))
            secoes.append(_cartao(f"{c['id']} · {porta}", "".join(info)))
        return "".join(secoes)

    def _observacoes_html(self, observacoes):
        if not observacoes:
            return _paragrafo("Nenhuma observação registrada para este equipamento.")
        grupos = (
            ("Portas sinalizadas", [item for item in observacoes if item.get("tipo") == "rede"]),
            ("Verificações locais", [item for item in observacoes if item.get("tipo") != "rede"]),
        )
        secoes = []
        for titulo, itens in grupos:
            if itens:
                secoes.append(f"<h4>{titulo}</h4>")
            for item in itens:
                secoes.append(
                    _cartao(item.get("titulo") or "Observação", _paragrafo(item.get("descricao") or ""))
                )
        return "".join(secoes)
