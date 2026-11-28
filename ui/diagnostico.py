"""Cobertura da análise, consultas à NVD, verificações locais e avisos."""

from ui.detalhes import DialogoDetalhes, cartao, criar_painel_texto, paragrafo, rotulo_estado


NOMES_VERIFICACOES = {
    "portas_locais": "Portas em escuta na máquina local",
    "firewall": "Firewall do Windows",
    "ufw": "Firewall UFW",
    "shares": "Compartilhamentos do Windows",
    "samba": "Compartilhamentos Samba",
    "admins": "Contas administrativas",
    "hotfix": "Registro de atualizações do Windows",
}


class DialogoDiagnostico(DialogoDetalhes):
    def __init__(self, resultado, hosts, parent=None):
        super().__init__("Diagnóstico NVD e cobertura", "Etapas da análise", parent)
        self.resultado = resultado
        self.hosts = {host["ip"]: host for host in hosts}
        cobertura = resultado.get("cobertura", {})
        self.rede = cobertura.get("rede", {})
        self.nvd = cobertura.get("nvd", {})
        self.local = cobertura.get("local", {})
        self.avisos = cobertura.get("avisos", [])
        self.consultas = self.nvd.get("consultas", [])
        self.verificacoes = self.local.get("verificacoes", [])
        self.paginas = (
            ("Visão geral", self._visao_geral),
            ("Coleta de rede", self._coleta_rede),
            ("Consultas NVD", self._consultas_nvd),
            ("Máquina local", self._maquina_local),
            ("Avisos", self._avisos_coleta),
        )
        self.texto = criar_painel_texto("Detalhes do diagnóstico")
        self.texto.setObjectName("textoDiagnostico")
        self.conteudo.addWidget(self.texto, 1)
        for nome, _ in self.paginas:
            self.lista.addItem(nome)
        self.lista.currentRowChanged.connect(self._exibir_pagina)
        self.lista.setCurrentRow(0)

    def _exibir_pagina(self, indice):
        if indice < 0:
            return
        titulo, abrir_pagina = self.paginas[indice]
        subtitulo, html = abrir_pagina()
        self.titulo.setText(titulo)
        self.cobertura.setText(subtitulo)
        self.texto.setHtml(html)
        self.texto.verticalScrollBar().setValue(0)

    def _resumo_rede(self):
        r = self.resultado
        pct = r.get("cobertura_portas_pct")
        cobertura = "N/D" if pct is None else f"{pct:g}%".replace(".", ",")
        return (
            f"Equipamentos descobertos: {r.get('total_hosts', 0)}\n"
            f"Coletas de portas concluídas: {r.get('hosts_concluidos', 0)}"
            f" · Incompletas: {r.get('hosts_falha', 0)}\n"
            f"Cobertura de portas: {cobertura}"
        )

    def _resumo_nvd(self):
        resumo = self.resultado.get("nvd_resumo", {})
        if self.nvd.get("status") == "nao_aplicavel":
            return "Consulta à NVD dispensada no perfil Rápido."
        texto = (
            f"Consultas registradas: {resumo.get('consultas', len(self.consultas))}\n"
            f"Concluídas: {resumo.get('concluidas', 0)} · Falhas: {resumo.get('falhas', 0)}"
            f" · Sem verificação: {resumo.get('sem_cpe', 0)}"
        )
        sem_versao = self.nvd.get("servicos_sem_versao")
        if sem_versao is not None:
            texto += f"\nServiços sem produto ou versão: {sem_versao}"
        return texto

    def _visao_geral(self):
        concluidas = sum(v.get("status") == "concluido" for v in self.verificacoes)
        estado = (self.resultado.get("status") or "Não verificado").capitalize()
        blocos = (
            ("Coleta de rede", self.rede, self._resumo_rede()),
            ("Consultas NVD", self.nvd, self._resumo_nvd()),
            (
                "Máquina local",
                self.local,
                f"Verificações concluídas: {concluidas} de {len(self.verificacoes)} registradas",
            ),
        )
        html = "".join(
            cartao(titulo, paragrafo(f"Estado: {rotulo_estado(dados.get('status'))}\n{resumo}"))
            for titulo, dados, resumo in blocos
        )
        return f"Resultado da coleta: {estado} · Avisos registrados: {len(self.avisos)}", html

    def _coleta_rede(self):
        subtitulo = f"Estado da etapa: {rotulo_estado(self.rede.get('status'))}"
        faixa = self.rede.get("faixa") or self.resultado.get("execucao", {}).get("faixa")
        if faixa:
            subtitulo += f" · Faixa da coleta: {faixa}"
        html = [cartao("Cobertura de portas", paragrafo(self._resumo_rede()))]
        linhas = self.resultado.get("graficos_por_ip", {}).get("portas", [])
        for linha in linhas:
            ip = linha["ip"]
            host = self.hosts.get(ip, {})
            abertas = linha["valor_exibido"]
            if abertas.endswith("*"):
                abertas = f"{abertas[:-1]} (coleta parcial)"
            detalhes = [paragrafo(f"{linha['estado']}\nPortas abertas observadas: {abertas}")]
            for campo, rotulo in (("erro", "Coleta de portas"), ("erro_versoes", "Identificação de versões")):
                if host.get(campo):
                    detalhes.append(paragrafo(f"{rotulo}: {host[campo]}", "aviso"))
            html.append(cartao(ip, "".join(detalhes)))
        if not linhas:
            html.append(paragrafo("Nenhum equipamento consta na coleta de rede."))
        return subtitulo, "".join(html)

    def _consultas_nvd(self):
        subtitulo = f"Estado da etapa: {rotulo_estado(self.nvd.get('status'))}"
        html = [cartao("Cobertura das consultas", paragrafo(self._resumo_nvd()))]
        for consulta in self.consultas:
            produto = consulta.get("produto") or "Produto não identificado"
            versao = consulta.get("versao") or "Versão não identificada"
            candidatos = consulta.get("candidatos")
            cpe = consulta.get("cpe") or "Não resolvido"
            linhas = [
                f"Estado: {rotulo_estado(consulta.get('status'))}",
                f"Candidatos CVE: {'N/D' if candidatos is None else candidatos}",
                f"CPE na NVD: {cpe}",
            ]
            cpe_nmap = consulta.get("cpe_nmap")
            if cpe_nmap and cpe_nmap != cpe:
                linhas.append(f"CPE informado pelo Nmap: {cpe_nmap}")
            if consulta.get("referencia_utc"):
                linhas.append(f"Referência (UTC): {consulta['referencia_utc']}")
            if isinstance(consulta.get("cache"), bool):
                linhas.append(f"Resultado reutilizado do cache: {'Sim' if consulta['cache'] else 'Não'}")
            detalhes = [paragrafo("\n".join(linhas))]
            if consulta.get("motivo"):
                detalhes.append(paragrafo(consulta["motivo"], "detalhe"))
            if consulta.get("erro"):
                detalhes.append(paragrafo(f"Erro da consulta: {consulta['erro']}", "aviso"))
            html.append(cartao(f"{produto} · {versao}", "".join(detalhes)))
        if not self.consultas and self.nvd.get("status") != "nao_aplicavel":
            html.append(paragrafo("Nenhum registro de consulta à NVD nesta análise."))
        return subtitulo, "".join(html)

    def _maquina_local(self):
        subtitulo = f"Estado da etapa: {rotulo_estado(self.local.get('status'))}"
        if self.local.get("sistema"):
            subtitulo += f" · Sistema: {self.local['sistema']}"
        ip = self.local.get("ip") or self.resultado.get("ip_local")
        if ip:
            subtitulo += f" · IP: {ip}"
        html = []
        for verificacao in self.verificacoes:
            nome = verificacao.get("nome") or "Verificação local"
            titulo = NOMES_VERIFICACOES.get(nome, nome)
            detalhes = paragrafo(f"Estado: {rotulo_estado(verificacao.get('status'))}")
            if verificacao.get("erro"):
                detalhes += paragrafo(verificacao["erro"], "aviso")
            html.append(cartao(titulo, detalhes))
        if not html:
            html.append(paragrafo("Nenhuma verificação local registrada nesta análise."))
        return subtitulo, "".join(html)

    def _avisos_coleta(self):
        subtitulo = f"Avisos registrados: {len(self.avisos)}"
        if not self.avisos:
            return subtitulo, paragrafo("Nenhum aviso registrado nesta análise.")
        itens = "".join(f'<li>{paragrafo(aviso, "aviso")}</li>' for aviso in self.avisos)
        return subtitulo, cartao("Avisos da coleta", f"<ul>{itens}</ul>")
