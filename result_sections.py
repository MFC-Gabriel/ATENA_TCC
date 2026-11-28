"""Dados de gráficos compartilhados entre painel e PDF."""

import ipaddress
from cvss import CORES, ROTULOS

ORDEM = ("critica", "alta", "media", "baixa", "nenhuma", "sem_nota")
MODOS = ("achados", "portas", "cves")


def configuracao_grafico(modo="achados"):
    if modo not in MODOS:
        raise ValueError("Tipo de gráfico inválido.")
    return dict(
        modo=modo,
        titulo={
            "achados": "Registros técnicos por IP",
            "portas": "Portas abertas por IP",
            "cves": "Candidatos CVE por IP",
        }[modo],
        eixo={
            "achados": "Quantidade de registros técnicos",
            "portas": "Portas abertas observadas",
            "cves": "Ocorrências CVE por equipamento, protocolo e porta",
        }[modo],
        chaves=("abertas",) if modo == "portas" else ORDEM,
        cores={"abertas": "#3b82f6"} if modo == "portas" else CORES,
        rotulos={"abertas": "Portas abertas"} if modo == "portas" else ROTULOS,
        nota={
            "achados": "Conta observações de portas, candidatos CVE e achados da máquina local. Um serviço pode aparecer em mais de um registro. A nota CVSS é exibida separadamente.",
            "portas": "Conta as portas abertas observadas em cada equipamento. Revise quais serviços precisam estar acessíveis.",
            "cves": "Conta cada associação entre uma CVE, um equipamento e uma porta por protocolo. Confira a aplicabilidade no boletim. N/D indica que a contagem não está disponível.",
        }[modo]
        + " * indica contagem em coleta parcial.",
    )


def estado_ip(host):
    if host.get("somente_local"):
        return "Somente verificações locais"
    if host.get("status_portas") != "concluido":
        return "Portas não concluídas"
    return {
        "concluido": "Consulta NVD concluída",
        "nao_aplicavel": "NVD dispensada no perfil Rápido",
        "sem_servicos": "Sem portas abertas no escopo",
        "parcial": "Consulta NVD parcial",
        "nao_verificado": "CPE não verificado",
        "falha": "Falha na consulta NVD",
    }.get(host.get("status_nvd"), "NVD não verificada")


def _ordem_ip(ip):
    try:
        return (0, int(ipaddress.IPv4Address(ip)))
    except ValueError:
        return (1, ip)


def linhas_por_ip(hosts, ocorrencias, detalhes=(), modo="cves", status_local="nao_verificado"):
    config = configuracao_grafico(modo)
    inventario = {h["ip"]: h for h in hosts}
    registros = ocorrencias if modo == "cves" else detalhes
    if modo == "achados":
        for d in registros:
            if d.get("host") and d["host"] not in inventario:
                inventario[d["host"]] = dict(
                    ip=d["host"], portas=[], somente_local=True, status_local=status_local
                )
    linhas = []
    for ip, h in inventario.items():
        valores = {s: 0 for s in config["chaves"]}
        if modo == "portas":
            valores["abertas"] = len(
                {(p.get("proto", "tcp"), p["porta"]) for p in h.get("portas", [])}
            )
        else:
            for d in registros:
                if d.get("host") == ip:
                    sev = d.get("severidade", "sem_nota")
                    valores[sev if sev in valores else "sem_nota"] += 1
        if h.get("somente_local"):
            medido = h.get("status_local") == "concluido"
            estado = "Verificações locais" if medido else "Verificações locais parciais"
        elif modo == "portas":
            medido = h.get("status_portas") == "concluido"
            estado = "Coleta de portas concluída" if medido else "Coleta de portas parcial"
        elif modo == "cves":
            medido = h.get("status_portas") == "concluido" and h.get("status_nvd") in (
                "concluido",
                "sem_servicos",
            )
            estado = estado_ip(h)
        else:
            medido = h.get("status_portas") == "concluido"
            estado = "Portas concluídas" if medido else "Portas parciais"
            if h.get("status_nvd") == "nao_aplicavel":
                estado += "; sem NVD"
            elif h.get("status_nvd") not in ("concluido", "sem_servicos"):
                estado += "; NVD pendente"
        total = sum(valores.values())
        linhas.append(
            dict(
                ip=ip,
                contagens=valores,
                total=total,
                estado=estado,
                medido=medido,
                valor_exibido=str(total) if medido else f"{total}*" if total else "N/D",
                portas_concluidas=h.get("status_portas") == "concluido",
            )
        )
    return sorted(linhas, key=lambda r: _ordem_ip(r["ip"]))


def resumo_versoes(resultado):
    return " | ".join(
        f"CVSS {v}: " + f"{a['score']:.1f}".replace(".", ",")
        for v, a in resultado.get("maximos_por_versao", {}).items()
    )


def acao(item):
    if item.get("tipo") == "cve":
        return "Conferir produto, versão, condições e correções no boletim do fornecedor."
    return "Revisar a configuração e a necessidade do serviço com o responsável pelo ambiente."
