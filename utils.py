# utils.py - Inventário, síntese CVSS e validações

import socket
import ipaddress
from version import VERSION


# ──────────────────────────────────────────────
# PORTAS DE INTERESSE (valores legados não compõem o indicador CVSS)
# ──────────────────────────────────────────────

PORTAS_CRITICAS = {
    23: ("Telnet", 30, "Possível Telnet. Se confirmado, o protocolo não oferece criptografia."),
    21: ("FTP", 20, "Possível FTP. Confirme uso de TLS ou alternativa cifrada."),
    3389: ("RDP", 25, "Possível RDP. Confirme restrições de acesso e autenticação."),
    445: ("SMB", 25, "Possível serviço SMB; versão do protocolo e proteções exigem verificação."),
    1433: ("SQL Server", 20, "Possível banco de dados acessível no segmento avaliado."),
    3306: ("MySQL", 20, "Possível banco de dados acessível no segmento avaliado."),
    5900: ("VNC", 20, "Possível serviço VNC; autenticação não foi verificada."),
    25: ("SMTP", 10, "Possível serviço SMTP; a configuração de relay não foi testada."),
    110: ("POP3", 10, "Possível serviço de e-mail. Verifique uso de TLS e autenticação."),
    143: ("IMAP", 10, "Possível serviço de e-mail. Verifique uso de TLS e autenticação."),
}

PORTAS_MEDIAS = {
    80: ("HTTP", 8, "Possível serviço HTTP; confirme o uso de TLS e redirecionamento."),
    8080: ("HTTP-Alt", 8, "Possível serviço web alternativo; o uso de TLS não foi confirmado."),
    22: ("SSH", 5, "Possível SSH. Revise autenticação e restrições de acesso."),
    20: ("FTP-Data", 10, "Possível canal de dados FTP. Criptografia não foi verificada."),
}


# ──────────────────────────────────────────────
# Utilitários internos
# ──────────────────────────────────────────────


def _norm_sev(s) -> str:
    """Normaliza severidade para 'alta' / 'media' / 'baixa'."""
    if not s:
        return "media"
    s = str(s).lower().strip()
    if s in ("alta", "high", "critical", "critica", "crítica"):
        return "alta"
    if s in ("media", "medium", "moderate", "média"):
        return "media"
    if s in ("baixa", "low"):
        return "baixa"
    return "media"


# ──────────────────────────────────────────────
# Funções públicas
# ──────────────────────────────────────────────


def obter_ip_local() -> str:
    """Detecta automaticamente o IP local da máquina."""
    try:
        with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as sock:
            sock.connect(("8.8.8.8", 80))
            return sock.getsockname()[0]
    except Exception:
        return ""


def obter_range_rede(ip: str) -> str:
    """Retorna o range /24 da rede a partir de um IP."""
    try:
        rede = ipaddress.IPv4Network(f"{ip}/24", strict=False)
        return str(rede)
    except Exception:
        return ""


def validar_ip(ip: str) -> bool:
    try:
        ipaddress.IPv4Address(ip)
        return True
    except Exception:
        return False


def resumir_resultados(hosts, problemas_locais, cobertura=None, ip_local=None):
    """Conta evidências e máximos CVSS por versão. Nenhuma soma de penalidades."""
    from cvss import normalizar_candidato, por_versao, VERSOES
    from result_sections import linhas_por_ip, ORDEM

    detalhes, ocorrencias = [], []
    portas_vistas, cves_vistos = set(), set()
    for host in hosts:
        for p in host.get("portas", []):
            chave = (host["ip"], p.get("proto", "tcp"), p.get("porta"))
            if chave in portas_vistas:
                continue
            portas_vistas.add(chave)
            regra = PORTAS_CRITICAS.get(p.get("porta")) or PORTAS_MEDIAS.get(p.get("porta"))
            if regra:
                nome, _, motivo = regra
                detalhes.append(
                    dict(
                        tipo="rede",
                        severidade="alta" if p["porta"] in PORTAS_CRITICAS else "media",
                        titulo=f"Porta {p['porta']}/{nome} acessível em {host['ip']}",
                        descricao=motivo
                        + " Indício por porta; confirmar o serviço e sua configuração.",
                        host=host["ip"],
                        porta=p["porta"],
                        proto=p.get("proto", "tcp"),
                    )
                )
        for original in host.get("cves", []):
            chave = (
                original.get("id"),
                host["ip"],
                original.get("proto", "tcp"),
                original.get("porta"),
            )
            if chave in cves_vistos:
                continue
            cves_vistos.add(chave)
            c = normalizar_candidato(original)
            c.update(
                host=host["ip"],
                tipo="cve",
                titulo=f"{c.get('id', 'CVE?')} em {host['ip']}:{c.get('porta', '?')}",
                aplicabilidade=c.get("aplicabilidade") or "a_confirmar",
            )
            ocorrencias.append(c)
            detalhes.append(c)
    local_id = ip_local or (cobertura or {}).get("local", {}).get("ip") or "Máquina local"
    detalhes.extend(
        dict(p, host=p.get("host") or local_id, severidade=_norm_sev(p.get("severidade")))
        for p in problemas_locais
    )
    maximos = {}
    for c in ocorrencias:
        for v, a in por_versao(c["cvss_avaliacoes"]).items():
            atual = maximos.get(v)
            if atual is None or (a["score"], c["id"], c["host"]) > (
                atual["score"],
                atual["id"],
                atual["host"],
            ):
                maximos[v] = dict(a, id=c["id"], host=c["host"], porta=c.get("porta"))
    maximos = {v: maximos[v] for v in VERSOES if v in maximos}
    principal = next(iter(maximos.values()), None)
    concluidos = sum(h.get("status_portas") == "concluido" for h in hosts)
    cobertura = cobertura or {}
    checks = [cobertura.get(k, {}).get("status") for k in ("rede", "nvd", "local")]
    parcial = (
        not hosts
        or concluidos != len(hosts)
        or bool(cobertura.get("avisos"))
        or any(s not in ("concluido", "nao_aplicavel") for s in checks)
    )
    status = (
        "INCONCLUSIVO" if not hosts or not concluidos else "PARCIAL" if parcial else "CONCLUÍDO"
    )
    contagens = {s: sum(c["severidade"] == s for c in ocorrencias) for s in ORDEM}
    interpretacao = (
        f"{status}: consulte as etapas e limitações da coleta. "
        "CVSS descreve a gravidade dos candidatos, sujeitos a validação; não é risco da rede. "
        "Máximos são separados por versão, sem soma ou equivalência entre escalas."
    )
    consultas_nvd = cobertura.get("nvd", {}).get("consultas", [])
    resumo_nvd = dict(
        status=cobertura.get("nvd", {}).get("status", "nao_verificado"),
        consultas=len(consultas_nvd),
        concluidas=sum(q.get("status") == "concluido" for q in consultas_nvd),
        falhas=sum(q.get("status") == "falha" for q in consultas_nvd),
        sem_cpe=sum(q.get("status") == "nao_verificado" for q in consultas_nvd),
        servicos_sem_versao=cobertura.get("nvd", {}).get("servicos_sem_versao", 0),
    )
    return dict(
        versao_aplicacao=VERSION,
        versao_modelo_score="cvss-por-versao-1.3",
        cvss_maximo=principal,
        maximos_por_versao=maximos,
        score=principal["score"] if principal else None,
        classificacao=principal["severidade"] if principal else "sem_nota",
        status=status,
        cobertura=cobertura,
        parcial=parcial,
        interpretacao=interpretacao,
        detalhes=detalhes,
        cves_encontrados=ocorrencias,
        total_hosts=len(hosts),
        hosts_concluidos=concluidos,
        hosts_falha=len(hosts) - concluidos,
        cobertura_portas_pct=round(100 * concluidos / len(hosts), 1) if hosts else None,
        nvd_resumo=resumo_nvd,
        contagens_cve=contagens,
        cves_unicos=len({c["id"] for c in ocorrencias}),
        altas=[d for d in detalhes if d["severidade"] in ("critica", "alta")],
        medias=[d for d in detalhes if d["severidade"] == "media"],
        baixas=[d for d in detalhes if d["severidade"] == "baixa"],
        por_ip=linhas_por_ip(hosts, ocorrencias),
        graficos_por_ip={
            modo: linhas_por_ip(
                hosts,
                ocorrencias,
                detalhes,
                modo,
                cobertura.get("local", {}).get("status", "nao_verificado"),
            )
            for modo in ("achados", "portas", "cves")
        },
        contagens_achados={s: sum(d["severidade"] == s for d in detalhes) for s in ORDEM},
        ip_local=ip_local,
    )


def calcular_score(hosts, problemas_locais, cobertura=None):
    """Alias legado; retorna a síntese CVSS 1.3, sem o antigo score de 0 a 100."""
    return resumir_resultados(hosts, problemas_locais, cobertura)


def identificar_ip_no_alvo(faixa):
    import psutil

    rede = ipaddress.IPv4Network(faixa)
    try:
        ips = {
            a.address
            for enderecos in psutil.net_if_addrs().values()
            for a in enderecos
            if a.family == socket.AF_INET and ipaddress.IPv4Address(a.address) in rede
        }
    except (OSError, ValueError, psutil.Error):
        return None
    return next(iter(ips)) if len(ips) == 1 else None


def validar_rede(texto):
    """Faixa IPv4 /24 em espaço privado RFC1918, normalizada para endereço de rede."""
    try:
        rede = ipaddress.IPv4Network(texto.strip(), strict=False)
    except (ValueError, AttributeError) as exc:
        raise ValueError("Informe uma faixa IPv4 válida, como 192.168.1.0/24.") from exc
    privadas = [ipaddress.IPv4Network(n) for n in ("10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16")]
    if rede.prefixlen != 24 or not any(rede.subnet_of(n) for n in privadas):
        raise ValueError("Selecione uma única faixa IPv4 privada /24 autorizada.")
    return str(rede)
