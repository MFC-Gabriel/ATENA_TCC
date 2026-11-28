# scanner_network.py - Varredura de rede com Nmap + enriquecimento CVE + níveis

import threading
from concurrent.futures import ThreadPoolExecutor

import nmap
from execution import check_cancel, run_job, ScanCancelled
from utils import validar_rede
from utils import PORTAS_CRITICAS, PORTAS_MEDIAS
from nvd_client import consultar_cves


# ──────────────────────────────────────────────
# DEFINIÇÃO DOS NÍVEIS DE SCAN
# ──────────────────────────────────────────────
_PORTAS_RAPIDO_STR = "21,22,23,25,53,80,110,135,139,143,443,445,1433,3306,3389,5900,8080"

# O perfil Padrão é um superconjunto do Rápido.
_PORTAS_PADRAO_LISTA = sorted(
    set(list(PORTAS_CRITICAS.keys()) + list(PORTAS_MEDIAS.keys()) + [443, 8443])
    | {int(p) for p in _PORTAS_RAPIDO_STR.split(",")}
)
_PORTAS_PADRAO_STR = ",".join(str(p) for p in _PORTAS_PADRAO_LISTA)

NIVEIS = {
    "rapido": {
        "label": "Rápido",
        "portas": _PORTAS_RAPIDO_STR,
        "argumentos": "-sT -Pn --host-timeout 30s",
        "argumentos_versao": "-sT -sV -Pn --version-intensity 1 --host-timeout 30s",
        "timeout_processo": 50,
        "consultar_cve": False,
        "descricao": "Análise rápida de portas mais comuns. Sem consulta CVE.",
    },
    "padrao": {
        "label": "Padrão",
        "portas": _PORTAS_PADRAO_STR,
        "argumentos": "-sT -Pn --host-timeout 60s",
        "argumentos_versao": "-sT -sV -Pn --version-intensity 3 --host-timeout 60s",
        "timeout_processo": 80,
        "consultar_cve": True,
        "descricao": "Portas críticas + médias, com detecção de versão e consulta CVE.",
    },
    "completo": {
        "label": "Completo",
        "portas": None,
        "argumentos": "-sT -Pn --top-ports 1000 --host-timeout 180s",
        "argumentos_versao": "-sT -sV -Pn --version-intensity 5 --host-timeout 180s",
        "timeout_processo": 200,
        "consultar_cve": True,
        "descricao": "Top 1000 portas + versão profunda + CVE.",
    },
}

NIVEL_PADRAO = "padrao"

# Quantos hosts são analisados ao mesmo tempo (cada um roda seu próprio processo do Nmap).
_HOSTS_EM_PARALELO = 4


def _get_config_nivel(nivel: str) -> dict:
    return NIVEIS.get(nivel, NIVEIS[NIVEL_PADRAO])


def extrair_cpes_xml(xml) -> dict:
    """CPEs que o Nmap associou a cada serviço: {ip: {'tcp/22': ['cpe:/a:...', ...]}}.

    O python-nmap guarda só um CPE por serviço (o último, que pode ser de SO);
    aqui todos são lidos do XML original.
    """
    from xml.etree import ElementTree as ET

    if isinstance(xml, bytes):
        xml = xml.decode("utf-8", errors="replace")
    try:
        raiz = ET.fromstring(xml)
    except (ET.ParseError, TypeError, ValueError):
        return {}
    resultado = {}
    for host in raiz.findall("host"):
        ip = next(
            (a.get("addr") for a in host.findall("address") if a.get("addrtype") == "ipv4"), None
        )
        if not ip:
            continue
        for porta in host.findall("ports/port"):
            servico = porta.find("service")
            if servico is None:
                continue
            cpes = [c.text.strip() for c in servico.findall("cpe") if c.text and c.text.strip()]
            if cpes:
                resultado.setdefault(ip, {})[
                    f"{porta.get('protocol')}/{porta.get('portid')}"
                ] = cpes
    return resultado


def _cpe_aplicacao(porta: dict) -> str:
    """Primeiro CPE de aplicação ('cpe:/a:...') informado pelo Nmap para o serviço."""
    return next((c for c in porta.get("cpes", []) if c.startswith("cpe:/a:")), "")


def _nmap_scan(kwargs):
    scanner = nmap.PortScanner()
    resultado = scanner.scan(**kwargs)
    resultado["atena_cpes"] = extrair_cpes_xml(scanner.get_nmap_last_output())
    resultado["atena_coleta"] = evidencias_portas_xml(scanner.get_nmap_last_output())
    return resultado


def evidencias_portas_xml(xml):
    """Exige evidência das portas examinadas, inclusive fechadas/filtradas."""
    from xml.etree import ElementTree as ET

    try:
        raiz = ET.fromstring(xml)
    except (ET.ParseError, TypeError, ValueError):
        return {}
    esperadas = sum(
        int(s.get("numservices", "0"))
        for s in raiz.findall("scaninfo")
        if s.get("protocol") == "tcp"
    )
    evidencia = {}
    sucesso = raiz.find("runstats/finished")
    sucesso = sucesso is not None and sucesso.get("exit") == "success"
    for host in raiz.findall("host"):
        ip = next(
            (a.get("addr") for a in host.findall("address") if a.get("addrtype") == "ipv4"), None
        )
        if not ip:
            continue
        portas = host.find("ports")
        observadas = (
            (
                len({p.get("portid") for p in portas.findall("port") if p.get("protocol") == "tcp"})
                + sum(int(p.get("count", "0")) for p in portas.findall("extraports"))
            )
            if portas is not None
            else 0
        )
        concluido = bool(
            sucesso
            and esperadas > 0
            and portas is not None
            and observadas >= esperadas
            and host.get("timedout", "false") != "true"
        )
        evidencia[ip] = dict(concluido=concluido, esperadas=esperadas, observadas=observadas)
    return evidencia


def _completar_versoes(host, cfg, cancel_event):
    # A segunda coleta não pode apagar as portas já observadas na primeira.
    portas = ",".join(str(p["porta"]) for p in host["portas"] if p.get("proto", "tcp") == "tcp")
    result = run_job(
        "scanner_network",
        "_nmap_scan",
        ({"hosts": host["ip"], "ports": portas, "arguments": cfg["argumentos_versao"] + " -n"},),
        cancel_event=cancel_event,
        timeout=cfg["timeout_processo"],
    )
    data = result.get("scan", {}).get(host["ip"], {})
    for p in host["portas"]:
        info = data.get(p.get("proto", "tcp"), {}).get(p["porta"], {})
        if info.get("state") != "open":
            continue
        for campo in ("product", "version", "name"):
            if info.get(campo):
                p[{"product": "produto", "version": "versao", "name": "servico"}[campo]] = info[
                    campo
                ].strip()
        p["versao_completa"] = f"{p['produto']} {p['versao']}".strip() or "N/A"
        p["cpes"] = result.get("atena_cpes", {}).get(host["ip"], {}).get(
            f"{p.get('proto','tcp')}/{p['porta']}"
        ) or ([info["cpe"]] if info.get("cpe") else p.get("cpes", []))
    if not result.get("atena_coleta", {}).get(host["ip"], {}).get("concluido"):
        raise RuntimeError(
            "Identificação de versões sem evidência de conclusão; resultados parciais preservados."
        )
    host["status_versoes"] = "concluido"


def scan_rede(
    range_rede, nivel=NIVEL_PADRAO, callback_progresso=None, cancel_event=None, diagnostico=None
):
    range_rede = validar_rede(range_rede)
    if nivel not in NIVEIS:
        raise ValueError("Perfil de análise inválido.")
    cfg = NIVEIS[nivel]
    diag = diagnostico if diagnostico is not None else {}
    diag.update(
        rede={"status": "em_execucao", "faixa": range_rede, "perfil": nivel},
        nvd={
            "status": "nao_aplicavel" if not cfg["consultar_cve"] else "em_execucao",
            "consultas": [],
            "servicos_sem_versao": 0,
        },
        avisos=[],
    )

    def cb(msg, pct):
        check_cancel(cancel_event)
        if callback_progresso:
            callback_progresso(msg, pct)

    cb(f"Modo {cfg['label']}: descobrindo hosts em {range_rede}…", 5)
    discovery = run_job(
        "scanner_network",
        "_nmap_scan",
        ({"hosts": range_rede, "arguments": "-sn -n --host-timeout 10s"},),
        cancel_event=cancel_event,
        timeout=120,
    )
    alive = sorted(
        ip
        for ip, data in discovery.get("scan", {}).items()
        if data.get("status", {}).get("state") == "up"
    )
    cb(f"{len(alive)} host(s) encontrado(s).", 10)
    hosts = [{"ip": ip, "nome": ip, "portas": [], "ativo": True, "cves": []} for ip in alive]
    andamento = {"iniciados": 0, "concluidos": 0}
    trava = threading.Lock()

    def emitir(msg):
        # Emitido sob trava para que o percentual nunca regrida com hosts em paralelo.
        with trava:
            cb(msg, 10 + int(andamento["concluidos"] / max(len(alive), 1) * 58))

    def analisar(host):
        ip = host["ip"]
        avisos = []
        with trava:
            andamento["iniciados"] += 1
            numero = andamento["iniciados"]
        emitir(f"Analisando {ip} ({numero}/{len(alive)})…")
        kwargs = {"hosts": ip, "arguments": cfg["argumentos"] + " -n"}
        if cfg["portas"]:
            kwargs["ports"] = cfg["portas"]
        try:
            result = run_job(
                "scanner_network",
                "_nmap_scan",
                (kwargs,),
                cancel_event=cancel_event,
                timeout=cfg["timeout_processo"],
            )
            data = result.get("scan", {}).get(ip)
            if data is None or data.get("status", {}).get("state") != "up":
                raise RuntimeError("Host ausente na resposta de portas; possível timeout.")
            host["evidencia_portas"] = result.get("atena_coleta", {}).get(ip, {})
            host["nome"] = next((h["name"] for h in data.get("hostnames", []) if h.get("name")), ip)
            for proto in ("tcp", "udp"):
                for port, info in data.get(proto, {}).items():
                    if info.get("state") != "open":
                        continue
                    product, version = (
                        info.get("product", "").strip(),
                        info.get("version", "").strip(),
                    )
                    cpes = result.get("atena_cpes", {}).get(ip, {}).get(f"{proto}/{port}")
                    host["portas"].append(
                        {
                            "porta": port,
                            "proto": proto,
                            "servico": info.get("name", "desconhecido"),
                            "produto": product,
                            "versao": version,
                            "versao_completa": f"{product} {version}".strip() or "N/A",
                            "cpes": cpes or ([info["cpe"]] if info.get("cpe") else []),
                        }
                    )
            if not host["evidencia_portas"].get("concluido"):
                raise RuntimeError("XML sem evidência suficiente de conclusão da coleta de portas.")
            host["status_portas"] = "concluido"
            emitir(f"{ip}: {len(host['portas'])} porta(s) aberta(s)")
            host["status_versoes"] = "nao_aplicavel" if not host["portas"] else "concluido"
            if host["portas"] and any(not p["produto"] or not p["versao"] for p in host["portas"]):
                emitir(f"Identificando versões em {ip}…")
                try:
                    _completar_versoes(host, cfg, cancel_event)
                except ScanCancelled:
                    raise
                except Exception as exc:
                    host.update(status_versoes="falha", erro_versoes=str(exc))
                    avisos.append(
                        f"Versões de {ip}: identificação não concluída ({exc}); portas preservadas."
                    )

        except ScanCancelled:
            raise
        except Exception as exc:
            host.update(erro=str(exc), status_portas="falha")
            avisos.append(f"Portas de {ip}: coleta não concluída ({exc}).")
        with trava:
            andamento["concluidos"] += 1
        return avisos

    # Vários hosts por vez: o tempo total deixa de ser a soma dos tempos de cada host.
    # Os resultados e os avisos são reunidos na ordem original dos hosts.
    with ThreadPoolExecutor(max_workers=max(1, min(_HOSTS_EM_PARALELO, len(hosts)))) as pool:
        futuros = [pool.submit(analisar, host) for host in hosts]
        try:
            for futuro in futuros:
                diag["avisos"].extend(futuro.result())
        except BaseException:
            for futuro in futuros:
                futuro.cancel()
            raise
    diag["rede"]["status"] = (
        "parcial" if any(h.get("erro") or h.get("erro_versoes") for h in hosts) else "concluido"
    )
    diag["rede"]["hosts_descobertos"] = len(alive)
    diag["rede"]["hosts_concluidos"] = sum(h.get("status_portas") == "concluido" for h in hosts)
    diag["rede"]["hosts_falha"] = len(alive) - diag["rede"]["hosts_concluidos"]
    if not alive:
        diag["rede"]["status"] = "sem_hosts"
        diag["avisos"].append("Nenhum host respondeu à descoberta; cobertura de rede inconclusiva.")
    if cfg["consultar_cve"]:
        pairs = sorted(
            {
                (p["produto"], p["versao"], _cpe_aplicacao(p))
                for h in hosts
                for p in h["portas"]
                if p["produto"] and p["versao"]
            }
        )
        diag["nvd"]["servicos_sem_versao"] = sum(
            not (p["produto"] and p["versao"]) for h in hosts for p in h["portas"]
        )
        cache = {}
        for idx, (product, version, cpe) in enumerate(pairs, 1):
            check_cancel(cancel_event)
            cb(f"CVE {idx}/{len(pairs)}: {product} {version}…", 70 + int(idx / len(pairs) * 19))
            query = {"produto": product, "versao": version, "cpe_nmap": cpe}
            try:
                cache[product, version, cpe] = consultar_cves(
                    product, version, diagnostico=query, cancel_event=cancel_event, cpe_nmap=cpe
                )
            except ScanCancelled:
                raise
            except Exception as exc:
                query.update(status="falha", erro=str(exc))
                cache[product, version, cpe] = []
                diag["avisos"].append(
                    f"NVD indisponível para {product} {version}: {str(exc)[:300]}"
                )
            if query.get("status") == "nao_verificado":
                diag["avisos"].append(
                    f"NVD: {product} {version} não verificado ({query.get('motivo', 'sem detalhe')})"
                )
            diag["nvd"]["consultas"].append(query)
        for h in hosts:
            for p in h["portas"]:
                for cve in cache.get((p["produto"], p["versao"], _cpe_aplicacao(p)), []):
                    h["cves"].append(
                        dict(
                            cve,
                            host=h["ip"],
                            porta=p["porta"],
                            proto=p["proto"],
                            servico=p["servico"],
                            produto=p["produto"],
                            versao=p["versao"],
                        )
                    )
        diag["nvd"]["status"] = (
            "parcial"
            if any(q["status"] in ("falha", "nao_verificado") for q in diag["nvd"]["consultas"])
            or diag["nvd"]["servicos_sem_versao"]
            else "concluido"
        )
        if diag["nvd"]["servicos_sem_versao"]:
            diag["avisos"].append(
                f"{diag['nvd']['servicos_sem_versao']} serviço(s) aberto(s) sem produto/versão identificados pelo Nmap; não consultados na NVD."
            )
    else:
        cb("Modo rápido: consulta CVE desativada.", 89)
    consultas = {
        (q["produto"], q["versao"], q.get("cpe_nmap", "")): q for q in diag["nvd"]["consultas"]
    }
    for h in hosts:
        if h.get("status_portas") != "concluido":
            h["status_nvd"] = "nao_analisado"
            continue
        if not cfg["consultar_cve"]:
            h["status_nvd"] = "nao_aplicavel"
            continue
        estados = []
        for p in h["portas"]:
            q = consultas.get((p["produto"], p["versao"], _cpe_aplicacao(p)))
            p["consulta_nvd"] = (
                dict(q) if q else dict(status="nao_verificado", motivo="Produto ou versão ausente.")
            )
            estados.append(p["consulta_nvd"]["status"])
        h["status_nvd"] = (
            "sem_servicos"
            if not estados
            else "concluido" if all(e == "concluido" for e in estados) else "parcial"
        )
    cb("Scan de rede concluído.", 90)
    return hosts
