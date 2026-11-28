# nvd_client.py
# Cliente isolado para consulta de CVEs na API 2.0 do NVD.

import json
import re
import os
import time
import urllib.error
import urllib.parse
import urllib.request
from typing import List, Dict, Optional, Tuple


_NVD_API_KEY = os.getenv("NVD_API_KEY", "").strip()
_CACHE: Dict[str, tuple] = {}
_CACHE_TTL = 3600
# Limites públicos da NVD: 5 requisições/30 s sem chave e 50/30 s com chave.
_INTERVALO_REQUISICAO = 0.6 if _NVD_API_KEY else 6
_ESPERA_NOVA_TENTATIVA = 6


# ──────────────────────────────────────────────
# Mapa de tradução: nome do Nmap → (vendor, product) para CPE 2.3
# Fonte: https://nvd.nist.gov/products/cpe/search
# ──────────────────────────────────────────────
# ──────────────────────────────────────────────
# Mapa CPE: nome Nmap → (vendor, product)
# Chaves multi-palavra têm prioridade sobre as de uma palavra.
# NUNCA use chaves genéricas como "httpd" ou "apache" — elas causam
# falsos positivos em produtos como "Microsoft HTTPAPI httpd".
# ──────────────────────────────────────────────
_CPE_MAP: Dict[str, Tuple[str, str]] = {
    # Multi-palavra (prioridade alta)
    "apache httpd": ("apache", "http_server"),
    "apache http server": ("apache", "http_server"),
    "apache tomcat": ("apache", "tomcat"),
    "microsoft iis": ("microsoft", "internet_information_services"),
    "microsoft rdp": ("microsoft", "remote_desktop_protocol"),
    "vsftpd server": ("vsftpd_project", "vsftpd"),
    "filezilla server": ("filezilla-project", "filezilla_server"),
    "samba smbd": ("samba", "samba"),
    # Uma palavra (só casam palavra inteira)
    "nginx": ("f5", "nginx"),
    "openssh": ("openbsd", "openssh"),
    "mysql": ("oracle", "mysql"),
    "mariadb": ("mariadb", "mariadb"),
    "postgresql": ("postgresql", "postgresql"),
    "mongodb": ("mongodb", "mongodb"),
    "redis": ("redis", "redis"),
    "samba": ("samba", "samba"),
    "vsftpd": ("vsftpd_project", "vsftpd"),
    "proftpd": ("proftpd", "proftpd"),
    "filezilla": ("filezilla-project", "filezilla_server"),
    "openssl": ("openssl", "openssl"),
    "php": ("php", "php"),
    "wordpress": ("wordpress", "wordpress"),
    "drupal": ("drupal", "drupal"),
    "joomla": ("joomla", "joomla"),
    "postfix": ("postfix", "postfix"),
    "exim": ("exim", "exim"),
    "tomcat": ("apache", "tomcat"),
    "dnsmasq": ("thekelleys", "dnsmasq"),
    "dropbear": ("dropbear_ssh_project", "dropbear_ssh"),
    "mini_httpd": ("acme", "mini_httpd"),
    "mini-httpd": ("acme", "mini_httpd"),
    "lighttpd": ("lighttpd", "lighttpd"),
}


def _produto_para_cpe(produto: str) -> Optional[Tuple[str, str]]:
    """
    Traduz nome de produto do Nmap para (vendor, product) de CPE 2.3.

    Estratégia em ordem:
      1. Casamento exato.
      2. Produto começa com uma chave multi-palavra.
      3. Palavra inteira do produto coincide com uma chave de uma palavra.
    """
    if not produto:
        return None
    chave = produto.lower().strip()

    # 1. Exato
    if chave in _CPE_MAP:
        return _CPE_MAP[chave]

    # 2. Prefixo: "apache httpd 2.4" começa com "apache httpd"
    for k, v in _CPE_MAP.items():
        if " " in k and chave.startswith(k + " "):
            return v

    # 3. Palavra inteira (evita "Microsoft HTTPAPI httpd" → apache)
    palavras = set(re.findall(r"[a-z0-9_]+", chave))
    for k, v in _CPE_MAP.items():
        if " " not in k and k in palavras:
            return v

    return None


def _formatar_cve(cve):
    from cvss import extrair_avaliacoes, normalizar_candidato, campo

    descricoes = campo(cve, "descriptions", []) or []
    descricao = next((campo(d, "value") for d in descricoes if campo(d, "lang") == "en"), None)
    if not descricao:
        descricao = campo(descricoes[0], "value", "") if descricoes else ""
    descricao_pt = next(
        (
            campo(d, "value")
            for d in descricoes
            if str(campo(d, "lang") or "").lower().replace("_", "-").split("-")[0] == "pt"
            and campo(d, "value")
        ),
        "",
    )
    cwes = set()
    for fraqueza in campo(cve, "weaknesses", []) or []:
        for item in campo(fraqueza, "description", []) or []:
            codigo = campo(item, "value")
            if isinstance(codigo, str) and re.fullmatch(r"CWE-\d+", codigo):
                cwes.add(codigo)
    identificador = campo(cve, "id")
    if not isinstance(identificador, str) or not re.fullmatch(r"CVE-\d{4}-\d{4,}", identificador):
        raise NvdError("Registro da NVD sem identificador CVE válido; consulta inconclusiva.")
    return normalizar_candidato(
        dict(
            id=identificador,
            descricao=descricao or "Sem descrição publicada.",
            descricao_pt=descricao_pt,
            cwes=sorted(cwes),
            cvss_avaliacoes=extrair_avaliacoes(cve),
        )
    )


class NvdError(RuntimeError):
    """Falha de consulta, diferente de uma consulta concluída sem resultados."""


# ──────────────────────────────────────────────
# Correlação por CPE (fluxo documentado da NVD)
#
# 1. O produto/versão detectado vira um nome CPE 2.3 candidato. A origem preferida
#    é o CPE informado pelo próprio Nmap (nmap-service-probes); o mapa interno
#    `_CPE_MAP` é só um complemento.
# 2. O candidato é validado no DICIONÁRIO CPE da NVD (nome exato). Sem entrada no
#    dicionário a NVD não consegue associar a versão a CVEs; o resultado é
#    "não verificado", nunca um palpite.
# 3. Os CVEs vêm da API com `cpeName` + `isVulnerable` (sem valor): a NVD avalia
#    as faixas de versão (versionStart/End) das suas declarações de aplicabilidade.
# ──────────────────────────────────────────────

_ROTA = "cpeName+isVulnerable"
_SEGURO = re.compile(r"[A-Za-z0-9._-]+")


# ──────────────────────────────────────────────
# CACHE EM DISCO (melhor esforço; falha de leitura/gravação nunca interrompe a consulta)
# Guarda apenas produto, versão, CPE e CVEs; nenhum dado da rede analisada.
# ──────────────────────────────────────────────
_CACHE_DISCO_TTL = 24 * 3600
_CACHE_DISCO_VERSAO = 1


def _arquivo_cache() -> str:
    base = (
        os.getenv("LOCALAPPDATA")
        or os.getenv("XDG_CACHE_HOME")
        or os.path.join(os.path.expanduser("~"), ".cache")
    )
    return os.path.join(base, "Atena", "cache_nvd.json")


def _chave_disco(chave) -> str:
    return json.dumps(list(chave), ensure_ascii=False)


def _carregar_cache_disco() -> dict:
    try:
        with open(_arquivo_cache(), "r", encoding="utf-8") as arquivo:
            dados = json.load(arquivo)
        if dados.get("versao") == _CACHE_DISCO_VERSAO and isinstance(dados.get("itens"), dict):
            return dados["itens"]
    except (OSError, ValueError, AttributeError):
        pass
    return {}


def _ler_cache_disco(chave):
    item = _carregar_cache_disco().get(_chave_disco(chave))
    try:
        if item and time.time() - item["ts"] < _CACHE_DISCO_TTL:
            return item["cves"], item["diagnostico"]
    except (KeyError, TypeError):
        pass
    return None


def _gravar_cache_disco(chave, cves, diagnostico):
    caminho = _arquivo_cache()
    agora = time.time()
    try:
        itens = {
            k: v
            for k, v in _carregar_cache_disco().items()
            if isinstance(v, dict) and agora - v.get("ts", 0) < _CACHE_DISCO_TTL
        }
        itens[_chave_disco(chave)] = {"ts": agora, "cves": cves, "diagnostico": diagnostico}
        os.makedirs(os.path.dirname(caminho), exist_ok=True)
        temporario = caminho + ".tmp"
        with open(temporario, "w", encoding="utf-8") as arquivo:
            json.dump({"versao": _CACHE_DISCO_VERSAO, "itens": itens}, arquivo, ensure_ascii=False)
        os.replace(temporario, caminho)
    except (OSError, TypeError, ValueError):
        pass


def _pagina_api(recurso, parametros):
    """HTTPS oficial. Filtros booleanos da NVD são flags sem '=True'."""
    query = "&".join(
        urllib.parse.quote(k, safe="") if v is None else urllib.parse.urlencode({k: v})
        for k, v in parametros.items()
    )
    headers = {"Accept": "application/json", "User-Agent": "Atena/1.3.2"}
    if _NVD_API_KEY:
        headers["apiKey"] = _NVD_API_KEY
    request = urllib.request.Request(
        f"https://services.nvd.nist.gov/rest/json/{recurso}/2.0?{query}", headers=headers
    )
    for tentativa in range(2):
        # Também separa chamadas feitas em processos diferentes. O processo é
        # cancelável pelo chamador, inclusive durante esta espera.
        time.sleep(_INTERVALO_REQUISICAO if tentativa == 0 else _ESPERA_NOVA_TENTATIVA)
        try:
            with urllib.request.urlopen(request, timeout=25) as response:
                payload = json.load(response)
            if not isinstance(payload, dict) or payload.get("message"):
                raise NvdError("Resposta NVD inesperada; consulta inconclusiva.")
            return payload
        except urllib.error.HTTPError as exc:
            if tentativa == 0 and exc.code in (429, 502, 503, 504):
                continue
            detalhe = (exc.headers.get("message", "") or "").replace("\n", " ")[:220]
            raise NvdError(
                f"NVD HTTP {exc.code}. {detalhe} Consulta inconclusiva, não ausência de CVEs."
            ) from exc
        except (urllib.error.URLError, TimeoutError, OSError) as exc:
            if tentativa == 0:
                continue
            raise NvdError(
                f"Falha de conexão NVD ({type(exc).__name__}); confira internet, proxy e TLS. "
                "Consulta inconclusiva, não ausência de CVEs."
            ) from exc
        except (ValueError, UnicodeError) as exc:
            raise NvdError("NVD retornou conteúdo inválido; consulta inconclusiva.") from exc


def _itens_api(recurso, lista, **filtros):
    """Lê todas as páginas; resposta incompleta nunca vira lista vazia válida."""
    inicio, total_esperado = 0, None
    while True:
        dados = _pagina_api(recurso, dict(filtros, startIndex=inicio, resultsPerPage=2000))
        total = dados.get("totalResults")
        itens = dados.get(lista)
        if (
            type(total) is not int
            or total < 0
            or not isinstance(itens, list)
            or dados.get("startIndex") != inicio
            or (total_esperado is not None and total != total_esperado)
            or (not itens and inicio < total)
            or inicio + len(itens) > total
        ):
            raise NvdError("Paginação NVD incompleta ou inconsistente; consulta inconclusiva.")
        total_esperado = total
        for item in itens:
            if not isinstance(item, dict):
                raise NvdError("Registro NVD inválido; consulta inconclusiva.")
            yield item
        inicio += len(itens)
        if inicio >= total:
            return


def _cpe_nmap_para_par(cpe_nmap: Optional[str]) -> Optional[Tuple[str, str]]:
    """'cpe:/a:vendor:product[:versão]' (formato do Nmap) → (vendor, product). Só aplicações."""
    if not cpe_nmap:
        return None
    if cpe_nmap.startswith("cpe:/a:"):
        partes = cpe_nmap[len("cpe:/a:") :].split(":")
    elif cpe_nmap.startswith("cpe:2.3:a:"):
        partes = cpe_nmap[len("cpe:2.3:a:") :].split(":")
    else:
        return None
    if len(partes) < 2 or not all(_SEGURO.fullmatch(x) for x in partes[:2]):
        return None
    par = (partes[0].lower(), partes[1].lower())
    # Identificadores Dropbear legados; substituição atual confirmada no NVD.
    return {
        ("matt_johnston", "dropbear_ssh_server"): ("dropbear_ssh_project", "dropbear_ssh"),
        ("dropbear_project", "dropbear"): ("dropbear_ssh_project", "dropbear_ssh"),
    }.get(par, par)


def _variantes_versao(versao: str) -> List[Tuple[str, str]]:
    """(versão, update) em ordem de tentativa. '7.4p1' → ('7.4p1','*') e ('7.4','p1')."""
    if not versao or not versao.strip():
        return []
    v = versao.strip().split()[0]
    if not _SEGURO.fullmatch(v):
        return []
    variantes = [(v.lower(), "*")]
    m = re.fullmatch(r"(\d+(?:\.\d+)*)([A-Za-z]+\d*)", v)
    if m:
        variantes.append((m.group(1), m.group(2).lower()))
    # Sufixo de distribuição após hífen, ex.: '8.0.32-0ubuntu0.22.04.2' → '8.0.32'.
    base = re.match(r"(\d+(?:\.\d+)+)-", v)
    if base and (base.group(1).lower(), "*") not in variantes:
        variantes.append((base.group(1).lower(), "*"))
    return variantes


def _candidatos_cpe(produto: str, versao: str, cpe_nmap: Optional[str] = None) -> List[str]:
    """Nomes CPE 2.3 candidatos, do mais confiável (Nmap) ao complemento (mapa interno)."""
    pares = []
    for par in (_cpe_nmap_para_par(cpe_nmap), _produto_para_cpe(produto)):
        if par and par not in pares:
            pares.append(par)
    nomes = []
    for vendor, product in pares:
        for v, update in _variantes_versao(versao):
            nome = f"cpe:2.3:a:{vendor}:{product}:{v}:{update}:*:*:*:*:*:*"
            if nome not in nomes:
                nomes.append(nome)
    return nomes[:6]


def _resolver_cpe(candidatos):
    """Primeiro candidato com nome EXATO no dicionário CPE da NVD (ignora entradas descontinuadas)."""
    for nome in candidatos:
        for registro in _itens_api("cpes", "products", cpeMatchString=nome):
            item = registro.get("cpe", {})
            if not isinstance(item, dict):
                raise NvdError("Registro CPE inválido; consulta inconclusiva.")
            if item.get("deprecated", False):
                continue
            if str(item.get("cpeName", "")).lower() == nome.lower():
                return {"cpe": item["cpeName"]}
    return None


def _buscar_cves_por_cpe(cpe_name):
    # Somente dicionários simples atravessam o Pipe entre os processos.
    return [
        _formatar_cve(item.get("cve", {}))
        for item in _itens_api(
            "cves", "vulnerabilities", cpeName=cpe_name, isVulnerable=None, noRejected=None
        )
    ]


def consultar_cves(produto, versao, diagnostico=None, cancel_event=None, cpe_nmap=None):
    """Preserva os candidatos retornados pela NVD e suas avaliações publicadas.

    A NVD informa que a versão detectada está dentro de uma faixa afetada. Isso não
    comprova que o equipamento é vulnerável: condições de configuração/plataforma e
    correções aplicadas pelo fornecedor ou pela distribuição precisam ser conferidas.
    Produto sem CPE no dicionário da NVD fica "não verificado" (lista vazia, sem palpite).
    Falhas de API são propagadas e não são armazenadas no cache.
    """
    import copy
    from execution import check_cancel, run_job

    check_cancel(cancel_event)
    diagnostico = diagnostico if diagnostico is not None else {}
    if not produto or not versao or versao == "N/A":
        diagnostico.update(status="nao_verificado", motivo="Produto ou versão ausente.")
        return []
    chave = (produto.lower().strip(), versao.strip(), (cpe_nmap or "").strip())
    now = time.monotonic()
    if chave in _CACHE and now - _CACHE[chave][0] < _CACHE_TTL:
        diagnostico.update(copy.deepcopy(_CACHE[chave][2]), cache=True)
        return copy.deepcopy(_CACHE[chave][1])
    em_disco = _ler_cache_disco(chave)
    if em_disco:
        cves_disco, diagnostico_disco = em_disco
        _CACHE[chave] = (now, copy.deepcopy(cves_disco), copy.deepcopy(diagnostico_disco))
        diagnostico.update(copy.deepcopy(diagnostico_disco), cache=True)
        return copy.deepcopy(cves_disco)

    def concluir(cves, **info):
        diagnostico.update(
            rota=_ROTA,
            cache=False,
            referencia_utc=time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
            **info,
        )
        _CACHE[chave] = (now, copy.deepcopy(cves), copy.deepcopy(diagnostico))
        if info.get("candidatos_cpe"):  # só quando houve consulta à NVD
            _gravar_cache_disco(chave, cves, diagnostico)
        return cves

    candidatos = _candidatos_cpe(produto, versao, cpe_nmap)
    if not candidatos:
        return concluir(
            [],
            status="nao_verificado",
            candidatos_cpe=[],
            motivo="Sem CPE conhecido para o produto (nem pelo Nmap nem pelo mapa interno).",
        )
    resolvido = run_job(
        "nvd_client", "_resolver_cpe", (candidatos,), cancel_event=cancel_event, timeout=120
    )
    if not resolvido:
        return concluir(
            [],
            status="nao_verificado",
            candidatos_cpe=candidatos,
            motivo="Nenhum candidato existe no dicionário CPE da NVD; sem como associar CVEs.",
        )
    diagnostico.update(cpe=resolvido["cpe"], candidatos_cpe=candidatos, rota=_ROTA)
    raw = run_job(
        "nvd_client",
        "_buscar_cves_por_cpe",
        (resolvido["cpe"],),
        cancel_event=cancel_event,
        timeout=120,
    )
    unique = {}
    for formatted in raw:
        formatted.update(
            metodo_correlacao=_ROTA, cpe=resolvido["cpe"], aplicabilidade="candidato_por_cpe"
        )
        unique[formatted["id"]] = formatted
    # Preserva o inventário inteiro retornado pela consulta. O limite antigo de
    # cinco poderia esconder máximos de outra versão e distorcer as barras.
    cves = sorted(
        unique.values(), key=lambda c: (-(c["score"] if c["score"] is not None else -1), c["id"])
    )
    return concluir(
        cves,
        status="concluido",
        cpe=resolvido["cpe"],
        candidatos_cpe=candidatos,
        candidatos=len(unique),
        limite=None,
    )


def limpar_cache():
    _CACHE.clear()
    try:
        os.remove(_arquivo_cache())
    except OSError:
        pass
