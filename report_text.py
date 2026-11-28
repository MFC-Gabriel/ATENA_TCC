"""Textos em português para a apresentação de resultados no PDF."""

import re
from textwrap import shorten

from orientacoes_lgpd import descrever_efeito_cve


SERVICOS = {
    "domain": "DNS",
    "ftp": "Transferência de arquivos (FTP)",
    "ftp-data": "Canal de dados FTP",
    "http": "Serviço web (HTTP)",
    "http-alt": "Serviço web alternativo (HTTP)",
    "https": "Serviço web (HTTPS)",
    "ipp": "Impressão em rede (IPP)",
    "microsoft-ds": "Compartilhamento de arquivos (SMB)",
    "msrpc": "Chamada de procedimento remoto (RPC)",
    "ms-sql-s": "Banco de dados SQL Server",
    "ms-wbt-server": "Área de trabalho remota (RDP)",
    "netbios-ssn": "Sessão NetBIOS",
    "postgresql": "Banco de dados PostgreSQL",
    "smb": "Compartilhamento de arquivos (SMB)",
    "ssh": "Acesso remoto (SSH)",
    "tcpwrapped": "Identificação do serviço interrompida",
    "unknown": "Não identificado",
    "upnp": "Detecção de dispositivos (UPnP)",
    "wsdapi": "Serviços Web para dispositivos (WSD)",
    "ssl/http": "Serviço web com TLS",
}

CATEGORIAS_CWE = {
    "CWE-20": "validação inadequada de entradas",
    "CWE-22": "restrição inadequada de caminhos de arquivos",
    "CWE-77": "injeção em comandos",
    "CWE-78": "injeção em comandos do sistema operacional",
    "CWE-79": "injeção de scripts em páginas web (XSS)",
    "CWE-89": "injeção de SQL",
    "CWE-119": "operação fora dos limites de memória",
    "CWE-125": "leitura fora dos limites de memória",
    "CWE-190": "estouro de inteiro",
    "CWE-200": "exposição de informações sensíveis",
    "CWE-269": "gestão inadequada de privilégios",
    "CWE-287": "autenticação inadequada",
    "CWE-295": "validação inadequada de certificados",
    "CWE-306": "falta de autenticação em função crítica",
    "CWE-345": "verificação inadequada da autenticidade de dados",
    "CWE-347": "verificação inadequada de assinatura criptográfica",
    "CWE-352": "falsificação de requisições entre sites (CSRF)",
    "CWE-400": "consumo descontrolado de recursos",
    "CWE-416": "uso de memória após a liberação",
    "CWE-476": "acesso a uma referência nula",
    "CWE-787": "escrita fora dos limites de memória",
}


def resumir_texto(valor, limite=430):
    return shorten(str(valor or ""), width=limite, placeholder="...")


def nome_servico(valor):
    nome = str(valor or "").strip()
    return SERVICOS.get(nome.casefold(), nome or "Não identificado")


def descricao_cve_pt(cve):
    publicado = resumir_texto(cve.get("descricao_pt"))
    if publicado:
        return "Descrição publicada em português", publicado
    categorias = [
        f"{CATEGORIAS_CWE[codigo]} ({codigo})"
        for codigo in cve.get("cwes") or []
        if codigo in CATEGORIAS_CWE
    ]
    efeito = descrever_efeito_cve(cve)
    if categorias:
        efeito = f"O registro indica {', '.join(categorias)}. {efeito}"
    return "Resumo em português", resumir_texto(efeito)


def titulo_observacao(valor):
    titulo = str(valor or "Observação registrada")
    prefixo = "Perfis de firewall desativados: "
    if titulo.startswith(prefixo):
        perfis = {"domain": "Domínio", "public": "Público", "private": "Privado"}
        nomes = (nome.strip() for nome in titulo.removeprefix(prefixo).split(","))
        rotulos = ", ".join(perfis.get(nome.casefold(), nome) for nome in nomes)
        return f"Perfis de firewall desativados ({rotulos})"
    return titulo.replace(
        "Último hotfix registrado", "Última correção registrada"
    ).replace("escutando localmente", "em escuta local")


def descricao_observacao(valor):
    texto = str(valor or "").removesuffix(
        " Indício por porta; confirmar o serviço e sua configuração."
    )
    texto = texto.replace("configuração de relay", "retransmissão de mensagens")
    texto = texto.replace(
        "Indicador de recência, sem inventário de atualizações pendentes. Confirme no Windows Update.",
        "Confira no Windows Update se há correções pendentes.",
    )
    texto = re.sub(r";\s+(\w)", lambda trecho: ". " + trecho[1].upper(), texto)
    return resumir_texto(texto)
