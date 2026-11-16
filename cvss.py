"""Preserva avaliações publicadas. Não calcula um score de risco da rede."""

import math

VERSOES = ("4.0", "3.1", "3.0", "2.0")
ROTULOS = {
    "critica": "Crítica",
    "alta": "Alta",
    "media": "Média",
    "baixa": "Baixa",
    "nenhuma": "Nenhuma",
    "sem_nota": "Sem nota",
}
CORES = {
    "critica": "#dc2626",
    "alta": "#f97316",
    "media": "#eab308",
    "baixa": "#3b82f6",
    "nenhuma": "#14b8a6",
    "sem_nota": "#94a3b8",
}


def campo(obj, nome, default=None):
    return obj.get(nome, default) if isinstance(obj, dict) else getattr(obj, nome, default)


def nota_valida(valor):
    if valor is None or isinstance(valor, bool):
        return None
    try:
        numero = float(valor)
    except (ValueError, TypeError):
        return None
    return numero if math.isfinite(numero) and 0 <= numero <= 10 else None


def severidade(nota, versao):
    nota = nota_valida(nota)
    if nota is None or versao not in VERSOES:
        return "sem_nota"
    if versao == "2.0":
        return "alta" if nota >= 7 else "media" if nota >= 4 else "baixa"
    return (
        "critica"
        if nota >= 9
        else "alta" if nota >= 7 else "media" if nota >= 4 else "baixa" if nota > 0 else "nenhuma"
    )


def _prioridade(a):
    # Política do projeto: Primary, depois NVD, depois ordem lexical estável.
    return (
        0 if a.get("tipo", "").lower() == "primary" else 1,
        0 if a.get("fonte", "").lower() == "nvd@nist.gov" else 1,
        a.get("fonte", "").lower(),
        a.get("vetor") or "",
        -a["score"],
    )


def extrair_avaliacoes(cve):
    avaliacoes = []
    metrics = campo(cve, "metrics", {}) or {}
    for chave, versao in [
        ("cvssMetricV40", "4.0"),
        ("cvssMetricV4", "4.0"),
        ("cvssMetricV31", "3.1"),
        ("cvssMetricV30", "3.0"),
        ("cvssMetricV2", "2.0"),
    ]:
        for m in campo(metrics, chave, []) or []:
            data = campo(m, "cvssData", {}) or {}
            score = nota_valida(campo(data, "baseScore"))
            if score is None:
                continue
            avaliacoes.append(
                dict(
                    versao=versao,
                    score=score,
                    severidade=severidade(score, versao),
                    fonte=str(campo(m, "source", "") or "Não informada"),
                    tipo=str(campo(m, "type", "") or "Não informado"),
                    vetor=campo(data, "vectorString") or None,
                )
            )
    # Compatibilidade com objetos de bibliotecas e dados legados.
    for prefix, versao in [("v40", "4.0"), ("v31", "3.1"), ("v30", "3.0"), ("v2", "2.0")]:
        if any(a["versao"] == versao for a in avaliacoes):
            continue
        score = nota_valida(campo(cve, prefix + "score"))
        if score is not None:
            avaliacoes.append(
                dict(
                    versao=versao,
                    score=score,
                    severidade=severidade(score, versao),
                    fonte="Não informada",
                    tipo="Não informado",
                    vetor=campo(cve, prefix + "vector") or None,
                )
            )
    return _deduplicar(avaliacoes)


def _deduplicar(avaliacoes):
    valores = {}
    for a in avaliacoes:
        valores[(a["versao"], a["fonte"], a["tipo"], a["vetor"], a["score"])] = a
    return sorted(valores.values(), key=lambda a: (VERSOES.index(a["versao"]), _prioridade(a)))


def por_versao(avaliacoes):
    resultado = {}
    for a in avaliacoes:
        if a.get("versao") not in VERSOES or nota_valida(a.get("score")) is None:
            continue
        v = a["versao"]
        if v not in resultado or _prioridade(a) < _prioridade(resultado[v]):
            resultado[v] = a
    return resultado


def selecionar(avaliacoes):
    notas = por_versao(avaliacoes)
    return next((notas[v] for v in VERSOES if v in notas), None)


def normalizar_candidato(cve):
    c = dict(cve)
    avaliacoes = list(c.get("cvss_avaliacoes") or [])
    if not avaliacoes and c.get("cvss_versao") in VERSOES:
        score = nota_valida(c.get("score"))
        if score is not None:
            avaliacoes = [
                dict(
                    versao=c["cvss_versao"],
                    score=score,
                    severidade=severidade(score, c["cvss_versao"]),
                    fonte=c.get("cvss_fonte") or "Não informada",
                    tipo="Não informado",
                    vetor=c.get("cvss_vetor") or None,
                )
            ]
    avaliacoes = _deduplicar(avaliacoes)
    principal = selecionar(avaliacoes)
    c.update(
        cvss_avaliacoes=avaliacoes,
        score=principal["score"] if principal else None,
        severidade=principal["severidade"] if principal else "sem_nota",
        cvss_versao=principal["versao"] if principal else None,
        cvss_fonte=principal["fonte"] if principal else None,
        cvss_vetor=principal["vetor"] if principal else None,
    )
    return c


def texto_nota(nota):
    return "Sem nota" if nota is None else f"{nota:.1f}".replace(".", ",")
