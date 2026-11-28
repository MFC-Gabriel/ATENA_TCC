"""Exporta os resultados da Atena em um relatório de segurança."""

from collections import defaultdict
from datetime import datetime, timezone
import re
from xml.sax.saxutils import escape

from PIL import Image as ImagemPIL
from reportlab.lib import colors
from reportlab.lib.enums import TA_CENTER
from reportlab.lib.pagesizes import A4
from reportlab.lib.styles import ParagraphStyle
from reportlab.pdfbase import pdfmetrics
from reportlab.pdfbase.ttfonts import TTFont
from reportlab.platypus import Image, KeepTogether, Paragraph, SimpleDocTemplate, Table, TableStyle

from charts import grafico_ip_png
from cvss import CORES, ROTULOS, texto_nota
from orientacoes_lgpd import agrupar_orientacoes
from report_fonts import FONTE_NEGRITO, FONTE_REGULAR
from report_text import descricao_cve_pt, descricao_observacao, nome_servico, titulo_observacao
from result_sections import MODOS, ORDEM, configuracao_grafico, estado_ip, linhas_por_ip
from version import VERSION


REGULAR = "AtenaSans"
NEGRITO = "AtenaSans-Bold"
pdfmetrics.registerFont(TTFont(REGULAR, str(FONTE_REGULAR)))
pdfmetrics.registerFont(TTFont(NEGRITO, str(FONTE_NEGRITO)))
pdfmetrics.registerFontFamily(REGULAR, normal=REGULAR, bold=NEGRITO)

TEXTO = colors.HexColor("#142331")
MUTED = colors.HexColor("#415567")
MARINHO = colors.HexColor("#143345")
VERDE = colors.HexColor("#086958")
VERDE_CLARO = colors.HexColor("#EBF5F2")
LINHA = colors.HexColor("#D8E2E8")
FUNDO = colors.HexColor("#F3F7F9")
LARGURA = A4[0] - 2 * 43 - 12
ID_CVE = re.compile(r"CVE-\d{4}-\d{4,}")
TIPOS_FONTE = {"primary": "Primária", "secondary": "Secundária"}


def _seguro(valor):
    texto = "" if valor is None else str(valor)
    return escape(re.sub(r"[\x00-\x08\x0b\x0c\x0e-\x1f]", "", texto))


def _estilos():
    corpo = ParagraphStyle("corpo", fontName=REGULAR, fontSize=10, leading=14, textColor=TEXTO)
    pequeno = ParagraphStyle(
        "pequeno", parent=corpo, fontSize=8.7, leading=12, textColor=MUTED,
    )
    return {
        "corpo": corpo,
        "titulo": ParagraphStyle(
            "titulo", parent=corpo, fontName=NEGRITO, fontSize=29, leading=34,
            spaceAfter=5, keepWithNext=True,
        ),
        "secao": ParagraphStyle(
            "secao", parent=corpo, fontName=NEGRITO, textColor=MARINHO,
            fontSize=16, leading=20, spaceBefore=17, spaceAfter=8, keepWithNext=True,
        ),
        "subtitulo": ParagraphStyle(
            "subtitulo", parent=corpo, fontName=NEGRITO, textColor=MARINHO,
            fontSize=11, leading=15, spaceBefore=10, spaceAfter=4, keepWithNext=True,
        ),
        "nota": ParagraphStyle("nota", parent=pequeno, spaceAfter=7),
        "celula": ParagraphStyle("celula", parent=pequeno, textColor=TEXTO),
        "metrica": ParagraphStyle("metrica", parent=pequeno, spaceBefore=3),
        "cabecalho": ParagraphStyle("cabecalho", parent=pequeno, fontName=NEGRITO),
        "faixa": ParagraphStyle("faixa", parent=corpo, textColor=colors.white),
        "marca": ParagraphStyle(
            "marca", parent=pequeno, fontName=NEGRITO, textColor=VERDE,
            spaceAfter=3, keepWithNext=True,
        ),
        "numero": ParagraphStyle(
            "numero", parent=corpo, fontName=NEGRITO, fontSize=21, leading=26, alignment=TA_CENTER,
        ),
        "legenda": ParagraphStyle("legenda", parent=pequeno, alignment=TA_CENTER),
        "nota_cvss": ParagraphStyle(
            "nota_cvss", parent=corpo, fontName=NEGRITO, textColor=VERDE,
            fontSize=29, leading=34, alignment=TA_CENTER,
        ),
    }


def _texto(valor, estilo):
    return Paragraph(_seguro(valor), estilo)


def _tabela(cabecalho, linhas, fracoes, e, faixa=None, dividir_linhas=0):
    dados = []
    comandos = [
        ("VALIGN", (0, 0), (-1, -1), "TOP"),
        ("LEFTPADDING", (0, 0), (-1, -1), 9),
        ("RIGHTPADDING", (0, 0), (-1, -1), 9),
        ("TOPPADDING", (0, 0), (-1, -1), 7),
        ("BOTTOMPADDING", (0, 0), (-1, -1), 7),
        ("BOX", (0, 0), (-1, -1), 0.5, LINHA),
    ]
    if faixa:
        dados.append([faixa] + [""] * (len(fracoes) - 1))
        comandos.append(("BACKGROUND", (0, 0), (-1, 0), MARINHO))
        if len(fracoes) > 1:
            comandos.append(("SPAN", (0, 0), (-1, 0)))
    if cabecalho:
        linha = len(dados)
        dados.append([_texto(c, e["cabecalho"]) for c in cabecalho])
        comandos.append(("BACKGROUND", (0, linha), (-1, linha), FUNDO))
        comandos.append(("LINEBELOW", (0, linha), (-1, linha), 0.5, LINHA))
    repetidas = len(dados)
    dados.extend(linhas)
    comandos.append(("LINEBELOW", (0, repetidas), (-1, -1), 0.4, LINHA))
    return Table(
        dados, colWidths=[LARGURA * fracao for fracao in fracoes],
        repeatRows=repetidas, splitInRow=dividir_linhas, style=TableStyle(comandos),
        hAlign="LEFT", spaceAfter=9,
    )


def _pagina(canvas, doc):
    canvas.saveState()
    esquerda = doc.leftMargin + 6
    direita = A4[0] - doc.rightMargin - 6
    if doc.page > 1:
        canvas.setFillColor(MARINHO)
        canvas.setFont(NEGRITO, 9)
        canvas.drawString(esquerda, A4[1] - 36, "ATENA")
        canvas.setFont(REGULAR, 9)
        canvas.drawRightString(direita, A4[1] - 36, "Relatório de segurança")
        canvas.setStrokeColor(LINHA)
        canvas.line(esquerda, A4[1] - 44, direita, A4[1] - 44)
    canvas.setStrokeColor(LINHA)
    canvas.line(esquerda, 39, direita, 39)
    canvas.setFillColor(MUTED)
    canvas.setFont(REGULAR, 8)
    canvas.drawString(esquerda, 25, f"Atena {VERSION}  |  Diagnóstico técnico orientativo")
    canvas.drawRightString(direita, 25, f"Página {doc.page}")
    canvas.restoreState()


def _momento_coleta(meta):
    valor = meta.get("referencia_utc")
    if not valor:
        return ""
    try:
        data = datetime.fromisoformat(str(valor).replace("Z", "+00:00"))
        if data.tzinfo:
            data = data.astimezone(timezone.utc)
        return data.strftime("Coleta em %d/%m/%Y às %H:%M UTC")
    except ValueError:
        return f"Coleta em {valor}"


def _metadados(resultado, e):
    meta = resultado.get("execucao") or {}
    perfil = meta.get("perfil") or "Não informado"
    perfil = {"rapido": "Rápido", "padrao": "Padrão", "completo": "Completo"}.get(perfil, perfil)
    duracao = meta.get("duracao_segundos")
    tempo = f"Duração de {duracao:g} s".replace(".", ",") if isinstance(duracao, (float, int)) else None
    estado = {
        "CONCLUÍDO": "Análise concluída", "PARCIAL": "Análise parcial",
        "INCONCLUSIVO": "Análise inconclusiva",
    }.get(str(resultado.get("status") or "").upper(), "Estado da análise indisponível")
    itens = [
        f"Perfil {perfil}", f"Rede {meta['faixa']}" if meta.get("faixa") else None,
        estado, _momento_coleta(meta), tempo,
    ]
    return _texto("  |  ".join(item for item in itens if item), e["nota"])


def _estado_nvd(resultado):
    status = (resultado.get("nvd_resumo") or {}).get("status")
    return status or (resultado.get("cobertura") or {}).get("nvd", {}).get("status")


def _resumo(resultado, hosts, graficos, e):
    detalhe = resultado.get("detalhes") or []
    cves = resultado.get("cves_encontrados") or []
    maximo = resultado.get("cvss_maximo")
    contagem_cve = len(cves) if cves or _estado_nvd(resultado) == "concluido" else "N/D"
    numeros = (
        (resultado.get("total_hosts", len(hosts)), "Equipamentos descobertos"),
        (resultado.get("hosts_concluidos", 0), "Coletas de portas concluídas"),
        (sum(linha["total"] for linha in graficos["portas"]), "Portas abertas observadas"),
        (len(detalhe), "Registros técnicos"),
        (contagem_cve, "Ocorrências CVE observadas"),
    )
    totais = Table(
        [[[_texto(valor, e["numero"]), _texto(rotulo, e["legenda"])]
          for valor, rotulo in numeros]],
        colWidths=[LARGURA / len(numeros)] * len(numeros),
        style=TableStyle([
            ("BACKGROUND", (0, 0), (-1, -1), FUNDO),
            ("BOX", (0, 0), (-1, -1), 0.5, LINHA),
            ("INNERGRID", (0, 0), (-1, -1), 0.5, LINHA),
            ("VALIGN", (0, 0), (-1, -1), "TOP"),
            ("TOPPADDING", (0, 0), (-1, -1), 8),
            ("BOTTOMPADDING", (0, 0), (-1, -1), 9),
        ]),
        spaceAfter=8,
    )
    if maximo:
        versao = f"CVSS {maximo['versao']}"
        nota = f"{texto_nota(maximo['score'])} / 10"
        destaque = f"Gravidade {ROTULOS[maximo['severidade']].lower()}"
        contexto = (
            f"{maximo['id']} em {maximo['host']}. Confira as condições "
            "do boletim antes de aplicar medidas."
        )
    else:
        versao, nota = "CVSS", "N/D"
        destaque = "Nota CVSS indisponível"
        contexto = "As notas são apresentadas conforme as avaliações publicadas para os candidatos."
    painel = Table(
        [[[_texto(nota, e["nota_cvss"]), _texto(versao, e["legenda"])],
          Paragraph(f"<b>{_seguro(destaque)}</b><br/>{_seguro(contexto)}", e["corpo"])]],
        colWidths=[LARGURA * 0.29, LARGURA * 0.71],
        style=TableStyle([
            ("BACKGROUND", (0, 0), (-1, -1), VERDE_CLARO),
            ("LINEAFTER", (0, 0), (0, 0), 0.6, colors.HexColor("#C2DDD6")),
            ("VALIGN", (0, 0), (-1, -1), "MIDDLE"),
            ("LEFTPADDING", (0, 0), (-1, -1), 12),
            ("TOPPADDING", (0, 0), (-1, -1), 10),
            ("BOTTOMPADDING", (0, 0), (-1, -1), 10),
        ]),
        spaceAfter=8,
    )
    blocos = [totais]
    observacoes = sum(d.get("tipo") == "rede" for d in detalhe)
    locais = sum(d.get("tipo") == "local" for d in detalhe)
    if detalhe and observacoes + len(cves) + locais == len(detalhe):
        blocos.append(_texto(
            f"Registros técnicos incluem {observacoes} observações de portas, "
            f"{len(cves)} ocorrências CVE e {locais} achados locais.",
            e["nota"],
        ))
    blocos.append(painel)
    maximos = resultado.get("maximos_por_versao") or {}
    if maximos:
        notas = [f"CVSS {v}  {texto_nota(a['score'])} / 10" for v, a in maximos.items()]
        blocos.append(Paragraph(f"<b>Máximos por versão</b>  {_seguro('  |  '.join(notas))}", e["nota"]))
    contagens = resultado.get("contagens_achados") or {}
    if any(contagens.values()):
        itens = [
            f'<font color="{CORES[s]}"><b>{contagens[s]}</b></font> {_seguro(ROTULOS[s])}'
            for s in ORDEM if contagens.get(s)
        ]
        blocos.append(Paragraph("<b>Gravidade dos registros</b>  " + "  |  ".join(itens), e["nota"]))
    if resultado.get("parcial") or resultado.get("status") in ("PARCIAL", "INCONCLUSIVO"):
        blocos.append(_texto(
            "A coleta ficou incompleta. Os números resumem o que foi observado.", e["nota"]
        ))
    return blocos


def _graficos(graficos, e):
    if not any(graficos.values()):
        return []
    blocos = [_texto("Resultados por endereço IP", e["secao"])]
    for modo in MODOS:
        titulo = configuracao_grafico(modo)["titulo"]
        linhas = graficos[modo]
        if not linhas:
            continue
        for inicio in range(0, len(linhas), 8):
            dados = grafico_ip_png(linhas[inicio:inicio + 8], modo)
            with ImagemPIL.open(dados) as grafico:
                largura, altura = grafico.size
            dados.seek(0)
            rotulo = f"{titulo} (continuação)" if inicio else titulo
            blocos.append(KeepTogether([
                _texto(rotulo, e["subtitulo"]),
                Image(dados, width=LARGURA, height=LARGURA * altura / largura),
            ]))
        if modo == "achados":
            blocos.append(_texto(
                "Um serviço pode gerar uma observação de porta e um registro de CVE. "
                "A nota CVSS aparece separadamente.", e["nota"]
            ))
    valores = (str(linha.get("valor_exibido", "")) for modo in MODOS for linha in graficos[modo])
    if any(valor == "N/D" or valor.endswith("*") for valor in valores):
        blocos.append(_texto(
            "N/D indica contagem indisponível. O asterisco (*) indica contagem em coleta parcial.",
            e["nota"],
        ))
    return blocos


def _porta(item):
    numero = item.get("porta")
    return f"{numero}/{str(item.get('proto') or 'tcp').upper()}" if numero is not None else ""


def _produto(item):
    versao = str(item.get("versao") or "").strip()
    if versao in ("N/D", "N/A"):
        versao = ""
    return " ".join(part for part in (item.get("produto"), versao) if part)


def _inventario(hosts, e):
    blocos = [_texto("Inventário de equipamentos", e["secao"])]
    if not hosts:
        blocos.append(_texto("Nenhum equipamento de rede registrado nesta análise.", e["nota"]))
        return blocos
    for host in hosts:
        ip = host["ip"]
        nome = host.get("nome")
        equipamento = f"{ip}  |  {nome}" if nome and nome != ip else ip
        faixa = Paragraph(f"<b>{_seguro(equipamento)}</b>  |  {_seguro(estado_ip(host))}", e["faixa"])
        portas = host.get("portas") or []
        if portas:
            linhas = [
                [_texto(campo, e["celula"]) for campo in (
                    _porta(p), nome_servico(p.get("servico")), _produto(p) or "Não identificado",
                )]
                for p in portas
            ]
            blocos.append(_tabela(
                ("Porta", "Serviço", "Produto e versão"), linhas, (0.16, 0.38, 0.46), e, faixa,
            ))
        else:
            linhas = [[_texto("Nenhuma porta aberta registrada nesta coleta.", e["celula"])]]
            blocos.append(_tabela(None, linhas, (1,), e, faixa))
    return blocos


def _achados_tecnicos(detalhes, e):
    blocos = [_texto("Achados técnicos", e["secao"])]
    itens = [
        item for item in detalhes
        if item.get("tipo") != "cve" and not ID_CVE.match(str(item.get("titulo") or ""))
    ]
    if not itens:
        blocos.append(_texto("Nenhuma observação de porta ou da máquina local foi registrada.", e["nota"]))
        return blocos
    itens.sort(key=lambda item: ORDEM.index(item["severidade"]) if item.get("severidade") in ORDEM else len(ORDEM))
    linhas = []
    for item in itens:
        local = item.get("host") or "Máquina local"
        titulo = titulo_observacao(item.get("titulo")).removesuffix(f" em {local}")
        descricao = descricao_observacao(item.get("descricao"))
        observacao = f"<b>{_seguro(titulo)}</b><br/>{_seguro(descricao)}" if descricao else _seguro(titulo)
        linhas.append([
            _texto(local, e["celula"]),
            _texto(ROTULOS.get(item.get("severidade"), "Sem classificação"), e["celula"]),
            Paragraph(observacao, e["celula"]),
        ])
    blocos.append(_tabela(("Equipamento", "Gravidade", "Observação"), linhas, (0.22, 0.17, 0.61), e))
    return blocos


def _avaliacoes_cve(cve, e):
    grupos = defaultdict(list)
    for nota in cve.get("cvss_avaliacoes") or []:
        chave = (nota.get("versao"), nota.get("score"), nota.get("vetor"))
        tipo = TIPOS_FONTE.get(str(nota.get("tipo") or "").casefold(), "Tipo não informado")
        fonte = nota.get("fonte") or "Fonte não informada"
        grupos[chave].append(f"{fonte} ({tipo})")
    blocos = []
    for (versao, nota, vetor), fontes in grupos.items():
        valor = f"CVSS {versao}  {texto_nota(nota)} / 10"
        fontes = "  |  ".join(dict.fromkeys(fontes))
        blocos.append(Paragraph(
            f"<b>{_seguro(valor)}</b>  {_seguro(fontes)}"
            f"<br/>{_seguro('Vetor ' + (vetor or 'não informado'))}",
            e["metrica"],
        ))
    return blocos


def _candidatos(cves, resultado, e):
    blocos = [_texto("Candidatos CVE", e["secao"])]
    if not cves:
        estado = _estado_nvd(resultado)
        mensagens = {
            "nao_aplicavel": "O perfil Rápido dispensa a consulta de CVEs à NVD.",
            "concluido": "As consultas concluídas retornaram zero candidatos CVE.",
        }
        blocos.append(_texto(
            mensagens.get(estado, "Nenhum candidato CVE disponível neste resultado."), e["nota"]
        ))
        return blocos

    blocos.append(_texto(
        "A NVD associa registros CVE ao identificador do produto (CPE). "
        "Compare produto, versão, configuração e correções instaladas com o boletim.",
        e["nota"],
    ))
    # A mesma versão de produto (mesmo CPE) tem a mesma lista de CVEs em qualquer equipamento:
    # cada CVE aparece uma vez por produto/versão e os equipamentos afetados são listados na faixa.
    por_servico = defaultdict(list)
    for cve in cves:
        por_servico[(cve.get("cpe"), cve.get("produto"), cve.get("versao"))].append(cve)
    if any(len({(c.get("host"), c.get("porta"), c.get("proto")) for c in grupo}) > 1
           for grupo in por_servico.values()):
        blocos.append(_texto(
            "Quando o mesmo produto e versão está em mais de um equipamento, os CVEs são listados "
            "uma única vez, com todos os equipamentos afetados indicados no cabeçalho.",
            e["nota"],
        ))
    for candidatos in por_servico.values():
        primeiro = candidatos[0]
        afetados = {}
        for cve in candidatos:
            ip_afetado = cve.get("host") or "Equipamento não identificado"
            porta_afetada = _porta(cve)
            portas_do_ip = afetados.setdefault(ip_afetado, [])
            if porta_afetada not in portas_do_ip:
                portas_do_ip.append(porta_afetada)
        servico = nome_servico(primeiro.get("servico"))
        if len(afetados) == 1 and len(next(iter(afetados.values()))) == 1:
            ip, (porta,) = next(iter(afetados.items()))
            local = "  |  ".join(p for p in (ip, porta, servico, _produto(primeiro)) if p)
            lista_afetados = ""
        else:
            local = "  |  ".join(p for p in (servico, _produto(primeiro)) if p)
            lista_afetados = ", ".join(
                f"{ip} ({', '.join(p for p in portas if p)})" if any(portas) else ip
                for ip, portas in afetados.items()
            )
        cpe = primeiro.get("cpe")
        faixa = Paragraph(
            _seguro(local)
            + (f"<br/><font size='8'>Equipamentos afetados: {_seguro(lista_afetados)}</font>" if lista_afetados else "")
            + (f"<br/><font size='8'>CPE {_seguro(cpe)}</font>" if cpe else ""),
            e["faixa"],
        )
        linhas = []
        vistos = set()
        for cve in candidatos:
            chave_cve = cve.get("id") or id(cve)
            if chave_cve in vistos:
                continue
            vistos.add(chave_cve)
            id_cve = str(cve.get("id") or "CVE sem identificador")
            link = _seguro(id_cve)
            if ID_CVE.fullmatch(id_cve):
                link = f'<link href="https://nvd.nist.gov/vuln/detail/{id_cve}" color="#086958"><u>{link}</u></link>'
            gravidade = ROTULOS.get(cve.get("severidade"), "Sem nota")
            nota = cve.get("score")
            medida = f"{texto_nota(nota)} / 10 ({gravidade})" if nota is not None else "CVSS indisponível"
            versao = cve.get("cvss_versao") if nota is not None else None
            grade = f"{_seguro(medida)}<br/>CVSS {_seguro(versao)}" if versao else _seguro(medida)
            dados = Paragraph(f"<b>{link}</b><br/>{grade}", e["celula"])
            rotulo, descricao = descricao_cve_pt(cve)
            texto = Paragraph(f"<b>{_seguro(rotulo)}</b><br/>{_seguro(descricao)}", e["celula"])
            linhas.append([dados, [texto, *_avaliacoes_cve(cve, e)]])
        muitas_avaliacoes = any(len(c.get("cvss_avaliacoes") or []) > 10 for c in candidatos)
        blocos.append(_tabela(
            ("Identificação e nota", "Descrição e avaliações publicadas"),
            linhas, (0.26, 0.74), e, faixa, dividir_linhas=60 if muitas_avaliacoes else 0,
        ))
    return blocos


def _lgpd(achados, e):
    introducao = [
        _texto("Proteção de dados pessoais (LGPD)", e["secao"]),
        _texto(
            "Considere estas medidas quando o recurso tratar dados pessoais, der acesso a eles "
            "ou sustentar atividades que dependam dessas informações.", e["nota"],
        ),
        Paragraph(
            '<link href="https://www2.camara.leg.br/legin/fed/lei/2018/'
            'lei-13709-14-agosto-2018-787077-normaatualizada-pl.pdf" color="#086958">'
            '<u>LGPD, art. 46</u></link>  |  '
            '<link href="https://www.gov.br/anpd/pt-br/centrais-de-conteudo/'
            'materiais-educativos-e-publicacoes/guia-orientativo-sobre-seguranca-da-informacao-para-'
            'agentes-de-tratamento-de-pequeno-porte" color="#086958">'
            '<u>Guia de segurança da ANPD</u></link>',
            e["nota"],
        ),
    ]
    orientacoes = defaultdict(lambda: defaultdict(list))
    for grupo in agrupar_orientacoes(achados):
        chave = (grupo.tema, grupo.verificar, grupo.providencia)
        endereco = "  |  ".join(p for p in (grupo.equipamento, grupo.servico.upper()) if p)
        for efeito, referencias in grupo.efeitos.items():
            nomes = ", ".join(titulo_observacao(r) for r in dict.fromkeys(referencias))
            orientacoes[chave][efeito].append(f"{endereco} ({nomes})")
    blocos = []
    for (tema, verificar, providencia), efeitos in orientacoes.items():
        linhas = [[_texto("O que verificar", e["cabecalho"]), _texto(verificar, e["celula"])]]
        for efeito, referencias in efeitos.items():
            evidencias = [_texto(ref, e["celula"]) for ref in referencias]
            linhas.append([_texto("Possível impacto", e["cabecalho"]),
                          [_texto(efeito, e["corpo"]), *evidencias]])
        linhas.append([_texto("Primeira providência", e["cabecalho"]), _texto(providencia, e["celula"])])
        bloco = [_texto(tema, e["subtitulo"]),
                 _tabela(None, linhas, (0.24, 0.76), e, dividir_linhas=60)]
        if blocos:
            blocos.extend(bloco)
        else:
            blocos.append(KeepTogether(introducao + bloco))
    return blocos or introducao


def _recomendacoes(e):
    recomendacoes = (
        ("Atualizações", "Confirme os candidatos CVE no boletim e aplique as correções indicadas."),
        ("Portas e firewall", "Mantenha o firewall ativo. Feche portas dispensáveis e restrinja as "
         "conexões necessárias às origens autorizadas."),
        ("Compartilhamentos", "Proteja as pastas essenciais com autenticação e permissões específicas."),
        ("Contas", "Reserve privilégios administrativos a quem precisa deles para trabalhar."),
    )
    return [
        _texto("Recomendações de segurança", e["secao"]),
        _tabela(None, [[_texto(t, e["cabecalho"]), _texto(d, e["celula"])]
                      for t, d in recomendacoes], (0.24, 0.76), e),
        Paragraph(
            "As orientações vinculam evidências técnicas a medidas de proteção de dados. "
            "A avaliação de conformidade depende do contexto da organização. "
            '<link href="https://www.first.org/cvss/" color="#086958"><u>Especificações CVSS (FIRST)</u></link>',
            e["nota"],
        ),
    ]


def gerar_pdf(resultado, hosts, caminho_saida):
    """Gera o PDF a partir das evidências já coletadas."""
    doc = SimpleDocTemplate(
        str(caminho_saida), pagesize=A4, leftMargin=43, rightMargin=43,
        topMargin=55, bottomMargin=49, title="Relatório de segurança", author="Atena",
    )
    e = _estilos()
    detalhes = resultado.get("detalhes") or []
    cves = resultado.get("cves_encontrados") or []
    graficos = resultado.get("graficos_por_ip") or {}
    local = (resultado.get("cobertura") or {}).get("local", {})
    graficos = {
        modo: graficos[modo] if modo in graficos else linhas_por_ip(
            hosts, cves, detalhes, modo, local.get("status"),
        )
        for modo in MODOS
    }
    conteudo = [
        _texto(f"ATENA {VERSION}", e["marca"]),
        _texto("Relatório de segurança", e["titulo"]),
        _metadados(resultado, e),
        _texto("Resumo da análise", e["secao"]),
        *_resumo(resultado, hosts, graficos, e),
        *_graficos(graficos, e),
        *_inventario(hosts, e),
        *_achados_tecnicos(detalhes, e),
        *_candidatos(cves, resultado, e),
    ]
    if detalhes:
        conteudo.extend(_lgpd(detalhes, e))
    conteudo.extend(_recomendacoes(e))
    doc.build(conteudo, onFirstPage=_pagina, onLaterPages=_pagina)
    return str(caminho_saida)
