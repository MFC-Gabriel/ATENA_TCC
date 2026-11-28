"""Relaciona evidências técnicas à proteção de dados pessoais no relatório."""

from dataclasses import dataclass, field
import re

from result_sections import ORDEM


@dataclass(frozen=True)
class Orientacao:
    tema: str
    verificar: str
    efeito: str
    providencia: str


@dataclass
class GrupoOrientacao:
    equipamento: str
    servico: str
    tema: str
    verificar: str
    providencia: str
    efeitos: dict[str, list[str]] = field(default_factory=dict)


ORIENTACOES = {
    "compartilhamentos": Orientacao(
        "Compartilhamento de arquivos",
        "Confirme se o serviço compartilha arquivos, se as pastas contêm dados pessoais "
        "e quem pode ler ou alterar o conteúdo.",
        "Permissões amplas podem expor planilhas de clientes ou permitir mudanças indevidas em documentos da equipe.",
        "Revise o acesso efetivo por grupo. Retire permissões desnecessárias e mantenha o acesso apenas para quem usa cada pasta no trabalho.",
    ),
    "acesso_remoto": Orientacao(
        "Acesso remoto",
        "Confirme o serviço, quem precisa acessá-lo e se uma sessão dá acesso a cadastros ou arquivos com dados pessoais.",
        "Um acesso indevido pode permitir a leitura ou alteração de registros e interromper o trabalho no equipamento.",
        "Restrinja o acesso às pessoas e redes autorizadas. Desative o serviço se for dispensável. Em acessos essenciais, use autenticação forte e revise as atualizações.",
    ),
    "telnet": Orientacao(
        "Acesso remoto por Telnet",
        "Confirme se a porta realmente atende Telnet e se alguém ainda precisa desse acesso.",
        "Uma sessão sem criptografia pode expor credenciais que dão acesso aos dados da empresa.",
        "Desative o serviço se for dispensável. Se o acesso for necessário, migre para uma solução "
        "com criptografia e restrinja as conexões às origens autorizadas.",
    ),
    "web": Orientacao(
        "Serviço web",
        "Confirme se a porta atende uma aplicação que recebe formulários ou credenciais e se as conexões usam HTTPS.",
        "Se dados de clientes ou senhas forem enviados sem criptografia, outras pessoas com acesso ao tráfego podem lê-los.",
        "Garanta HTTPS para formulários e login. Confira se o endereço HTTP redireciona "
        "para a conexão protegida.",
    ),
    "transferencia": Orientacao(
        "Transferência de arquivos",
        "Confirme se o serviço transfere arquivos ou credenciais e se a transferência é criptografada.",
        "Transferências sem criptografia podem revelar credenciais ou documentos com dados pessoais.",
        "Restrinja quem usa o serviço e migre as transferências necessárias para uma solução criptografada.",
    ),
    "email": Orientacao(
        "Serviço de e-mail",
        "Confirme se o serviço recebe ou envia mensagens com dados pessoais e em quais conexões usa criptografia.",
        "Mensagens e anexos transmitidos sem proteção podem ficar acessíveis a pessoas sem autorização.",
        "Peça a quem administra o e-mail para conferir a criptografia e a autenticação nas conexões usadas pela equipe.",
    ),
    "banco": Orientacao(
        "Banco de dados acessível",
        "Confirme se o banco guarda dados pessoais e quais aplicações e responsáveis precisam se conectar diretamente.",
        "Acesso indevido ao banco pode revelar cadastros, modificar informações ou interromper o atendimento.",
        "Restrinja as conexões aos sistemas e responsáveis autorizados. Confira as permissões das contas e as correções do fornecedor.",
    ),
    "firewall": Orientacao(
        "Filtragem de conexões",
        "Confirme qual política de firewall está efetivamente em uso e quais serviços ligados a dados pessoais ela permite acessar.",
        "Regras muito abertas podem dar acesso a sistemas e arquivos que deveriam estar restritos à equipe autorizada.",
        "Revise a política efetiva, incluindo a de domínio quando houver. Ative a filtragem no perfil em uso e mantenha apenas as permissões necessárias.",
    ),
    "administradores": Orientacao(
        "Privilégios administrativos",
        "Confirme quem precisa administrar o equipamento e quais registros essas contas conseguem acessar ou alterar.",
        "Privilégios excessivos ampliam o alcance de um erro de operação ou do comprometimento de uma conta.",
        "Revise a necessidade de cada conta. Use perfis comuns para o trabalho diário e reserve o acesso administrativo para tarefas que o exigem.",
    ),
    "atualizacoes": Orientacao(
        "Atualizações de segurança",
        "Confira no Windows Update ou na gestão de TI se há correções pendentes e se o equipamento participa do tratamento de dados pessoais.",
        "Uma correção de segurança pendente pode deixar sistemas de cadastro, atendimento ou arquivos expostos a uma falha conhecida.",
        "Priorize correções aplicáveis aos sistemas que tratam dados pessoais. Registre a versão instalada e confirme a atualização após a manutenção.",
    ),
    "geral": Orientacao(
        "Validação do achado",
        "Identifique o recurso observado e confirme com a equipe se ele trata dados pessoais ou sustenta um sistema que os utiliza.",
        "O efeito depende do recurso e das condições do achado. Verifique se há risco de acesso indevido, alteração de registros ou interrupção do trabalho.",
        "Peça a quem administra o recurso para confirmar o indício e definir a medida adequada à configuração encontrada.",
    ),
}

TEMAS_POR_PORTA = {
    20: "transferencia", 21: "transferencia",
    22: "acesso_remoto", 23: "telnet", 3389: "acesso_remoto", 5900: "acesso_remoto",
    25: "email", 110: "email", 143: "email",
    80: "web", 8080: "web",
    445: "compartilhamentos",
    1433: "banco", 3306: "banco",
}

IMPACTOS = {
    "C": "leitura de informações por pessoas sem autorização",
    "I": "alteração indevida de registros ou de informações usadas pelo sistema",
    "A": "interrupção do serviço ou de atividades que dependem dele, como consultas a cadastros",
}


def _impactos_cvss(item):
    """Lê as dimensões de impacto do vetor selecionado na síntese CVSS."""
    versao = item.get("cvss_versao")
    vetor = item.get("cvss_vetor")
    if versao not in ("2.0", "3.0", "3.1", "4.0") or not isinstance(vetor, str):
        return None
    metricas = dict(
        parte.split(":", 1) for parte in vetor.strip().strip("()").split("/") if ":" in parte
    )
    if metricas.get("CVSS", versao) != versao:
        return None
    valores = {"N", "P", "C"} if versao == "2.0" else {"N", "L", "H"}
    impactos = []
    for dimensao, efeito in IMPACTOS.items():
        chaves = (f"V{dimensao}", f"S{dimensao}") if versao == "4.0" else (dimensao,)
        notas = [metricas.get(chave) for chave in chaves]
        if any(nota not in valores for nota in notas):
            return None
        if any(nota != "N" for nota in notas):
            impactos.append(efeito)
    return impactos


def descrever_efeito_cve(item):
    """Explica em português o efeito possível descrito na avaliação CVSS selecionada."""
    impactos = _impactos_cvss(item)
    if impactos is None:
        return (
            "Use o boletim do fornecedor para identificar que informação ou função pode ser "
            "afetada e como isso interfere no trabalho da empresa."
        )
    if impactos:
        descricao = impactos[0] if len(impactos) == 1 else f"{', '.join(impactos[:-1])} e {impactos[-1]}"
        return f"Se a falha se aplicar, o vetor CVSS publicado indica possibilidade de {descricao}."
    return (
        "Na avaliação CVSS usada, o vetor registra impacto nulo sobre acesso, integridade e "
        "disponibilidade. Confira no boletim as condições dessa avaliação."
    )


def _orientar_cve(item):
    return Orientacao(
        "Candidatos CVE",
        "Confirme se produto, versão, componente e condições correspondem ao boletim. "
        "Verifique se o serviço trata dados pessoais ou sustenta aplicações que os usam.",
        descrever_efeito_cve(item),
        "Se o boletim se aplicar, restrinja acessos desnecessários e programe a correção indicada "
        "pelo fornecedor. Confira a versão instalada e o funcionamento do serviço após a mudança.",
    )


def _tema_observacao(item):
    titulo = (item.get("titulo") or "").casefold()
    porta = item.get("porta")
    if porta is None:
        # Registros antigos de portas locais trazem o número apenas no título.
        prefixo = re.match(r"^porta (\d+)\b", titulo)
        porta = prefixo[1] if prefixo else None
    if porta is not None:
        return TEMAS_POR_PORTA.get(int(porta), "geral") if str(porta).isdecimal() else "geral"
    if titulo.startswith(("perfis de firewall desativados", "ufw inativo")):
        return "firewall"
    if titulo.startswith(("compartilhamentos de rede abertos", "samba (smb) está ativo")):
        return "compartilhamentos"
    if "contas no grupo administradores" in titulo:
        return "administradores"
    if titulo.startswith("último hotfix registrado"):
        return "atualizacoes"
    return "geral"


def agrupar_orientacoes(achados):
    """Reúne providências por equipamento e serviço, com cada efeito ligado aos seus achados."""
    ordem = {severidade: posicao for posicao, severidade in enumerate(ORDEM)}
    grupos = {}
    for item in sorted(achados, key=lambda d: ordem.get(d.get("severidade"), len(ordem))):
        equipamento = item.get("host") or "Equipamento não identificado"
        if item.get("tipo") == "cve":
            orientacao = _orientar_cve(item)
            porta = item.get("porta")
            protocolo = item.get("proto", "tcp")
            servico = f"{porta}/{protocolo}" if porta is not None else "Serviço a confirmar"
            referencia = item.get("id") or item["titulo"]
        else:
            orientacao = ORIENTACOES[_tema_observacao(item)]
            servico = ""
            referencia = (item.get("titulo") or "Observação registrada").removesuffix(f" em {equipamento}")
        chave = (equipamento, servico, orientacao.tema)
        if chave not in grupos:
            grupos[chave] = GrupoOrientacao(
                equipamento, servico, orientacao.tema, orientacao.verificar, orientacao.providencia
            )
        grupos[chave].efeitos.setdefault(orientacao.efeito, []).append(referencia)
    return list(grupos.values())
