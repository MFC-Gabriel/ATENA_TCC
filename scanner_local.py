# scanner_local.py - Análise de segurança da máquina local

import ipaddress
import platform
import psutil
import subprocess


# Windows CLI usa codepage OEM (cp850 no Brasil), não UTF-8
_CLI_ENCODING = "cp850" if platform.system() == "Windows" else "utf-8"


_cancel_event = None


def _run_cmd(cmd, timeout=10, allowed_codes=(0,)):
    from execution import run_command
    return run_command(cmd, timeout, _CLI_ENCODING, _cancel_event, allowed_codes)


def _run_powershell(script, timeout=15):
    from execution import run_command
    # JSON e formato ISO eliminam dependência de idioma e formato da data.
    prefix = "[Console]::OutputEncoding = [System.Text.Encoding]::UTF8; $ErrorActionPreference='Stop'; "
    return run_command(['powershell', '-NoProfile', '-Command', prefix + script],
                       timeout, 'utf-8-sig', _cancel_event)


# ──────────────────────────────────────────────
# PARSERS ROBUSTOS (PT-BR + EN)
# ──────────────────────────────────────────────

def _parse_net_share(saida: str) -> list:
    """
    Extrai nomes de compartilhamentos da saída de `net share`.

    Estratégia: cada linha válida tem a forma
        NOME   RECURSO   [observação]
    onde RECURSO é um drive (X:\\) ou UNC (\\\\servidor\\pasta).
    Ignora cabeçalhos, rodapé e compartilhamentos administrativos (X$).
    """
    shares = []
    for linha in saida.splitlines():
        linha = linha.rstrip()
        if not linha or linha.startswith("-"):
            continue

        partes = linha.split()
        if len(partes) < 2:
            continue

        nome, recurso = partes[0], partes[1]

        # Segundo campo precisa ser drive (X:\) ou UNC (\\...)
        eh_drive = len(recurso) >= 2 and recurso[1] == ":" and recurso[0].isalpha()
        eh_unc   = recurso.startswith("\\\\")
        if not (eh_drive or eh_unc):
            continue

        # Ignora administrativos: C$, ADMIN$, IPC$, PRINT$
        if nome.endswith("$"):
            continue

        shares.append(nome)

    return shares


def _parse_net_localgroup(saida: str) -> list:
    """
    Extrai contas da saída de `net localgroup <grupo>`.

    Estratégia: só começa a capturar após a linha de traços (---),
    e para ao encontrar o rodapé PT-BR ou EN.
    """
    contas = []
    capturando = False

    for linha in saida.splitlines():
        stripped = linha.strip()

        if "---" in linha:
            capturando = True
            continue

        if not capturando or not stripped:
            continue

        low = stripped.lower()

        
        # Rodapé que marca fim da lista (varia entre versões do Windows)
        if ("comando concluído com êxito" in low
                or "comando concluido com exito" in low
                or "o comando foi concluído" in low
                or "the command completed" in low):
            break

        # Cabeçalhos eventuais
        if low.startswith((
            "nome de alias", "comentário", "comentario",
            "membros", "alias name", "comment", "members",
        )):
            continue

        contas.append(stripped)

    return contas


# ──────────────────────────────────────────────
# VERIFICAÇÕES
# ──────────────────────────────────────────────

def _somente_loopback(ip) -> bool:
    """True se o endereço de escuta é loopback (127.0.0.0/8, ::1). Falha de leitura = não loopback."""
    try:
        endereco = ipaddress.ip_address(ip)
        endereco = getattr(endereco, "ipv4_mapped", None) or endereco
        return endereco.is_loopback
    except ValueError:
        return False


def _verificar_portas_locais(problemas: list):
    PORTAS_PERIGOSAS = {
        23:   "Possível Telnet em escuta. Confirme o serviço e sua necessidade.",
        21:   "Possível FTP em escuta; confirme serviço e suporte a TLS.",
        3389: "Possível RDP em escuta. Revise autenticação e restrições de acesso.",
        445:  "Possível SMB em escuta. Confirme serviço e permissões dos compartilhamentos.",
        1433: "Possível SQL Server em escuta. Confirme o serviço e restrinja acessos desnecessários.",
        3306: "Possível MySQL em escuta. Confirme o serviço e restrinja acessos desnecessários.",
        5900: "Possível VNC em escuta; autenticação e criptografia não foram verificadas.",
    }
    try:
        conexoes = psutil.net_connections(kind="inet")
        portas = {
            c.laddr.port
            for c in conexoes
            if c.status == "LISTEN" and c.laddr and not _somente_loopback(c.laddr.ip)
        }
        for porta, descricao in PORTAS_PERIGOSAS.items():
            if porta in portas:
                problemas.append({
                    "tipo": "local", "severidade": "alta",
                    "titulo": f"Porta {porta} escutando localmente",
                    "descricao": descricao, "lgpd": True,
                })
    except Exception:
        raise


def _verificar_firewall_windows(problemas):
    import json
    saida = _run_powershell("@(Get-NetFirewallProfile | Select-Object Name,Enabled) | ConvertTo-Json -Compress")
    perfis = json.loads(saida)
    if isinstance(perfis, dict):
        perfis = [perfis]
    if not perfis or any(not isinstance(p.get('Enabled'), (int, bool)) for p in perfis):
        raise ValueError('Estado de firewall não reconhecido.')
    desativados = [p.get('Name', '?') for p in perfis if not p['Enabled']]
    if desativados:
        problemas.append(dict(tipo='local', severidade='alta',
            titulo='Perfis de firewall desativados: ' + ', '.join(desativados),
            descricao='Verifique os perfis utilizados e sua política de filtragem.', lgpd=True))


def _verificar_shares_windows(problemas: list):
    import json
    # Get-SmbShare lista nomes com espaço e independe do idioma; -Special exclui C$, IPC$ etc.
    saida = _run_powershell(
        "ConvertTo-Json -Compress -InputObject "
        "@(Get-SmbShare | Where-Object { -not $_.Special } | Select-Object -ExpandProperty Name)"
    )
    shares = json.loads(saida)
    shares = [shares] if isinstance(shares, str) else shares
    if not isinstance(shares, list) or not all(isinstance(s, str) for s in shares):
        raise ValueError("Resposta de compartilhamentos não reconhecida.")
    if shares:
        problemas.append({
            "tipo": "local", "severidade": "media",
            "titulo": f"Compartilhamentos de rede abertos: {', '.join(shares)}",
            "descricao": "Compartilhamentos desnecessários podem expor arquivos sensíveis.",
            "lgpd": True,
        })


def _verificar_admins_windows(problemas):
    import json
    # SID do grupo integrado, independente do idioma do Windows.
    saida = _run_powershell("@(Get-LocalGroupMember -SID 'S-1-5-32-544' | Select-Object -ExpandProperty Name) | ConvertTo-Json -Compress")
    admins = json.loads(saida)
    admins = [admins] if isinstance(admins, str) else (admins or [])
    if not isinstance(admins, list):
        raise ValueError('Resposta de administradores não reconhecida.')
    if len(admins) > 2:
        problemas.append(dict(tipo='local', severidade='media',
            titulo=f'{len(admins)} contas no grupo Administradores',
            descricao='Confirme a necessidade dos privilégios. Contas: ' + ', '.join(admins[:5]), lgpd=False))


def _verificar_atualizacoes_windows(problemas):
    from datetime import date
    saida = _run_powershell("Get-HotFix | Where-Object InstalledOn | Sort-Object InstalledOn -Descending | Select-Object -First 1 | ForEach-Object { $_.InstalledOn.ToString('yyyy-MM-dd', [Globalization.CultureInfo]::InvariantCulture) }").strip()
    if not saida:
        raise ValueError('Data do último hotfix indisponível.')
    data = date.fromisoformat(saida)
    dias = (date.today() - data).days
    if dias < 0:
        raise ValueError('Data de hotfix futura; confira o relógio do sistema.')
    if dias > 30:
        problemas.append(dict(tipo='local', severidade='alta' if dias > 90 else 'media',
            titulo=f'Último hotfix registrado há {dias} dias',
            descricao='Indicador de recência, sem inventário de atualizações pendentes. Confirme no Windows Update.',
            lgpd=False))


def _verificar_firewall_linux(problemas):
    saida = _run_cmd(['ufw', 'status'], timeout=5).strip().lower()
    if 'status: inactive' in saida or 'estado: inativo' in saida:
        problemas.append(dict(tipo='local', severidade='media', titulo='UFW inativo',
            descricao='Confirme se outro gerenciador aplica a política de firewall. UFW inativo não comprova ausência de filtragem.', lgpd=True))
    elif not ('status: active' in saida or 'estado: ativo' in saida):
        raise ValueError('Estado UFW desconhecido; outras soluções de firewall não foram avaliadas.')


def _verificar_shares_linux(problemas: list):
    saida = _run_cmd(["systemctl", "is-active", "smbd"], timeout=5, allowed_codes=(0, 3))
    if saida.strip().lower() == "active":
        problemas.append({
            "tipo": "local", "severidade": "media",
            "titulo": "Samba (SMB) está ativo",
            "descricao": "Verifique se os compartilhamentos são necessários e estão protegidos.",
            "lgpd": True,
        })


    if saida.strip().lower() not in ('active', 'inactive', 'failed'):
        raise ValueError('Estado Samba não reconhecido.')


# ──────────────────────────────────────────────
# FUNÇÃO PRINCIPAL
# ──────────────────────────────────────────────

def analisar_maquina_local(callback_progresso=None, cancel_event=None, diagnostico=None) -> list:
    from execution import check_cancel, ScanCancelled
    global _cancel_event
    _cancel_event = cancel_event
    problemas = []
    diag = diagnostico if diagnostico is not None else {}
    checks = [(_verificar_portas_locais, 'portas_locais')]
    sistema = platform.system()
    if sistema == 'Windows':
        checks += [(_verificar_firewall_windows, 'firewall'), (_verificar_shares_windows, 'shares'),
                   (_verificar_admins_windows, 'admins'), (_verificar_atualizacoes_windows, 'hotfix')]
    elif sistema == 'Linux':
        checks += [(_verificar_firewall_linux, 'ufw'), (_verificar_shares_linux, 'samba')]
    else:
        diag.setdefault('avisos', []).append(f'Verificações específicas indisponíveis para {sistema}.')
    local = diag['local'] = {'sistema': sistema, 'verificacoes': []}
    try:
        for i, (check, name) in enumerate(checks):
            check_cancel(cancel_event)
            if callback_progresso:
                callback_progresso(f'Análise local: {name}…', 91 + int(i / len(checks) * 6))
            entry = {'nome': name, 'status': 'concluido'}
            try:
                check(problemas)
            except ScanCancelled:
                raise
            except Exception as exc:
                entry.update(status='falha', erro=str(exc))
                diag.setdefault('avisos', []).append(f'Verificação local {name} não concluída: {exc}')
            local['verificacoes'].append(entry)
        local['status'] = 'parcial' if any(c['status'] == 'falha' for c in local['verificacoes']) or sistema not in ('Windows','Linux') else 'concluido'
        return problemas
    finally:
        _cancel_event = None
