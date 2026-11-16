"""Registra o ambiente de teste (sistema, Python, Nmap, dependências) em um arquivo.

Uso:  python registrar_ambiente.py
Gera ambiente_AAAAMMDD_HHMMSS.json na pasta atual e imprime um resumo.
Não coleta nome da máquina, usuário, IPs nem a chave da NVD (só informa se existe).
"""

import json
import os
import platform
import shutil
import subprocess
import sys
from datetime import datetime
from importlib import metadata

from version import VERSION

PACOTES = [
    "PySide6",
    "python-nmap",
    "psutil",
    "reportlab",
    "matplotlib",
    "Pillow",
    "numpy",
    "pyinstaller",
]


def _versao_nmap():
    caminho = shutil.which("nmap")
    if not caminho:
        return {"instalado": False}
    try:
        flags = subprocess.CREATE_NO_WINDOW if os.name == "nt" else 0
        saida = subprocess.run(
            [caminho, "--version"], capture_output=True, text=True, timeout=10, creationflags=flags
        ).stdout
    except Exception as exc:
        return {"instalado": True, "caminho": caminho, "erro": str(exc)}
    return {
        "instalado": True,
        "caminho": caminho,
        "saida": [l.strip() for l in saida.splitlines() if l.strip()][:6],
    }


def _pacotes():
    versoes = {}
    for nome in PACOTES:
        try:
            versoes[nome] = metadata.version(nome)
        except metadata.PackageNotFoundError:
            versoes[nome] = None
    return versoes


def coletar():
    agora = datetime.now().astimezone()
    return {
        "registrado_em": agora.isoformat(timespec="seconds"),
        "atena": VERSION,
        "sistema": {
            "nome": platform.system(),
            "versao": platform.version(),
            "release": platform.release(),
            "arquitetura": platform.machine(),
        },
        "python": sys.version.split()[0],
        "nmap": _versao_nmap(),
        "pacotes": _pacotes(),
        "chave_nvd_configurada": bool(os.getenv("NVD_API_KEY", "").strip()),
        "executando_como_administrador": _admin(),
    }


def _admin():
    try:
        if os.name == "nt":
            import ctypes

            return bool(ctypes.windll.shell32.IsUserAnAdmin())
        return os.geteuid() == 0
    except Exception:
        return None


if __name__ == "__main__":
    dados = coletar()
    arquivo = f"ambiente_{datetime.now():%Y%m%d_%H%M%S}.json"
    with open(arquivo, "w", encoding="utf-8") as f:
        json.dump(dados, f, ensure_ascii=False, indent=2)
    print(json.dumps(dados, ensure_ascii=False, indent=2))
    print(f"\nSalvo em {arquivo}")
