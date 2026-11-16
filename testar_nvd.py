"""Executa UMA consulta real à NVD pelo mesmo caminho usado na aplicação.

Uso:  python testar_nvd.py "dnsmasq" "2.84rc2"
      python testar_nvd.py "mini_httpd" "1.30" "cpe:/a:acme:mini_httpd:1.30"   (3º argumento: CPE do Nmap, opcional)
Defina NVD_API_KEY antes, se tiver chave.
"""

import sys
import time
import traceback

import nvd_client as nvd


def main():
    if len(sys.argv) < 3:
        print(__doc__)
        return
    produto, versao = sys.argv[1], sys.argv[2]
    cpe_nmap = sys.argv[3] if len(sys.argv) > 3 else None
    print(f"Chave NVD configurada: {bool(nvd._NVD_API_KEY)}")
    candidatos = nvd._candidatos_cpe(produto, versao, cpe_nmap)
    print(f"\n1) CPEs candidatos ({len(candidatos)}):")
    for c in candidatos:
        print("   ", c)
    if not candidatos:
        print("   -> sem CPE conhecido: nem o Nmap nem o mapa interno identificam este produto.")
        return
    print("\n2) Consultando dicionário CPE e CVEs, com processos e limites da aplicação...")
    diagnostico = {}
    try:
        t = time.time()
        cves = nvd.consultar_cves(produto, versao, diagnostico=diagnostico, cpe_nmap=cpe_nmap)
        print(f"   concluído em {time.time() - t:.1f}s")
        for chave, valor in diagnostico.items():
            print(f"   {chave}: {valor}")
        print(f"\n3) {len(cves)} candidato(s) CVE recebido(s):")
        for c in cves:
            print(
                f"   {c['id']} | CVSS {c['cvss_versao'] or 'N/D'}: {c['score']} | {c['severidade']}"
            )
            for a in c["cvss_avaliacoes"]:
                print(
                    f"      {a['versao']} | {a['score']} | {a['fonte']} | {a['tipo']} | {a['vetor']}"
                )
        print("Candidatos publicados não confirmam vulnerabilidade do equipamento.")
    except Exception:
        print("   FALHA na consulta. Isso não equivale a zero CVEs.")
        print("   Diagnóstico parcial:", diagnostico)
        traceback.print_exc()
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())
