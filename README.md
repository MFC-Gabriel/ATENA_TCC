# Atena 1.3.2

Ferramenta de diagnóstico técnico de cibersegurança. A Atena inventaria
equipamentos e serviços, identifica observações técnicas, consulta possíveis
correspondências CVE na NVD e gera um relatório com orientações de segurança.

[Guia do código e dos arquivos do projeto](GUIA_DO_CODIGO.md)

## Executar no Windows

Instale Python 3.11 ou 3.12 e Nmap com Npcap. Abra o PowerShell na pasta do
projeto e confira se nmap --version funciona.

~~~powershell
python -m venv .venv
.\.venv\Scripts\python.exe -m pip install -r requirements.txt
.\.venv\Scripts\python.exe main.py
~~~

No Linux, os binários do ambiente virtual ficam em .venv/bin. O Qt pode exigir
bibliotecas do sistema. Na Atena, informe uma faixa IPv4 privada /24 autorizada.

## Perfis de análise

| Perfil | Coleta de portas TCP | Consulta NVD |
|---|---|---|
| Rápido | Portas comuns | Dispensada |
| Padrão | Portas selecionadas pelo aplicativo | Para serviços com produto e versão identificados |
| Completo | As 1.000 portas mais frequentes do Nmap | Para serviços com produto e versão identificados |

Os perfis têm listas próprias de portas e limites de tempo. A aba **Diagnóstico
NVD e cobertura** mostra as etapas concluídas, parciais ou indisponíveis. As
portas observadas são preservadas se a identificação de versões falhar.

## Resultados e PDF

As barras por IP mostram registros técnicos, portas abertas ou candidatos CVE.
Um serviço pode gerar uma observação de porta e uma ocorrência CVE. **N/D**
indica contagem indisponível. Um asterisco marca contagem em coleta parcial.

Cada nota CVSS vem de uma avaliação publicada. A síntese mostra máximos por
versão. Para avaliar uma correspondência obtida por CPE, confirme produto,
versão, configuração e correções com o boletim do fornecedor.

O PDF agrupa o inventário por equipamento e os candidatos CVE por serviço.
Usa a descrição em português quando a NVD a fornece. Nos demais casos, apresenta
em português as categorias de fraqueza conhecidas e os impactos indicados pelo
vetor CVSS, quando disponíveis. O identificador leva ao registro oficial.
As orientações de LGPD agrupam os achados por tema, com impacto possível e
providência sugerida. O diagnóstico detalhado da coleta fica disponível no painel.

## Diagnóstico e evidências

~~~powershell
.\.venv\Scripts\python.exe registrar_ambiente.py
.\.venv\Scripts\python.exe testar_nvd.py "Dropbear sshd" "2020.81"
~~~

A chave de API NVD_API_KEY é opcional. A consulta usa HTTPS, paginação, cache e CPE
validado no dicionário da NVD. As duas referências abaixo registram a validação
anterior e as evidências usadas nesse processo.

- [Registro de validação](VALIDACAO.md)
- [Evidências de consultas NVD](EVIDENCIAS_NVD_2026-10-31.txt)
- [Roteiro para o ensaio de campo](CHECKLIST_ENSAIO.md)

## Empacotamento

~~~powershell
.\.venv\Scripts\python.exe -m pip install -r requirements-build.txt
.\.venv\Scripts\pyinstaller.exe Atena.spec --noconfirm
~~~

Valide o executável no sistema de destino.
