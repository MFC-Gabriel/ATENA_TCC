# Atena V2.0

Ferramenta de diagnóstico técnico de cibersegurança desenvolvida como Trabalho de
Conclusão de Curso em Sistemas de Informação. A Atena reúne descoberta de
equipamentos, inventário de portas e serviços, verificações da máquina local,
consulta de candidatos CVE na NVD e exportação de relatório PDF.

O foco são pequenas e médias empresas (PMEs). A interface combina orientações
didáticas para pessoas com menos conhecimento técnico e informações de apoio ao
trabalho de profissionais experientes. A ferramenta auxilia o diagnóstico inicial
e **não substitui a avaliação e o acompanhamento presencial de um profissional**.

## Requisitos

- Python **3.11 ou 3.12**, de 64 bits, para as versões de dependências deste projeto.
- [Nmap](https://nmap.org/download.html) instalado e acessível pelo comando
  `nmap --version`. No Windows, instale também o Npcap oferecido pelo instalador.
- Acesso a uma faixa **IPv4 privada /24**, como `192.168.1.0/24`.
- Conexão com a internet para consultar a NVD nos perfis Padrão e Completo.

O pacote Python `python-nmap` é a interface com o Nmap: instalar as dependências
Python não instala o executável do Nmap. As verificações locais variam conforme o
sistema operacional e as permissões disponíveis.

## Instalação e execução no Windows

Baixe o código pelo GitHub (**Code → Download ZIP**) e extraia todo o conteúdo,
ou clone o repositório:

```powershell
git clone https://github.com/MFC-Gabriel/ATENA_TCC.git
cd ATENA_TCC
```

Abra o PowerShell na pasta que contém `main.py` e execute:

```powershell
python --version
nmap --version
python -m venv .venv
.\.venv\Scripts\python.exe -m pip install -r requirements.txt
.\.venv\Scripts\python.exe main.py
```

Se houver várias versões de Python instaladas, use `py -3.12 -m venv .venv`
no lugar de `python -m venv .venv`. Não é necessário ativar o ambiente virtual
nem alterar a política de execução do PowerShell para usar os comandos acima.

### Linux

Instale o Nmap pelo gerenciador de pacotes da distribuição. Em um ambiente com
Python 3.11 ou 3.12 e suporte ao Qt, os comandos equivalentes são:

```bash
python3 -m venv .venv
.venv/bin/python -m pip install -r requirements.txt
.venv/bin/python main.py
```

O Qt pode precisar de bibliotecas gráficas do sistema. O comportamento das
verificações locais deve ser conferido no sistema de destino.

## Como utilizar

1. Abra a Atena e confira a faixa de rede. Se necessário, use a configuração de rede.
2. Confirme a autorização para analisar a rede indicada.
3. Selecione o perfil e inicie a análise.
4. Confira o painel de resultados, o inventário e **Diagnóstico NVD e cobertura**.
5. Gere o PDF pelo painel e escolha onde salvar o relatório.

Utilize a aplicação somente em equipamentos e redes próprios ou com autorização.
Para executar o programa, mantenha as pastas `ui/` e `assets/` e o arquivo
`styles.qss` junto ao código.

## Perfis de análise

| Perfil | Portas TCP por equipamento descoberto | Consulta NVD |
|---|---|---|
| Rápido | 17 portas selecionadas | Não realizada |
| Padrão | 19 portas selecionadas | Para serviços com produto e versão identificados |
| Completo | As 1.000 portas mais frequentes do Nmap | Para serviços com produto e versão identificados |

Todos os perfis fazem descoberta de hosts e verificações da máquina que executa
a Atena. O perfil Completo amplia a amostra de portas; não significa testar todas
as portas nem todas as vulnerabilidades possíveis. A duração depende da rede,
dos equipamentos, dos limites de tempo e das consultas externas.

As verificações locais não representam uma inspeção autenticada de todos os
computadores descobertos. A interface informa etapas concluídas, parciais,
indisponíveis ou não aplicáveis. As portas observadas são preservadas quando a
identificação de versões falha.

## Interpretação dos resultados

- **Porta aberta:** indica um serviço acessível no segmento avaliado. Não comprova,
  por si só, uma vulnerabilidade ou a identidade do serviço.
- **Candidato CVE:** possível correspondência a partir das evidências de produto,
  versão e CPE. Confirme configuração, aplicabilidade e correções com o fornecedor.
  A Atena não explora as falhas para confirmar essas correspondências.
- **CVSS:** avaliações publicadas, com máximos separados por versão. Não é uma
  soma das ocorrências, uma nota de maturidade ou um cálculo do risco da empresa.
- **Contagens:** portas, observações técnicas e ocorrências CVE são conjuntos
  diferentes. O mesmo CVE pode aparecer associado a equipamentos ou portas distintos.
- **Cobertura:** `N/D` indica contagem indisponível; um asterisco sinaliza coleta
  parcial. Uma análise sem achados não garante ausência de vulnerabilidades.

O PDF reúne o inventário por equipamento, os achados e os candidatos CVE por
serviço. Usa a descrição em português quando fornecida pela NVD; nos demais
casos, apresenta categorias de fraqueza e impactos em português quando disponíveis.
Os identificadores CVE permitem consultar os registros oficiais. As orientações
de proteção de dados relacionam achados a medidas sugeridas; não certificam
conformidade com a LGPD.

## Chave opcional da NVD

É possível usar a aplicação sem chave. Para configurar uma chave obtida no
[portal da NVD](https://nvd.nist.gov/developers/request-an-api-key), defina a
variável antes de iniciar a Atena, na mesma janela do PowerShell:

```powershell
$env:NVD_API_KEY = "SUA_CHAVE_NVD"
.\.venv\Scripts\python.exe main.py
```

No Linux, use `export NVD_API_KEY="SUA_CHAVE_NVD"`. A aplicação lê a variável
de ambiente; não carrega arquivos `.env` automaticamente. Não inclua sua chave
em arquivos enviados ao repositório.

As consultas usam HTTPS, paginação e cache: uma hora em memória e até 24 horas
em disco. O cache fica em `Atena/cache_nvd.json`, dentro de `%LOCALAPPDATA%` no
Windows, de `$XDG_CACHE_HOME` quando definido, ou de `~/.cache` como alternativa.
Ele guarda respostas e diagnósticos de consultas NVD, não o inventário da rede.

## Estrutura do projeto

| Arquivo ou pasta | Função |
|---|---|
| `main.py` | Ponto de entrada da aplicação |
| `app.py`, `ui/`, `styles.qss` | Interface e navegação |
| `scanner_network.py`, `scanner_local.py`, `execution.py` | Coleta de rede, verificações locais e execução controlada |
| `nvd_client.py`, `cvss.py` | Consultas NVD e organização das avaliações CVSS |
| `utils.py`, `result_sections.py` | Síntese das evidências e contagens |
| `report_generator.py`, `report_text.py`, `orientacoes_lgpd.py` | Relatório e orientações |
| `charts.py`, `ui/charts.py`, `report_fonts.py` | Gráficos e fontes do relatório e da interface |
| `assets/` | Ícones, fontes e respectivos avisos de licença |
| `requirements.txt` | Dependências para executar a aplicação |
| `Atena.spec`, `requirements-build.txt` | Configuração opcional para gerar o executável |
| `version.py` | Identificação da versão da aplicação |

Relatórios de testes, caches Python, ambientes virtuais e pastas de distribuição
não fazem parte do código publicado. O `.gitignore` ajuda a evitar sua inclusão.

## Gerar executável (opcional)

No Windows, com o ambiente virtual preparado:

```powershell
.\.venv\Scripts\python.exe -m pip install -r requirements-build.txt
.\.venv\Scripts\pyinstaller.exe Atena.spec --noconfirm
```

A saída fica em `dist/Atena/`. Distribua a pasta completa, que contém o executável
e seus recursos. O Nmap e o Npcap continuam sendo instalações externas.
Gere e teste a distribuição no sistema de destino antes de utilizá-la.

## Solução de problemas

- **Nmap não encontrado:** execute `nmap --version` no terminal. Confira a
  instalação e o `PATH`; reabra o terminal após instalar.
- **Dependências não instalam:** confira a versão do Python e instale com o
  Python do ambiente virtual, conforme os comandos acima.
- **Nenhum host ou coleta parcial:** confira a faixa, a conexão e os avisos em
  Diagnóstico NVD e cobertura. Bloqueios e limites de tempo afetam a coleta.
- **NVD indisponível ou sem correspondência:** confira a internet e o diagnóstico
  da consulta. Isso não demonstra ausência de vulnerabilidades no serviço.
- **Verificação local indisponível:** consulte o aviso sobre sistema ou permissão.
- **Ícones, fontes ou estilo ausentes:** extraia o projeto completo e preserve
  sua estrutura de pastas.

## Autoria e recursos de terceiros

**Gabriel de Moraes Ferreira Campos** — Bacharelado em Sistemas de Informação,
Centro Universitário La Salle – RJ.

Orientadora: **Profa. Dra. Gyslla Santos de Vasconcelos**.

As fontes Open Sans e os ícones Lucide/Feather possuem avisos de licença em
[`assets/fonts/OpenSans-LICENSE.txt`](assets/fonts/OpenSans-LICENSE.txt) e
[`assets/icons/LICENSE.txt`](assets/icons/LICENSE.txt), respectivamente.
