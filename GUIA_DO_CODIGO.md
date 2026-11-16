# Guia do código da Atena 1.3.2

A Atena inicia em **main.py**. A tela de progresso coordena a coleta com Nmap e as verificações da máquina local. Quando o perfil inclui a NVD, o cliente consulta candidatos CVE a partir do produto e da versão observados. A síntese alimenta o painel, o inventário, o diagnóstico e o relatório PDF.

~~~text
main.py
  └─ ui/tela_scan.py
       ├─ scanner_network.py
       │    └─ nvd_client.py e cvss.py
       ├─ scanner_local.py
       └─ utils.py e result_sections.py
            ├─ ui/tela_resultado.py, ui/inventario.py e ui/diagnostico.py
            └─ ui/exportacao.py → report_generator.py
~~~

## Coleta e tratamento dos dados

| Arquivo | Papel no projeto |
|---|---|
| `main.py` | Ponto de entrada. `main()` cria a aplicação Qt e a janela `AtenaApp`, que coordena tela inicial, consentimento, perfil, progresso e resultados. Também recebe o pedido de exportação e oferece abrir o PDF salvo. |
| `scanner_network.py` | Define os perfis Rápido, Padrão e Completo. `scan_rede()` descobre os dispositivos, registra portas, tenta identificar serviços por versão e consulta candidatos CVE conforme o perfil. O inventário guarda o estado de cada etapa. |
| `scanner_local.py` | `analisar_maquina_local()` roda as verificações no computador que está executando a Atena. No Windows, consulta portas em escuta, perfis de firewall, compartilhamentos, administradores locais e o último hotfix registrado. No Linux, inclui verificações de UFW e Samba. |
| `nvd_client.py` | `consultar_cves()` resolve o identificador de produto e versão (CPE) no dicionário da NVD e busca registros associados a ele. Trata paginação, espera entre requisições, falhas e cache. Uma consulta concluída pode retornar zero candidatos. |
| `cvss.py` | Extrai avaliações publicadas e conserva versão, nota, vetor, fonte e tipo. `por_versao()` e `selecionar()` aplicam a preferência usada para escolher a avaliação de referência. `texto_nota()` formata a nota para exibição. |
| `execution.py` | `run_job()` executa tarefas em processos supervisionados. `run_command()` executa comandos locais. As operações têm limites de tempo e podem ser interrompidas pelo cancelamento da análise. |
| `utils.py` | Valida o endereço ou a faixa de rede. `resumir_resultados()` consolida inventário, contadores, classificações, máximos CVSS por versão e cobertura para a interface e para o PDF. |
| `result_sections.py` | `linhas_por_ip()` monta as séries de registros técnicos, portas e ocorrências CVE. Define também títulos, cores, unidades e os rótulos de estado dos gráficos e do inventário. |
| `orientacoes_lgpd.py` | Relaciona achados a temas de proteção de dados. `descrever_efeito_cve()` explica impactos possíveis a partir do vetor CVSS. `agrupar_orientacoes()` organiza o que verificar e a primeira medida para cada grupo de achados. |
| `version.py` | Guarda a identificação `1.3.2` usada na aplicação e no relatório. |

## Telas e componentes da interface

| Arquivo | Papel no projeto |
|---|---|
| `ui/__init__.py` | Marca a pasta `ui` como um pacote Python. O arquivo vazio permite organizar as importações de telas e componentes. |
| `ui/tela_inicial.py` | Mostra a apresentação da Atena, o IP detectado e os botões para configurar e iniciar a análise. |
| `ui/tela_consentimento.py` | Exibe o termo de uso e controla a confirmação do operador antes da seleção de perfil. |
| `ui/tela_nivel.py` | Apresenta os três perfis e envia a escolha para a janela principal. Os parâmetros efetivos da coleta são definidos em `scanner_network.py`. |
| `ui/tela_scan.py` | Apresenta o andamento e o botão de cancelamento. A classe `ScanThread` coordena a coleta, a verificação local e a consolidação em segundo plano. |
| `ui/tela_resultado.py` | Exibe o indicador CVSS, os contadores, os gráficos por IP e os botões de inventário, diagnóstico e PDF. `ScoreGauge` desenha o indicador de nota. |
| `ui/inventario.py` | Organiza a consulta por equipamento. Mostra portas, produtos, versões, candidatos, avaliações publicadas e observações ligadas ao endereço selecionado. |
| `ui/diagnostico.py` | Expõe os estados da coleta e da NVD, os avisos, o motivo de falha, o CPE consultado e as verificações da máquina local. |
| `ui/detalhes.py` | Reúne estruturas visuais reutilizadas pelas janelas de inventário e diagnóstico. Inclui a lista de navegação, os cartões de texto e os rótulos de estado. |
| `ui/charts.py` | `BarrasPorIP` desenha os gráficos interativos do painel. Usa as séries preparadas por `result_sections.py`. |
| `ui/widgets.py` | Centraliza botões, cartões, ícones e layouts compartilhados pelas telas. Resolve os caminhos dos recursos tanto pelo código-fonte como no empacotamento. |
| `ui/exportacao.py` | `ExportThread` chama o gerador de PDF em segundo plano e sinaliza sucesso ou erro à janela principal. |
| `styles.qss` | Folha de estilos Qt para cores, margens, tipos de botão, cartões e estados visuais. |

## Relatório PDF

| Arquivo | Papel no projeto |
|---|---|
| `report_generator.py` | `gerar_pdf()` usa ReportLab para montar as seções, tabelas, referências e a paginação. Recebe o inventário e a síntese da execução. |
| `report_text.py` | Prepara textos curtos em português para o relatório. Usa a descrição publicada em português quando disponível. Nos outros casos, apresenta as categorias conhecidas e os possíveis impactos registrados. |
| `charts.py` | `grafico_ip_png()` desenha as barras do PDF com Matplotlib, a partir das mesmas séries usadas pelo painel. |
| `report_fonts.py` | Localiza as fontes Open Sans do projeto e aplica-as aos gráficos. O gerador usa os mesmos arquivos para registrar as fontes do PDF. |

## Instalação, diagnóstico e documentação

| Arquivo | Papel no projeto |
|---|---|
| `README.md` | Orienta a instalação, a execução, a configuração geral e a interpretação dos resultados da versão 1.3.2. |
| `requirements.txt` | Lista as bibliotecas Python necessárias para executar a interface, as verificações e o gerador. Nmap e Npcap seguem as instruções do README. |
| `requirements-build.txt` | Inclui o PyInstaller para quem precisa construir um executável. |
| `Atena.spec` | Receita do PyInstaller. Define o ponto de entrada e inclui a folha de estilos, os ícones e as fontes no pacote criado. |
| `.gitignore` | Exclui ambientes virtuais, cache, pastas de compilação, PDFs e arquivos locais de configuração da área normal de versionamento. |
| `registrar_ambiente.py` | Registra plataforma, privilégios, versões e informações úteis para reproduzir as condições de uma execução. |
| `testar_nvd.py` | Permite verificar isoladamente o cliente NVD de um produto e uma versão, pelo terminal. |
| `CHECKLIST_ENSAIO.md` | Roteiro para planejar e documentar as coletas, as repetições e as conferências do TCC. |
| `VALIDACAO.md` | Registro da revisão técnica realizada com evidências anteriores, consultas públicas e reprocessamento parcial. |
| `EVIDENCIAS_NVD_2026-10-31.txt` | Registro datado das consultas reais à NVD, com estados, CPEs e avaliações recuperadas. |
| `GUIA_DO_CODIGO.md` | Este mapa dos arquivos e das funções principais. |

## Recursos visuais

| Arquivo | Papel no projeto |
|---|---|
| `assets/fonts/OpenSans-Regular.ttf` | Fonte de texto do PDF e de seus gráficos. Também é carregada para uso na aplicação. |
| `assets/fonts/OpenSans-Bold.ttf` | Variante de destaque para títulos e trechos em negrito. |
| `assets/fonts/OpenSans-LICENSE.txt` | Termos de licença e redistribuição da fonte. |
| `assets/icons/arrow-left.svg` | Ícone de voltar ou iniciar uma nova análise. |
| `assets/icons/arrow-right.svg` | Ícone de avançar na navegação. |
| `assets/icons/check-white.svg` | Marca branca de caixa de seleção, carregada pela folha de estilos. |
| `assets/icons/check.svg` | Marca de confirmação ou indicação de recurso disponível em um perfil. |
| `assets/icons/file-text.svg` | Ícone associado à geração do relatório. |
| `assets/icons/info.svg` | Ícone de informação usado no diagnóstico. |
| `assets/icons/lock.svg` | Cadeado usado em elementos ligados a segurança e consultas NVD. |
| `assets/icons/network.svg` | Ícone da rede e dos serviços observados. |
| `assets/icons/play.svg` | Ícone de iniciar a análise. |
| `assets/icons/radar.svg` | Ícone usado no cartão do perfil Completo. |
| `assets/icons/scan-line.svg` | Ícone usado no progresso da análise. |
| `assets/icons/server.svg` | Ícone de equipamentos e inventário. |
| `assets/icons/settings.svg` | Ícone de acesso à configuração. |
| `assets/icons/shield-check.svg` | Ícone de proteção de dados e segurança. |
| `assets/icons/shield.svg` | Símbolo da Atena na tela inicial. |
| `assets/icons/target.svg` | Ícone usado no cartão do perfil Padrão. |
| `assets/icons/x.svg` | Ícone de cancelar ou de indicar recurso fora do perfil. |
| `assets/icons/zap.svg` | Ícone de raio usado no cartão do perfil Rápido. |

## Por onde começar a ler

Abra `main.py` e localize a classe `AtenaApp`. Em seguida, leia `ScanThread` em `ui/tela_scan.py` para ver como a coleta de rede, as verificações locais e a síntese são chamadas. Para entender de onde vem uma informação do PDF, acompanhe `resumir_resultados()` em `utils.py` e depois `gerar_pdf()` em `report_generator.py`.
