# Verificação da Atena 1.3.2 — 31/10/2026

## Consultas reais à NVD

Foram usados exclusivamente os produtos e versões visíveis nos prints enviados.
Não foi acessada a rede privada do usuário. As consultas enviam produto/CPE à NVD,
sem enviar os IPs locais. Não foram usadas respostas substituídas, mocks ou CVEs
inseridos no código para obter barras.

A chamada antiga `consultar_cves("dnsmasq", "2.84rc2")`, com a dependência 0.8.3,
resolveu o CPE e falhou na busca CVE com HTTP 404. A URL continha
`isVulnerable=True`. No cliente corrigido, a flag segue sem valor; foram exercitados
o dicionário CPE, a API CVE, os processos spawn, a transferência de dicionários e
a extração das avaliações. A chave NVD não foi necessária nessas consultas.

| Produto/versão observados | Candidatos retornados pela consulta corrigida | Maior CVSS 3.1 publicado |
|---|---:|---:|
| Dropbear sshd 2020.81 | 2 | 7,5 |
| dnsmasq 2.84rc2 | 6 | 7,5 |
| mini_httpd 1.30 (26Oct2018) | 0 | N/D |

São contagens obtidas nessa data e rota; a base pode mudar. Zero no mini_httpd
significa nenhum candidato recuperado por esse CPE na consulta, não certificação
de segurança ou ausência absoluta de publicações. Não foi forçada outra associação.

O CPE antigo `matt_johnston:dropbear_ssh_server` retornou zero entradas no
dicionário. O CPE atual `dropbear_ssh_project:dropbear_ssh:2020.81` retornou uma.
O mini_httpd estava ausente do mapa do Atena; seu CPE exato existe no dicionário.
O dnsmasq 2.84rc2 foi resolvido como versão 2.84, update rc2, sem descartar o sufixo.

## Reprocessamento parcial dos dados fornecidos

O inventário das imagens (6 hosts e 10 portas observadas) foi transcrito apenas
para conferir a síntese e a renderização da interface. Os estados de portas foram
mantidos conforme os prints, incluindo a falha de 192.168.15.28. Não houve nova
coleta de portas nem verificação local. Só os três produtos da tabela foram
consultados nesta verificação; os demais permaneceram não verificados.

- As 8 ocorrências candidatas recebidas produziram 4 altas e 4 médias, conforme
  as notas publicadas selecionadas; zero críticas permaneceu zero.
- As 3 observações de portas já visíveis nos prints foram preservadas: SSH e HTTP
  médias; SMB alta. São regras orientativas, não CVEs ou vulnerabilidades comprovadas.
- O resumo combinado de registros técnicos ficou com 5 altos e 6 médios. Ele é
  apresentado separadamente do resumo exclusivo de candidatos CVE.
- As somas dos registros, resumos e barras foram conferidas com os dados recebidos.
- O máximo CVSS 3.1 resultante foi 7,5; o máximo 2.0 foi 4,3, em versões separadas.
- As avaliações recuperadas foram comparadas às métricas dos envelopes originais
  recebidos da API, preservando fonte, tipo e vetor.
- A tela de resultados foi instanciada e renderizada com Qt fora de tela; foram
  conferidos o indicador, os resumos, o inventário e as três vistas de barras.

Esses valores documentam uma verificação de integração com dados reais fornecidos
mais publicações reais. Não representam um novo ensaio de campo, uma varredura
completa nem confirmação de exploração possível. Por exemplo, CVE-2021-36369
possui condições referentes ao cliente SSH; observar sshd no banner não confirma
que essas condições existam no roteador.

## Revisão de código

- Sintaxe de todos os módulos Python conferida.
- Análise estática dos módulos alterados.
- A comunicação NVD não depende mais de nvdlib; usa urllib/json da biblioteca padrão.
- Flags sem valor, paginação e falhas explícitas; listas vazias só são conclusivas
  para consultas concluídas. CPE não resolvido continua não verificado.
- O script `testar_nvd.py` usa o mesmo caminho público da aplicação e mostra
  erros e avaliações recebidos de verdade.
- O gerador PDF e os módulos de desenho dos gráficos não foram alterados nesta versão.

## Ainda depende do ambiente do usuário

Nova execução com Nmap na rede autorizada, consultas a partir da conexão do usuário,
verificações Windows, cancelamento durante coleta, geração/conferência do PDF real
e medição de precisão/desempenho não foram realizados nesta revisão. A falha de
coleta do IP final .28 não pode ter sua causa determinada sem XML/logs da execução;
ela permanece sinalizada e não foi convertida em coleta concluída.

Use `CHECKLIST_ENSAIO.md` para documentar os testes de campo. Não apresentar os
candidatos NVD ou o reprocessamento das imagens como vulnerabilidades confirmadas.
