# Ensaio integrado a documentar

## Ambiente

- Identificar o cenário: doméstico ou segmento institucional autorizado.
- Registrar autorização, faixa /24, período e ponto de conexão com o responsável.
- Executar `python registrar_ambiente.py`; registrar máquina, interface e privilégios.
- Identificar dispositivos e serviços conhecidos com informações do administrador
  ou inspeção dos equipamentos; outra execução Nmap não é referência independente.

## Execuções

- Executar Rápido, Padrão e Completo; sugerem-se três repetições por perfil.
- Registrar cache NVD vazio ou preenchido e presença de chave (sem registrar a chave).
- Guardar perfil, duração total, hosts descobertos, portas concluídas e falhas.
- Guardar PDF e capturas relevantes; não há exportação de resultados JSON.
- Diferenciar diferenças esperadas de escopo de erros: Rápido não consulta NVD;
  as listas de portas não são cumulativas.

## Conferência

- Comparar dispositivos conhecidos e observados; explicar os que não responderam.
- Conferir portas e serviços dentro do escopo de cada perfil.
- Selecionar candidatos CVE e validar produto, versão, condições e correções do fornecedor.
- Registrar associação sustentada, indevida ou indeterminada; contar não verificados.
- Conferir notas, versão, fonte e vetor com a publicação original.
- Conferir soma das barras e combinação CVE/host/protocolo/porta; separar CVEs distintos.
- Conferir hosts sem coleta, consultas dispensadas e notas ausentes.
- Conferir comandos Windows nativamente e estados reais de firewall/compartilhamentos.
- Exercitar cancelamento, término, fechamento e exportação PDF.

## Registro por caso

Código | Ambiente | Perfil | Condição conhecida | Esperado | Observado | Evidência | Análise

Não preencher resultados antes da execução. Se o ensaio institucional não for autorizado,
registrar a limitação e usar um laboratório controlado adicional, identificado como tal.
