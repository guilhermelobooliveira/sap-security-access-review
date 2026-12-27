# Revisão demonstrativa de acessos SAP (offline)

Ferramenta de portfólio em Python que lê um CSV local e produz um relatório CSV com sinais para revisão humana: usuário bloqueado, conta expirada, ausência de registro de login, inatividade acima do limite configurado e atribuição de roles listadas como sensíveis.

**É somente uma demonstração defensiva com dados fictícios. Não se conecta ao SAP, não consulta sistemas, não altera acessos e não representa experiência profissional nem substitui controles, políticas ou uma revisão por responsáveis autorizados.** Não use dados pessoais, produtivos ou confidenciais neste exemplo.

## Requisitos e instalação

- Python 3.10 ou superior.
- Nenhuma dependência externa; não há instalação de pacotes.
- Baixe/clon(e) a pasta e execute os comandos a partir dela. O projeto não requer credenciais nem conexão de rede.

```bash
python3 --version
```

## Formato da entrada

CSV UTF-8 (com ou sem BOM), com cabeçalho obrigatório:

| Coluna | Obrigatória | Formato / regra |
|---|---:|---|
| `username` | Sim | Identificador não vazio e único (comparação sem diferenciar maiúsculas/minúsculas). |
| `locked` | Sim | `true/false`, `yes/no`, `y/n`, `1/0`, `x`, `locked/unlocked`, `sim/não` (vazio significa falso). |
| `valid_to` | Sim | Data `YYYY-MM-DD`; vazio significa sem data de expiração informada. |
| `last_logon` | Sim | Data `YYYY-MM-DD`; vazio gera o sinal `SEM_REGISTRO_DE_LOGIN`. |
| `roles` | Sim | Roles separadas por ponto e vírgula (`;`); vazio é permitido. Correspondência de role sensível é exata, sem diferenciar maiúsculas/minúsculas. |
| `full_name` | Não | Nome demonstrativo opcional. |

Datas inválidas, cabeçalho ausente, usuário duplicado ou booleano não reconhecido interrompem a execução sem produzir relatório parcial. Linhas completamente vazias são ignoradas. O CSV é lido como dados; o relatório neutraliza prefixos típicos de fórmula em campos textuais exportados.

## Configurar roles sensíveis

Informe um arquivo UTF-8 com **uma role por linha**. Linhas vazias e comentários iniciados com `#` são ignorados. A lista abaixo é apenas ilustrativa; ajuste-a somente segundo a política aprovada pela organização. A ferramenta não presume que nomes de role sejam universalmente privilegiados.

```text
# Exemplo didático, não uma classificação oficial SAP
Z_ADMIN_DEMO
SAP_ALL_DEMO
```

## Executar

A data de referência é obrigatória e permite resultados reproduzíveis. Por padrão, a conta é sinalizada como inativa se a última entrada ocorrer **há mais de 90 dias** na data de referência; use `--inactivity-days` para alterar o limite. Um login exatamente no limite não é sinalizado. Data futura de último login não é classificada como inatividade por esta versão — valide e trate situações assim conforme suas regras.

```bash
python3 access_review.py \
  --input data/users_sinteticos.csv \
  --output relatorio.csv \
  --as-of 2026-12-01 \
  --inactivity-days 90 \
  --sensitive-roles data/roles_sensiveis_exemplo.txt
```

Argumentos disponíveis: `--input`, `--output`, `--as-of`, `--inactivity-days` (padrão `90`) e `--sensitive-roles` (opcional). Entrada e saída não podem ser o mesmo arquivo; a gravação do relatório é feita por substituição atômica no destino. O comando imprime uma contagem resumida.

## Saída e interpretação

O relatório CSV contém `username`, `full_name`, `findings` e `review_status`. Cada linha corresponde a uma conta. Sinais possíveis incluem `USUARIO_BLOQUEADO`, `CONTA_EXPIRADA`, `SEM_REGISTRO_DE_LOGIN`, `CONTA_INATIVA` e `ROLE_SENSIVEL:<role>`. Mais de um sinal pode aparecer, separado por `|`. `SEM_ALERTAS_NAS_REGRAS_CONFIGURADAS` significa somente que essas verificações não encontraram sinal; não certifica a segurança da conta. Toda ocorrência precisa de validação humana e contexto.

## Exemplo rápido

O arquivo `data/users_sinteticos.csv` e a lista `data/roles_sensiveis_exemplo.txt` são dados inventados. O exemplo acima deve sinalizar `demo.inativo` como inativo, `demo.bloqueado` como bloqueado e `demo.admin` por role de exemplo. Ele também inclui uma conta sem alertas conhecidos.

## Testes

```bash
python3 -m unittest discover -s tests -v
```

## Limitações e uso responsável

- Protótipo educacional; não é ferramenta certificada, produto de auditoria nem orientação oficial SAP.
- Não integra SAP, RFC, APIs, banco de dados, IAM ou qualquer sistema remoto; não lê extrações especiais nem valida a semântica real de estados de conta/roles.
- Regras são simples e configuráveis: a lista de roles é definida por quem executa; não há avaliação de combinações tóxicas, segregação de funções, autorizações efetivas, exceções, contas técnicas ou risco contextual.
- `last_logon` vazio é sinalizado separadamente; a ferramenta não infere que uma conta esteja abandonada. Dados de origem podem estar incompletos ou em outro fuso/calendário.
- O resultado é triagem, não decisão automática. Valide o CSV, a data de referência, regras e achados com responsáveis autorizados antes de qualquer ação.
- A amostra é inteiramente sintética e não deve ser confundida com dados ou histórico profissional de qualquer pessoa.
