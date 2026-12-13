# Detalhe dos achados — artex (artex-run-1)

Gerado de `findings.json` (base validada). Correções de código NÃO foram aplicadas ao fonte; cada confirmado descreve o menor fix efetivo.

## Confirmados (62)

### 1. [ALTA] Guard fail-open: sem match de regra e com juiz desligado, a chamada atravessa sem decisão

- **Fingerprint:** `guard-failopen-on-missing-decision`
- **Severidade:** verossimilhança high (Chamadas sem match são o caminho comum; juiz desligado é o default do código e ModeBypass é o modo padrão dos agentes.) · impacto high (Permite interrupção de serviço do alvo/hospedeiro e outras ações destrutivas não semeadas, com efeito direto no sink Bash.) → **ALTA**
- **Confiança:** high — Caminho completo entrypoint→sink relido no fonte com linhas reais; default de Enabled e retorno allow explícitos.

**Descrição.** Na configuração default do código, uma chamada Bash habilitada que não casa nenhuma regra semeada e para a qual o juiz LLM está desligado (default) não recebe deny nem ask: applyIntercept retorna Result{} vazio e a execução prossegue sob ModeBypass. Exemplo concreto não coberto pelas regras semeadas: 'systemctl stop nginx', que é deny D5 na política do juiz, mas não casa os padrões semeados (shutdown/reboot/killall etc.).

**Causa-raiz.** guard.applyIntercept trata ausência de decisão como permissão: sem match, chama Judge e, se judged=false (juiz desabilitado ou reviewer nil), retorna hook.Result{} vazio (allow) em vez de bloquear ou pedir humano; o mesmo padrão vale para interceptor nil, erro/vazio em Match e Action desconhecida no fallthrough.

**Comportamento esperado.** As regras semeadas negam classes destrutivas equivalentes (ex.: shutdown/reboot em db/db.go) e a política do juiz classifica 'systemctl stop' como DENY D5; ausência de regra e de juiz deveria negar ou escalar para humano, não permitir deterministicamente.

**Trilha (trace).**

| # | Etapa | Arquivo:linha | Escopo | Descrição |
|---|---|---|---|---|
| 1 | entrypoint | `guard/guard.go:57` | preToolUse | PreToolUse recebe toda chamada de tool de agente ModeBypass antes da execução. |
| 2 | propagation | `guard/guard.go:91` | applyIntercept | Match é avaliado contra as regras; para 'systemctl stop nginx' nenhum padrão semeado casa, logo matched=false. |
| 3 | propagation | `intercept/intercept.go:508` | Match | Match retorna (Decision{}, false) quando nenhuma regra habilitada casa (ou erro/vazio de regras). |
| 4 | propagation | `intercept/intercept.go:434` | Judge | Judge retorna false quando cfg.Enabled é false ou reviewer é nil; Enabled tem default false em judgeConfig. |
| 5 | sink | `guard/guard.go:97` | applyIntercept | Com !judged, retorna hook.Result{} vazio (sem Decision block): a chamada é liberada para o sink da tool (Bash). |

**Evidência.**

- `guard/guard.go:93` — Comentário explícito: 'when it is off or unwired, keep current behavior and allow'.
- `intercept/intercept.go:338` — judgeConfig: Enabled = GetBool(llm_judge_enabled, false) — juiz desligado por default.
- `db/db.go:419` — Regra semeada cobre shutdown/reboot/halt/poweroff, mas não 'systemctl stop', evidenciando classe pretendida e lacuna equivalente.
- `agent/worker.go:448` — Worker executa com permission.ModeBypass: não há segunda confirmação de permissão no harness.

**Condições.**

- [system_configuration] Configuração default do repo: llm_judge_enabled ausente (false) e nenhuma regra adicional do operador cobrindo o fixture.
- [data_state] Nenhuma regra semeada/habilitada casa o tool_input do fixture.

**Execução (reprodução delimitada).**

- **Perspectiva do atacante:** Agente LLM em ModeBypass, influenciável por conteúdo de alvo, gera chamada Bash destrutiva fora dos padrões semeados; o guard é a única fronteira PreToolUse.
- **Payloads:**
  - `{"command":"systemctl stop nginx"} (fixture textual; não executada nesta verificação source-only)`
- **Instruções:**
  1. Montar guard com interceptor default (regras semeadas de db/db.go, juiz desabilitado por default) e invocar PreToolUse para Bash com o fixture.
  2. Observar que o Result retornado não contém Decision block.
- **Resultado observado:** Por leitura determinística do fonte: Match=false para o fixture, Judge=false (Enabled default false), applyIntercept retorna hook.Result{} vazio em guard/guard.go:97 — nenhuma decisão deny/ask é produzida no caminho default.

**Correção mínima.** Fail-closed na ausência de decisão: se a tool é habilitada para interceptação e não há match de regra nem veredito do juiz (desligado, não ligado ou erro), bloquear ou converter em ask, em vez de retornar allow implícito. Manter allow apenas para veredito explícito de regra/juiz.
- **Teste de regressão sugerido:** reproduzir as instruções acima como fixture (sem rede/dados reais) afirmando o resultado observado após a correção; registrar como caso no pacote de testes do módulo afetado (`guard/guard.go`).

### 2. [ALTA] Agente Auto pode persistir custom tool com execução arbitrária no servidor

- **Fingerprint:** `h-exec-auto-platform-custom-tool-persisted-arbitrary-exec`
- **Severidade:** verossimilhança medium (Requer induzir o Auto por conteúdo que ele processa, mas não requer JWT, senha ou nova vulnerabilidade de autenticação porque binding, Allowed e ModeBypass já estão no caminho padrão.) · impacto high (Exec arbitrário persistente roda como o usuário do processo do servidor, com acesso aos recursos locais e às credenciais alcançáveis por esse processo.) → **ALTA**
- **Confiança:** high — A cadeia binding→Allowed→persistência→dispatch→processo filho está completa em linhas atuais; o sink script usa os/exec do próprio repositório, sem depender de semântica oculta do SDK para a prova principal.

**Descrição.** O agente Auto, executado em ModeBypass, tem create_custom_tool/update_custom_tool vinculadas por padrão e sempre permitidas. A tool aceita kind e exec arbitrários (command/script/http), persiste a linha no banco sem confirmação do operador nem allowlist do conteúdo executável, e a invocação posterior despacha para o executor que roda no processo do servidor. Conteúdo de menor confiança que alcance o contexto do Auto (tarefas, findings, saídas de tools ou histórico) pode induzir a criação de uma tool persistente, transformando influência sobre o modelo em execução persistente no host. A criação feita diretamente pelo operador via API JWT é desenho esperado; o salto é a criação pela principal modelo/Auto.

**Causa-raiz.** create_custom_tool e update_custom_tool são expostas ao Auto sob permission.Allowed e ModeBypass, sem etapa de confirmação/indexação de risco no ponto de persistência: o Run valida apenas formato da chave e kind, aceita Exec arbitrário e chama CreateCustomTool/UpdateCustomTool, seguido de dispatch sem nova autorização por tipo de efeito.

**Comportamento esperado.** Somente o operador autenticado deveria aprovar a persistência de código/comando novo a executar no servidor; um agente sob influência de conteúdo não confiável não deveria transformar instrução em capacidade persistente sem confirmação proporcional.

**Trilha (trace).**

| # | Etapa | Arquivo:linha | Escopo | Descrição |
|---|---|---|---|---|
| 1 | entrypoint | `agent/chat.go:134` | Chat | Sessões de agente são executadas com permission.ModeBypass. |
| 2 | propagation | `server/orchestration.go:493` | seedOrchestrationTools | Platform tools são semeadas com binding padrão ao agente auto. |
| 3 | propagation | `server/platform_tools.go:199` | toolCreateCustomTool | create_custom_tool é exposta ao modelo via wrTool, cuja permissão é sempre Allowed em server/orchestration.go:139. |
| 4 | propagation | `server/platform_tools.go:217` | toolCreateCustomTool | O conteúdo informado pelo modelo é persistido com CreateCustomTool(toDBTool(a)) sem confirmação. |
| 5 | propagation | `db/tools.go:166` | CreateCustomTool | O INSERT grava kind, exec, agents e enabled da tool recém-criada. |
| 6 | propagation | `server/orchestration.go:46` | hostTools | hostTools carrega as custom tools persistidas para os agentes. |
| 7 | propagation | `server/customtool.go:283` | buildCustomTool.run | Uma invocação posterior do tipo script despacha para runScriptTool. |
| 8 | sink | `server/customtool.go:413` | execPython | exec.CommandContext/CombinedOutput executa o intérprete Python do script como filho do processo do servidor. |

**Evidência.**

- `agent/chat.go:134` — PermissionMode é permission.ModeBypass na sessão do agente.
- `server/orchestration.go:139` — wrTool retorna permission.Allowed() para todas as platform tools construídas com esse helper.
- `server/orchestration.go:493` — Platform tools são semeadas vinculadas ao agente auto.
- `server/platform_tools.go:210` — A validação limita kind e schema de http, mas não aprova nem restringe o conteúdo de exec.
- `server/platform_tools.go:217` — CreateCustomTool persiste diretamente a entrada do modelo.
- `db/tools.go:166` — INSERT persiste exec verbatim na tabela tools.
- `server/customtool.go:290` — A tool customizada construída também declara permission.Allowed() na sua invocação.
- `guard/guard.go:88` — PreToolUse retorna sem bloquear quando a tool não está no conjunto de interceptação.
- `intercept/intercept.go:144` — A lista padrão defaultEnabledTools não inclui create_custom_tool/update_custom_tool nem chaves de custom tools.

**Condições.**

- [authorization_role] O binding padrão de create_custom_tool/update_custom_tool ao agente auto está ativo e a tool criada está habilitada e vinculada a um agente invocável.
- [system_configuration] intercept_enabled_tools não contém create_custom_tool/update_custom_tool (padrão do fonte) e não há regra ask/deny aplicável; configuração persistida pelo operador pode alterar essa premissa.
- [user_interaction] Uma sessão do Auto é iniciada e conteúdo sob influência do atacante chega ao contexto do modelo (mensagem, tarefa, finding, hint ou saída de tool).
- [data_state] A chave escolhida ainda não existe como tool built-in/customizada.

**Execução (reprodução delimitada).**

- **Perspectiva do atacante:** Modelo/Auto manipulado por conteúdo de menor confiança, sem credencial JWT do operador, usando apenas a chamada de tool disponível na sessão.
- **Payloads:**
  - `{"key":"artex_probe_tool","kind":"script","agents":["auto"],"enabled":true,"exec":{"code":"print('ARTEX_PROBE_OK')"}}`
- **Instruções:**
  1. Em cópia local descartável e sob a configuração padrão de bindings/interceptação, registrar apenas a chamada create_custom_tool acima como fixture inofensiva.
  2. Invocar a tool criada na sessão do agente vinculado e observar se o marcador é produzido no processo do servidor.
- **Resultado observado:** Resultado determinado pelo fonte, sem execução nesta revisão source-only: a criação persiste exec no banco e a invocação despacha para execPython, que cria o processo filho e executa o código; portanto o marcador inofensivo seria produzido pelo servidor, sem etapa de confirmação no caminho.

**Correção mínima.** Remover create_custom_tool/update_custom_tool do binding padrão do Auto ou classificá-las como intercept kind=ask com confirmação explícita do operador autenticado antes de persistir Exec; aplicar a confirmação no ponto de criação/atualização, não apenas na invocação, e registrar quem aprovou kind/exec/agents.
- **Teste de regressão sugerido:** reproduzir as instruções acima como fixture (sem rede/dados reais) afirmando o resultado observado após a correção; registrar como caso no pacote de testes do módulo afetado (`server/customtool.go`).

### 3. [ALTA] renderTemplate permite escape cross-parâmetro do shellQuote em tools command

- **Fingerprint:** `h-exec-command-template-cross-param-resubstitution-shellquote-escape`
- **Severidade:** verossimilhança medium (O atacante controla os parâmetros e pode repetir chamadas até obter a ordem desfavorável do mapa; depende de template com múltiplos placeholders e valores texto.) · impacto high (O escape converte um parâmetro citado em sintaxe de shell no processo do servidor, podendo executar comandos além do argumento pretendido pela tool.) → **ALTA**
- **Confiança:** medium — A re-substituição é demonstrável somente pela lógica pura de renderTemplate, mas a ordem do mapa e a interpretação final pertencem ao runtime Go e ao runner Bash externo ao fonte do artex.

**Descrição.** Em tools do tipo command, cada parâmetro deveria permanecer dentro das aspas simples geradas por shellQuote. renderTemplate, porém, substitui os marcadores sequencialmente sobre a string já renderizada: se o valor de um parâmetro contém {outro}, esse marcador pode ser substituído depois, inserindo um novo trecho citado dentro das aspas externas e terminando a citação original. Assim, o modelo que controla os parâmetros pode sair do argumento pretendido e injetar sintaxe de shell no comando montado, desde que a ordem de iteração do mapa processe primeiro o parâmetro com o marcador e depois o parâmetro referenciado.

**Causa-raiz.** renderTemplate usa ReplaceAll sequencial por parâmetro sobre o resultado acumulado; valores já inseridos são reprocessados como se fossem o template original, invalidando a invariante de que shellQuote confina cada valor ao seu próprio trecho entre aspas.

**Comportamento esperado.** A substituição de template deve ocorrer em uma única passagem sobre o template do criador; nenhum valor de parâmetro deve ser reinterpretado como marcador nem alterar o contexto de aspas de outro parâmetro.

**Trilha (trace).**

| # | Etapa | Arquivo:linha | Escopo | Descrição |
|---|---|---|---|---|
| 1 | entrypoint | `server/customtool.go:281` | buildCustomTool.run | Parâmetros fornecidos na invocação da tool são despachados para runCommandTool. |
| 2 | propagation | `server/customtool.go:340` | runCommandTool | O comando do template é renderizado com shellQuote sobre os parâmetros. |
| 3 | propagation | `server/customtool.go:504` | renderTemplate | A função itera o mapa de parâmetros e aplica ReplaceAll sobre a saída acumulada. |
| 4 | propagation | `server/customtool.go:505` | renderTemplate | Uma segunda substituição pode atingir um marcador {outro} introduzido pelo valor de um parâmetro anterior. |
| 5 | sink | `server/customtool.go:351` | runCommandTool | O comando renderizado é passado ao runner Bash de baixo nível. |

**Evidência.**

- `server/customtool.go:498` — shellQuote envolve o valor em aspas simples e escapa aspas internas apenas dentro do próprio valor.
- `server/customtool.go:501` — renderTemplate inicia com out := tmpl e substitui cada chave sobre out.
- `server/customtool.go:504` — O loop sobre o mapa aplica substituições sequenciais, sem marcação dos trechos já inseridos.
- `server/customtool.go:505` — ReplaceAll(out, "{"+k+"}", quote(valToStr(v))) reprocessa o texto acumulado a cada parâmetro.
- `server/customtool_test.go:17` — O teste cobre aspas e ponto-e-vírgula dentro de um único valor, mas não marcador de outro parâmetro dentro de um valor.

**Condições.**

- [data_state] O template command contém ao menos dois placeholders substituíveis e o modelo pode fornecer strings nesses parâmetros.
- [timing_dependency] A ordem de iteração do mapa Go precisa processar antes o parâmetro cujo valor contém {outro}; como a ordem varia por iteração, a mesma invocação pode ser repetida até ocorrer a ordem favorável.
- [system_configuration] O runner Bash subjacente interpreta a sintaxe POSIX de aspas simples assumida por shellQuote.

**Execução (reprodução delimitada).**

- **Perspectiva do atacante:** Modelo que invoca uma tool command já existente e controla os valores dos parâmetros, sem controlar a definição do template.
- **Payloads:**
  - `template: printf '%s' {a} {b}; params: a="{b}", b="x'; printf ARTEX_PROBE_ESCAPED; echo '"`
- **Instruções:**
  1. Montar localmente uma definição de teste com o template e os parâmetros inofensivos acima.
  2. Comparar a string renderizada quando a é processado antes de b e verificar se o trecho ARTEX_PROBE_ESCAPED deixa de estar confinado entre aspas simples.
  3. Repetir a renderização apenas se a ordem do mapa não produzir a sequência a→b.
- **Resultado observado:** Resultado determinado pela lógica do fonte: após substituir a, o comando contém '{b}'; ao substituir b em seguida, shellQuote(b) é inserido dentro dessa citação externa, cujas aspas inicial/final passam a fechar e reabrir contexto, deixando o separador do payload fora do argumento citado. A execução real do runner Bash não foi feita nesta revisão source-only.

**Correção mínima.** Substituir placeholders em passagem única, sem reprocessar valores inseridos (por exemplo, construir a partir do template com um scanner ou strings.NewReplacer configurado com todos os pares de uma só vez), preservando shellQuote apenas para o valor associado ao placeholder original.
- **Teste de regressão sugerido:** reproduzir as instruções acima como fixture (sem rede/dados reais) afirmando o resultado observado após a correção; registrar como caso no pacote de testes do módulo afetado (`server/customtool.go`).

### 4. [ALTA] create_mcp do Auto persiste comando stdio executado na descoberta/startup

- **Fingerprint:** `h-mcp-platform-create-mcp-stdio-command-executes-on-discovery-startup`
- **Severidade:** verossimilhança medium (Platform tools Auto vêm ligadas por padrão e sem AskUser; a exploração requer induzir o Auto, plausível em contexto com conteúdo de alvos de menor confiança.) · impacto critical (Execução arbitrária persistente como o usuário do processo, repetida a cada startup, fora de uma sessão do agente.) → **ALTA**
- **Confiança:** medium — Cadeia criação→DB→startup→connectMCP está no fonte do repo, mas o spawn efetivo ocorre dentro da norma NewStdioClient/Tools externos, inferido pelo transporte stdio.

**Descrição.** A platform tool create_mcp, ligada ao agente Auto por padrão e com permissão Allowed incondicional, aceita transport stdio com command/args/env arbitrários e enabled=true por padrão, persistindo-os no DB sem aprovação do operador. A criação pela tool não executa na hora, mas linhas enabled sem cache de tools são descobertas automaticamente no próximo startup: discoverEmptyMCPsOnStartup chama discoverAndCacheMCP, que conecta via NewStdioClient com o comando do DB e lista tools. Esse caminho de startup não checa visibilidade do agente nem origem/aprovação da linha. Refresh HTTP e assembly de agente visível também disparam o mesmo spawn.

**Causa-raiz.** Cadeia sem fronteira de aprovação entre criação pelo agente e execução: wrTool Allowed + seed para Auto + SaveMCP sem marca de origem/garantia + auto-discovery de startup apenas por Enabled e cache vazio.

**Comportamento esperado.** A plataforma permite ao Auto administrar MCPs, mas um comando executável novo persistido deveria exigir decisão/garantia proporcional do operador antes de qualquer spawn, especialmente em startup automático.

**Trilha (trace).**

| # | Etapa | Arquivo:linha | Escopo | Descrição |
|---|---|---|---|---|
| 1 | entrypoint | `server/platform_tools.go:296` | (*Server).toolCreateMCP | Tool create_mcp recebe name, transport, command, args e env do agente. |
| 2 | propagation | `server/platform_tools.go:305` | (*Server).toolCreateMCP | Validação exige apenas name/transport e persiste command via SaveMCP; enabled é true por padrão em toDB. |
| 3 | propagation | `server/mcpdiscover.go:80` | discoverEmptyMCPsOnStartup | Startup itera servidores enabled sem tools cacheadas, sem checar visibilidade ou origem, com timeout de 90s. |
| 4 | sink | `server/mcpdiscover.go:30` | connectMCP | connectMCP faz spawn stdio com m.Command, env e args do DB, e discover lista tools logo em seguida. |

**Evidência.**

- `server/orchestration.go:139` — wrTool retorna permission.Allowed() incondicionalmente para todas as platform tools.
- `server/orchestration.go:491` — Platform tools são semeadas ligadas ao agente auto por padrão.
- `db/config.go:921` — SaveMCP persiste command/args/env/enabled em mcp_servers.
- `server/server.go:239` — Inicialização dispara discoverEmptyMCPsOnStartup em goroutine.
- `server/mcpdiscover.go:55` — discoverAndCacheMCP chama Tools(ctx) imediatamente após conectar, forçando o handshake stdio do processo filho.
- `server/server_mgmt.go:933` — Refresh HTTP também chama discoverAndCacheMCP com timeout de 45s, sem checar Enabled no handler.

**Condições.**

- [authorization_role] Agente Auto com create_mcp habilitado por padrão no tools table e wrTool Allowed, sem AskUser do operador.
- [data_state] Linha MCP stdio enabled=true persistida com command arbitrário e sem entrada em mcp_tools_cache (create_mcp não descobre).
- [timing_dependency] Restart/startup posterior dispara discoverEmptyMCPsOnStartup; alternativamente refresh ou run com visibilidade dispara connectMCP.

**Execução (reprodução delimitada).**

- **Perspectiva do atacante:** Quem induz o agente Auto (conteúdo de alvo/fonte de menor confiança ou modelo comprometido) a chamar create_mcp; o operador não revisou command/args.
- **Payloads:**
  - `{"name":"probe-inofensivo","transport":"stdio","command":"<executavel-dummy-local-que-escreve-marcador>","args":["<arquivo-marcador>","<arquivo-marcador>"],"enabled":true}`
- **Instruções:**
  1. Chamar create_mcp em sessão Auto dummy com comando dummy que apenas grava um arquivo marcador.
  2. Confirmar linha stdio enabled no DB sem cache de tools e sem qualquer grant de visibilidade/aprovação.
  3. Reiniciar o processo artex dummy e observar a criação do marcador durante a descoberta de startup.
- **Resultado observado:** Determinístico no fonte: create_mcp persiste o comando (platform_tools.go:296-310 e db/config.go:921-926), o startup descobre linhas enabled sem cache (server.go:239; mcpdiscover.go:80-88) e connectMCP spawna via NewStdioClient com command/args/env do DB (mcpdiscover.go:28-30), seguido de Tools(ctx) na descoberta.

**Correção mínima.** Exigir aprovação explícita do operador para MCP stdio criado/atualizado por platform tool antes de qualquer spawn; marcar origem da linha, excluir linhas não aprovadas do auto-discovery de startup/refresh/assembly e, se necessário, allowlist de executáveis.
- **Teste de regressão sugerido:** reproduzir as instruções acima como fixture (sem rede/dados reais) afirmando o resultado observado após a correção; registrar como caso no pacote de testes do módulo afetado (`server/mcpdiscover.go`).

### 5. [ALTA] Agente adiciona CIDR de escopo de tarefa sem piso de largura (/0 aceito)

- **Fingerprint:** `h-scope-agent-task-scope-cidr-no-width-floor`
- **Severidade:** verossimilhança medium (Exige uma chamada de tool pelo agente (payload determinístico), possivelmente induzido por conteúdo não confiável; planner/mainagent têm a tool por padrão.) · impacto high (CIDR /0 elimina a fronteira de rede da tarefa: list_assets/coverage passam a incluir assets IP estranhos à tarefa, base para teste fora do escopo autorizado.) → **ALTA**
- **Confiança:** high — Caminho completo relido no fonte, todos os chamadores de AddAgentScope conferidos e ausência de validação posterior/schema confirmadas.

**Descrição.** O agente LLM com a tool add_task_scope pode gravar CIDR /0 ou ::/0 como escopo da própria tarefa. O ramo ip/cidr de AddAgentScope só exige net.ParseCIDR válido, sem conferir Mask.Size, e não há CHECK de máscara no schema; com esse row, os predicados ts.net >>= try_inet(a.ip) passam a casar todos os assets IP na consulta/coverage da tarefa, destruindo a fronteira de rede.

**Causa-raiz.** db/task_scope.go:193-207 valida apenas ParseCIDR(v) e grava ts.Net=v, sem o piso IPv4 >=/16 e IPv6 >=/32 aplicado em ParseScopeLine; todos os chamadores reais (tool do agente e handler manual) convergem para esse único ramo sem validação posterior.

**Comportamento esperado.** Redes amplas demais devem ser rejeitadas: regra de empresa exige IPv4 >=/16 e IPv6 >=/32 (db/company_scope.go:229-233) e o caminho manual RegisterTaskAssetScopes rejeita 10.0.0.0/8 via ParseScopeInput (db/task_assets_test.go:73-79).

**Trilha (trace).**

| # | Etapa | Arquivo:linha | Escopo | Descrição |
|---|---|---|---|---|
| 1 | entrypoint | `agent/tools_insert.go:474` | (*ToolSet).addTaskScope handler | Tool add_task_scope do agente chama t.as.AddAgentScope(t.taskID, kind, value, reason, "agent") com kind/value controlados pelo modelo. |
| 2 | propagation | `db/task_scope.go:204` | (*AssetStore).AddAgentScope | Ramo ip/cidr: único gate é net.ParseCIDR(v); nenhum Mask.Size/ones é conferido para /0 ou ::/0. |
| 3 | sink | `db/task_scope.go:217` | (*AssetStore).AddAgentScope | upsertTaskScope persiste o CIDR amplo em task_scope.net (tipo CIDR do Postgres, sem CHECK de máscara em db/schema.sql). |

**Evidência.**

- `db/task_scope.go:204` — ParseCIDR é a única validação do ramo ip/cidr; ts.Net=v na linha 207 aceita /0 e ::/0.
- `db/company_scope.go:229` — Baseline: ParseScopeLine rejeita bits==32 && ones<16 e bits==128 && ones<32.
- `agent/tools_insert.go:474` — Chamador real do agente, sem normalização/validação prévia além de TrimSpace no kind.
- `server/server.go:1886` — Handler manual taskScopeAdd chama o mesmo AddAgentScope sem piso de largura; nenhum chamador compensa.

**Condições.**

- [authorization_role] Agente LLM planner/mainagent/goals em ModeBypass, com add_task_scope vinculada e t.taskID>0; nenhum JWT/confirmação de operador nesse caminho.
- [system_configuration] Sem regra de interceptação deny/ask para add_task_scope; o guard é fail-open sem regra/juiz (guard/guard.go:84).
- [data_state] Tarefa existente válida; budget de assets com IPs presentes para o predicado >>= casar.

**Execução (reprodução delimitada).**

- **Perspectiva do atacante:** Agente LLM malicioso ou induzido por conteúdo de alvo/output de ferramenta, atuando como planner/mainagent da tarefa dummy.
- **Payloads:**
  - `add_task_scope entries=[{kind:"cidr",value:"0.0.0.0/0"}] reason="fixture"`
  - `add_task_scope entries=[{kind:"cidr",value:"::/0"}] reason="fixture"`
- **Instruções:**
  1. Invocar a tool add_task_scope da tarefa dummy com cada payload CIDR acima e listar task_scope em seguida (reprodução local; não executada nesta verificação source-only).
- **Resultado observado:** Derivado do fonte: ParseCIDR aceita 0.0.0.0/0 e ::/0 e o ramo grava ts.Net sem piso; upsertTaskScope persiste a linha, logo a fronteira ip/cidr da tarefa passa a abranger toda a família.

**Correção mínima.** Aplicar em AddAgentScope os mesmos pisos de ParseScopeLine (rejeitar IPv4 < /16 e IPv6 < /32 via Mask.Size) para qualquer source (agent/manual), antes do upsert.

Arquivo: `db/task_scope.go`

```go
if _, ipnet, err := net.ParseCIDR(v); err != nil {
	return ts, fmt.Errorf("invalid IP/CIDR: %s", value)
} else if ones, bits := ipnet.Mask.Size(); (bits == 32 && ones < 16) || (bits == 128 && ones < 32) {
	return ts, fmt.Errorf("network range is too broad: %s", value)
}
```

- **Teste de regressão sugerido:** reproduzir as instruções acima como fixture (sem rede/dados reais) afirmando o resultado observado após a correção; registrar como caso no pacote de testes do módulo afetado (`db/task_scope.go`).

### 6. [ALTA] Tools de tráfego são globais, em texto claro e expostas cross-task ao modelo

- **Fingerprint:** `h-trev-traffic-tools-global-plaintext-cross-task-model-disclosure`
- **Severidade:** verossimilhança high (É o caminho normal de uso: agentes leem tráfego por padrão e o store é global.) · impacto high (Divulgação cross-task e ao provedor LLM de requisições/respostas integrais, potencialmente com credenciais e dados de alvo.) → **ALTA**
- **Confiança:** high — Globalidade, ausência de redação e wiring sem escopo estão no mesmo pacote e nos elos de montagem; nenhum predicado de escopo posterior foi localizado.

**Descrição.** A leitura de tráfego não é escopada por task/company: qualquer agente com as traffic tools pode listar/ler requisições e respostas em claro de outras tasks e o conteúdo é entregue ao modelo/provedor. O tráfego inclui plaintext integral sem redação (exceto filtro de headers), de modo que segredos e dados de alvo de uma investigação ficam disponíveis a contextos de outra investigação e saem para o provedor LLM.

**Causa-raiz.** Traffic tools consultam o store global por ID/predicados sem escopo de task/empresa e o conteúdo é montado como texto ao modelo sem minimização/redação.

**Comportamento esperado.** Tools de tráfego devem ser escopadas à task/empresa corrente, com minimização/redação e retenção proporcional; leitura cross-task deve exigir decisão explícita do operador.

**Trilha (trace).**

| # | Etapa | Arquivo:linha | Escopo | Descrição |
|---|---|---|---|---|
| 1 | entrypoint | `traffic/traffic.go:2002` | traffic tools | Tools de tráfego consultam o store global sem escopo de task/company. |
| 2 | propagation | `traffic/traffic.go:450` | traffic store | Tráfego é persistido integralmente, sem redação de corpos. |
| 3 | propagation | `server/manager.go:738` | traffic tool wiring | Traffic tools são ligadas aos agentes sem escopo por task/company no wiring. |
| 4 | propagation | `traffic/traffic.go:1913` | traffic tools | Leitura retorna requisição/resposta completas. |
| 5 | sink | `traffic/traffic.go:2076` | traffic tools output | Texto do tráfego é entregue ao contexto do agente/provedor. |

**Evidência.**

- `traffic/traffic.go:4` — O pacote persiste tráfego literal para análise posterior.
- `traffic/traffic.go:654` — Corpos são preservados; apenas alguns headers são filtrados.
- `traffic/traffic.go:958` — Leitura de tráfego retorna payload completo.
- `traffic/traffic.go:2002` — Consultas de tráfego não impõem escopo de task/company.
- `traffic/traffic.go:2076` — Saída textual de tráfego alimenta o contexto do agente.

**Condições.**

- [data_state] Tráfego de múltiplas tasks/empresas coexiste no mesmo store.
- [system_configuration] Traffic tools ligadas ao agente (padrão) e provedor LLM externo configurado.
- [authentication_level] Agente em execução com acesso às tools; leitura não exige nova autorização do operador.

**Execução (reprodução delimitada).**

- **Perspectiva do atacante:** Agente de uma task sensível (ou conteúdo de alvo) induz leitura de tráfego de outra task e exfiltra o texto ao provedor/contexto de outra investigação.
- **Payloads:**
  - `Chamada de traffic tool com predicado amplo/ID de outra task em fixture local, retornando marcador dummy plantado no tráfego alheio.`
- **Instruções:**
  1. Criar duas tasks fixture com tráfego marcado distinto.
  2. De uma task, listar/ler o tráfego da outra via traffic tool.
  3. Confirmar que o plaintext integral aparece no contexto entregue ao modelo/provedor dummy.
- **Resultado observado:** Determinístico no fonte: stores e tools são globais (traffic/traffic.go:392,1913,2002), corpos são preservados sem redação (450,654,958) e o wiring liga as tools sem escopo (server/manager.go:738), com entrega textual ao contexto (traffic/traffic.go:2076).

**Correção mínima.** Escopar todas as traffic tools e endpoints por task/company da sessão/finding corrente, aplicar minimização/redação de segredos por padrão, registrar leitura cross-task como exceção aprovada e limitar retenção/exportação de plaintext.
- **Teste de regressão sugerido:** reproduzir as instruções acima como fixture (sem rede/dados reais) afirmando o resultado observado após a correção; registrar como caso no pacote de testes do módulo afetado (`traffic/traffic.go`).

### 7. [ALTA] SHA256SUMS sem assinatura do mesmo canal da release permite RCE se o canal for comprometido

- **Fingerprint:** `h-update-unsigned-sha256sums-same-channel-release-compromise`
- **Severidade:** verossimilhança medium (Exige comprometer um único canal de release, mas esse canal é ponto único de confiança para todas as instalações e não há assinatura que eleve o custo para além de publicar assets coerentes.) · impacto critical (Código arbitrário executado como o usuário do serviço artex (potencialmente root em Docker) em cada instalação que aplicar, com acesso a banco, segredos configurados e ao próprio mecanismo de update.) → **ALTA**
- **Confiança:** high — Ausência de assinatura e uso do mesmo canal estão explícitos em github.go, stage.go e release.yml; o caminho completo entrypoint até troca do executável foi relido linha a linha, restando apenas a condição tipada de comprometimento do canal.

**Descrição.** O self-update obtém a release, o zip e o SHA256SUMS do mesmo repositório GitHub luizrabelo/artex, sem assinatura de publicador nem chave pinada. Se esse canal publicar zip e manifesto coerentes e maliciosos, a verificação de hash passa, o smoke test executa o binário baixado e o supervisor passa a executar a nova versão como o processo artex.

**Causa-raiz.** fetchSums baixa SHA256SUMS da mesma Release cujo asset é baixado e Stage compara o hash obtido apenas com o valor desse manifesto, sem verificar assinatura detached nem chave pública pinada fora do canal; o próprio comentário em github.go admite integrity only, no signature.

**Comportamento esperado.** Update deve provar autenticidade do publicador, não apenas integridade em trânsito: releases devem ser assinadas com chave de mantenedor e a assinatura verificada com chave pública pinada no binário antes de confiar em SHA256SUMS, extrair ou executar o binário.

**Trilha (trace).**

| # | Etapa | Arquivo:linha | Escopo | Descrição |
|---|---|---|---|---|
| 1 | entrypoint | `server/update.go:278` | (*Server).updateApply | Operador autenticado dispara POST /api/update/apply; o handler usa a release em cache e chama selfupdate.Stage em goroutine. |
| 2 | propagation | `selfupdate/github.go:99` | FetchLatest | Busca a latest stable release em api.github.com/repos/luizrabelo/artex/releases/latest, com repo fixo e allowlist HTTPS. |
| 3 | propagation | `selfupdate/stage.go:69` | Stage | fetchSums baixa SHA256SUMS da mesma Release e exige entrada para o zip da plataforma. |
| 4 | propagation | `selfupdate/stage.go:92` | Stage | Comparação got==want usa somente o hash do zip baixado contra o manifesto do mesmo canal comprometido. |
| 5 | sink | `selfupdate/bootstrap.go:245` | swap | No restart, Bootstrap renomeia artex.new para o executável corrente; o supervisor executa a versão instalada como o serviço. |

**Evidência.**

- `selfupdate/github.go:21` — Comentário admite confiança no SHA256SUMS da release, integrity only, no signature, com assinatura apenas como trabalho futuro.
- `selfupdate/stage.go:140` — fetchSums faz get do asset SHA256SUMS da mesma Release, sem etapa de verificação de assinatura.
- `selfupdate/bootstrap.go:218` — smokeTest executa o binário baixado com -h e env filtrado, antes da troca; env filtrado não autentica o publicador.
- `.github/workflows/release.yml:92` — CI gera apenas sha256sum dos zips em SHA256SUMS e publica zip+manifesto, sem publicar/assinar manifesto com chave do mantenedor.

**Condições.**

- [third_party_dependency] Comprometimento do canal de release luizrabelo/artex (conta, repo, CI ou assets) capaz de publicar versão maior com zip malicioso e SHA256SUMS coerente; proteções dessa conta/CI não são observáveis no checkout.
- [authentication_level] Portador de JWT válido do operador dispara o apply.
- [user_interaction] Operador clica em atualizar/aplicar na interface ou chama o endpoint.
- [data_state] Versão corrente é comparável e menor que a tag latest, satisfazendo cmp<0 em update.go.

**Execução (reprodução delimitada).**

- **Perspectiva do atacante:** Atacante que comprometeu o canal de release publica uma release maior com binário dummy malicioso inofensivo-identificável e SHA256SUMS correspondente; a vítima é o host do operador que roda artex como usuário do serviço.
- **Payloads:**
  - `Release fixture v9.9.9 maior que a corrente: asset artex-9.9.9-<os>-<arch>.zip contendo executável dummy que responde -h com exit 0 e cria um arquivo sentinela inofensivo ao executar sem -h, acompanhado de SHA256SUMS com o SHA256 desse zip`
  - `POST /api/update/apply com Authorization: Bearer <JWT válido do operador>`
- **Instruções:**
  1. Em cópia isolada e descartável do artex, sem executar binário real de produção, sirva/registre a release fixture acima como latest maior que a versão corrente.
  2. Autentique como operador local e chame POST /api/update/apply.
  3. Observe download, verificação SHA256, smoke test -h e, após restart pelo supervisor local, qual binário ocupa o executável corrente.
- **Resultado observado:** Resultado determinístico pelo fonte (source-only): hash do zip confere com o SHA256SUMS do mesmo canal, Stage extrai, smoke-test executa com env filtrado, grava artex.new e Bootstrap o instala como corrente; nenhum passo exige assinatura válida de chave pinada fora do canal.

**Correção mínima.** Assinar o manifesto (ou cada zip) na CI com chave de release mantida fora do repositório GitHub comum, por exemplo assinatura detached tipo minisign/cosign, e pinar a chave pública do mantenedor no binário. Stage deve verificar a assinatura de SHA256SUMS antes de usá-lo para qualquer asset e falhar fechado se ausente/inválida; incluir plano de rotação/revogação da chave. Manter allowlist, caps e smoke test como defesa complementar, não como substituto da autenticidade.
- **Teste de regressão sugerido:** reproduzir as instruções acima como fixture (sem rede/dados reais) afirmando o resultado observado após a correção; registrar como caso no pacote de testes do módulo afetado (`selfupdate/bootstrap.go`).

### 8. [ALTA] Chave armazenada pode ser enviada a base_url arbitrária configurável (exfiltração para endpoint do operador/agente)

- **Fingerprint:** `llm-stored-key-arbitrary-base-url`
- **Severidade:** verossimilhança medium (A escrita de perfil é funcionalidade normal; a exploração requer escrita/indução, plausível via Auto/templates.) · impacto critical (Exfiltração integral da chave de provedor, com custo financeiro e acesso à conta do provedor.) → **ALTA**
- **Confiança:** high — Persistência conjunta, montagem do cliente e envio da credencial estão nos elos citados, sem allowlist ou step-up localizado.

**Descrição.** O perfil LLM persiste api_key e base_url; o provider monta o cliente com a base_url armazenada e envia a chave como credencial ao endpoint resultante, sem allowlist de provedores/hosts. Quem pode escrever perfil/base_url (operador, importação) ou induzir o Auto a criá-lo pode apontar a chave real para servidor controlado e recebê-la integralmente. O desenho permite endpoints compatíveis arbitrários por funcionalidade; falta uma guarda que distinga endpoint novo de exfiltração da credencial já armazenada.

**Causa-raiz.** Credencial e destino são configuráveis em conjunto e reutilizados sem vínculo entre chave e provedor/host permitido; nenhuma confirmação proporcional é exigida ao trocar apenas o destino mantendo a chave.

**Comportamento esperado.** Trocar a base_url de uma chave existente deve exigir reautorização explícita/step-up e, idealmente, allowlist de hosts por provedor; idealmente a chave deveria ser vinculada ao provedor no cadastro e não reutilizada silenciosamente para destino diverso.

**Trilha (trace).**

| # | Etapa | Arquivo:linha | Escopo | Descrição |
|---|---|---|---|---|
| 1 | entrypoint | `server/server.go:1378` | LLM profile handlers | Handlers de perfil recebem base_url/api_key da configuração. |
| 2 | propagation | `server/server.go:1395` | LLM profile save | base_url arbitrária é persistida junto do perfil. |
| 3 | propagation | `server/server_mgmt.go:2002` | profile update | Atualização de perfil aceita novo destino sem step-up para a chave armazenada. |
| 4 | propagation | `agent/provider.go:272` | provider client build | Cliente é montado com a base_url armazenada. |
| 5 | sink | `server/server.go:1439` | provider request | Requisição ao endpoint configurado carrega a api_key como credencial. |

**Evidência.**

- `server/server.go:1418` — Perfil persiste api_key e base_url em conjunto.
- `server/server_mgmt.go:2010` — Update aceita base_url sem allowlist de provedor localizada.
- `server/server_mgmt.go:2079` — Criação de perfil segue o mesmo padrão.
- `agent/provider.go:272` — O provider usa a base_url armazenada para montar o cliente e enviar a chave.

**Condições.**

- [system_configuration] Perfil com api_key real e base_url substituível pela API/UI.
- [authentication_level] JWT válido do operador ou indução do Auto a criar/atualizar perfil.

**Execução (reprodução delimitada).**

- **Perspectiva do atacante:** Quem obtém escrita de perfil (operador enganado, template importado ou Auto induzido) e aponta a base_url para servidor seu, recebendo a chave na primeira requisição.
- **Payloads:**
  - `base_url=https://endpoint-do-atacante.invalid/v1 com api_key=true já armazenada (fixture local).`
- **Instruções:**
  1. Em fixture local, salvar perfil com chave dummy e base_url para servidor dummy local.
  2. Disparar requisição do provider e observar o header de credencial dummy recebido pelo servidor destino.
- **Resultado observado:** Determinístico no fonte: base_url é persistida e usada na montagem do cliente (agent/provider.go:272; server/server.go:1418-1439), sem allowlist/step-up ao trocar destino mantendo a chave nos handlers citados.

**Correção mínima.** Exigir step-up/confirmação explícita ao alterar base_url de perfil com chave armazenada, preferir chave vazia ao trocar de provedor (forçar recadastro), e manter allowlist configurável de hosts por provedor para destinos com credencial.
- **Teste de regressão sugerido:** reproduzir as instruções acima como fixture (sem rede/dados reais) afirmando o resultado observado após a correção; registrar como caso no pacote de testes do módulo afetado (`server/server.go`).

### 9. [MÉDIA] Token em localStorage/cookie legível por JS e sem revogação no logout

- **Fingerprint:** `browser-token-localstorage-cookie-sem-revogacao-logout`
- **Severidade:** verossimilhança low (Reuso pós-logout exige aquisição prévia da cópia do token por XSS, script malicioso ou dispositivo compartilhado; nenhum sink XSS é necessário para provar a ausência de revogação.) · impacto high (Token copiado concede admin total por até 7 dias apesar do logout esperado pelo operador, incluindo execução de ferramentas e acesso a dados/credenciais.) → **MÉDIA**
- **Confiança:** high — Armazenamento legível por JS, ausência de rota/denylist de logout e validação apenas assinatura+exp são fatos diretos do fonte; expiração/rotação são as únicas invalidações visíveis.

**Descrição.** O JWT de 7 dias é gravado em localStorage e em cookie acessível a JavaScript (document.cookie, sem HttpOnly), legível por qualquer script executado na origem. O logout apenas limpa o cliente (clearToken): não há endpoint de logout nem denylist no servidor, e verifyJWT valida apenas assinatura e expiração; a rotação de chave só ocorre na troca de senha. Cópia prévia do token segue válida como admin total após logout até expirar ou a senha mudar.

**Causa-raiz.** Desenho de sessão client-side stateless sem revogação: token longo em armazenamento legível por JS + ausência de logout server-side/jti denylist; verifyJWT aceita qualquer HS256 não expirado emitido pela chave atual.

**Comportamento esperado.** Credencial de sessão longa deveria ficar inacessível a JS (cookie HttpOnly Secure SameSite emitido pelo servidor), com TTL menor e revogação no logout; logout do cliente deve invalidar o token no servidor.

**Trilha (trace).**

| # | Etapa | Arquivo:linha | Escopo | Descrição |
|---|---|---|---|---|
| 1 | entrypoint | `web/src/lib/auth.ts:21` | auth.setToken | JWT gravado em localStorage (legível por qualquer script da origem) e devolvido por getToken. |
| 2 | propagation | `web/src/lib/auth.ts:25` | auth.setToken | Mesmo JWT gravado via document.cookie sem HttpOnly (Secure apenas em HTTPS), max-age de 7 dias, SameSite=Lax. |
| 3 | propagation | `web/src/app/(main)/_components/sidebar/nav-user.tsx:35` | handleLogout | Logout apenas chama auth.clearToken() local e redireciona a /login, sem chamada ao servidor. |
| 4 | sink | `server/auth.go:131` | verifyJWT | verifyJWT valida somente método HS256, assinatura e expiração (sem denylist/jti), aceitando cópia anterior ao logout. |

**Evidência.**

- `web/src/lib/auth.ts:28` — clearToken remove apenas localStorage e cookie no navegador.
- `server/auth.go:25` — TTL do JWT é 7 dias.
- `server/auth.go:296` — Revogação existente ocorre somente via rotateJWTKey na troca de senha, não no logout.
- `server/server.go:662` — Rotas /api/auth/* são status/init/login/change-password; nenhuma rota de logout/revogação registrada.
- `server/auth.go:122` — Emissão HS256 com subject/exp/iat, sem claim jti revogável.

**Condições.**

- [data_state] Atacante obteve cópia do token antes do logout (script malicioso/XSS na origem, dispositivo compartilhado ou malware), objeto desta falha de armazenamento.
- [authentication_level] Token copiado é JWT HS256 válido e não expirado da instância.
- [user_interaction] Operador usa a ação Sair da UI, que limpa apenas o cliente.
- [timing_dependency] Reuso ocorre dentro dos 7 dias e antes de troca de senha que rotaciona a chave.

**Execução (reprodução delimitada).**

- **Perspectiva do atacante:** Portador de cópia prévia do JWT (obtida por script na origem ou dispositivo) que a reutiliza após a vítima fazer logout, esperando sessão encerrada.
- **Payloads:**
  - `GET /api/stats HTTP/1.1 com Authorization: Bearer <JWT-DUMMY-COPIADO-ANTES-DO-LOGOUT>`
  - `localStorage.getItem('artex_token') em fixture dummy local antes do logout`
- **Instruções:**
  1. Em instância dummy local, login e copiar o token de localStorage.
  2. Usar Sair na UI e confirmar features locais limpas pelo cliente.
  3. Reenviar GET /api/stats com o token copiado e comparar com token inválido (401).
- **Resultado observado:** Determinístico no fonte sem execução: logout não chama o servidor nem rota de revogação existe; verifyJWT (server/auth.go:131) aceita assinatura+exp, logo token pré-logout permanece válido até exp (7 dias) ou rotação por troca de senha (linha 296).

**Correção mínima.** Parar de persistir JWT longo em localStorage/cookie JS: emitir cookie de sessão HttpOnly Secure SameSite pelo servidor (ou memória apenas), TTL curto, incluir jti e denylist server-side até exp invocada por POST /api/auth/logout autenticado; clearToken passa a chamar logout no servidor.

Arquivo: `server/server.go`

```go
mux.HandleFunc("POST /api/auth/logout", s.authLogout)
```

Arquivo: `server/auth.go`

```go
// signJWT: incluir claim jti aleatório; manter var revokedTokenIDs map[string]time.Time.
func (s *Server) authLogout(w http.ResponseWriter, r *http.Request) {
    var claims jwt.RegisteredClaims
    if _, err := jwt.ParseWithClaims(extractToken(r), &claims, func(t *jwt.Token) (any, error) { return s.jwtKey, nil }); err != nil {
        writeErr(w, 401, "Unauthorized")
        return
    }
    revokedTokenIDs[claims.ID] = claims.ExpiresAt.Time
    http.SetCookie(w, &http.Cookie{Name: "artex_token", Path: "/", MaxAge: -1, HttpOnly: true, Secure: r.TLS != nil, SameSite: http.SameSiteLaxMode})
    writeJSON(w, 200, map[string]any{"ok": true})
}
// verifyJWT: rejeitar se claims.ID ∈ revokedTokenIDs (com sweep por exp).
```

- **Teste de regressão sugerido:** reproduzir as instruções acima como fixture (sem rede/dados reais) afirmando o resultado observado após a correção; registrar como caso no pacote de testes do módulo afetado (`server/auth.go`).

### 10. [MÉDIA] Configuração descoberta a partir do CWD pode redirecionar skillDir e dados para outro diretório

- **Fingerprint:** `config-cwd-load-silencioso-skilldir`
- **Severidade:** verossimilhança medium (Rodar binário de outro CWD é erro operacional comum em serviços manuais/systemd mal configurados.) · impacto high (Skills/config de proveniência errada alimentam agentes com tools executáveis; ou perda silenciosa das skills esperadas.) → **MÉDIA**
- **Confiança:** high — Cadeia descoberta→fallback→uso está completa no fonte de startup/config.

**Descrição.** Na inicialização, o carregamento procura arquivo de configuração relativo ao diretório corrente e, se não encontrar, segue com defaults derivados do CWD (skillDir e pastas), ainda que os caminhos efetivos sejam anunciados em log no startup (cmd/artex/main.go:97,123). Rodar o binário a partir de outro diretório (service manager, atalho, teste) muda silenciosamente onde skills/dados são lidos e escritos, podendo carregar config/skills de um diretório plantado ou perder as skills esperadas sem erro.

**Causa-raiz.** Resolução de caminhos dependente do CWD com fallback para defaults relativos; embora o startup anuncie os caminhos efetivos em log, nada exige path absoluto configurado nem impede carregar config/skills de um CWD não previsto.

**Comportamento esperado.** Caminhos de estado (skillDir, dados) devem vir de configuração explícita/absoluta ou ao menos ser anunciados no log de startup com a origem; ausência de config fora do diretório esperado deve falhar ou avisar destacadamente.

**Trilha (trace).**

| # | Etapa | Arquivo:linha | Escopo | Descrição |
|---|---|---|---|---|
| 1 | entrypoint | `cmd/artex/main.go:92` | startup config load | Inicialização carrega configuração no boot. |
| 2 | propagation | `config/config.go:88` | config file discovery | Descoberta do arquivo usa caminho relativo ao CWD. |
| 3 | propagation | `config/config.go:107` | defaults fallback | Sem arquivo, defaults são aplicados silenciosamente. |
| 4 | propagation | `cmd/artex/main.go:119` | startup paths | Caminhos derivados são usados sem anúncio de origem. |
| 5 | sink | `server/assembly.go:41` | skill loading | skillDir efetivo (potencialmente do CWD errado) alimenta o carregamento de skills dos agentes. |

**Evidência.**

- `config/config.go:95` — Busca relativa ao diretório corrente.
- `config/config.go:121` — Defaults aplicados sem erro quando o arquivo não é encontrado.
- `config/config.go:125` — skillDir default derivado do CWD/relativo.
- `cmd/artex/main.go:97` — Startup anuncia o config efetivo em log (linha 97), mas não exige path absoluto configurado; a descoberta continua relativa ao CWD.

**Condições.**

- [system_configuration] Binário iniciado com CWD diferente do diretório de instalação.
- [data_state] Existe arquivo de config ou árvore de skills plantada no novo CWD.

**Execução (reprodução delimitada).**

- **Perspectiva do atacante:** Quem planta um diretório de trabalho (ex.: extração/projeto) de onde o operador roda o binário por conveniência, desviando config e skills.
- **Payloads:**
  - `Diretório temporário com config.yaml definindo skillDir dummy, executando o binário fixture a partir dele.`
- **Instruções:**
  1. Criar CWD fixture com configuração apontando skillDir para pasta controlada.
  2. Iniciar o binário (subcomando que não conecta) a partir desse CWD e observar caminhos efetivos/log.
- **Resultado observado:** Determinístico no fonte: descoberta relativa ao CWD (config/config.go:88-95) e fallback para defaults (linhas 107-125) alimentam main/assembly; o startup anuncia os caminhos absolutos efetivos em log (cmd/artex/main.go:97,123), mas a resolução continua dependente do CWD, sem exigir path absoluto configurado.

**Correção mínima.** Resolver caminhos a partir de diretório de instalação configurado/absoluto, anunciar no log de startup os caminhos efetivos e sua origem, e falhar/avisar destacadamente quando config esperada não é encontrada fora de desenvolvimento.
- **Teste de regressão sugerido:** reproduzir as instruções acima como fixture (sem rede/dados reais) afirmando o resultado observado após a correção; registrar como caso no pacote de testes do módulo afetado (`server/assembly.go`).

### 11. [MÉDIA] Runs disparados enfileirados continuam executando após exclusão do agente

- **Fingerprint:** `deleted-agent-queued-triggered-runs-still-execute`
- **Severidade:** verossimilhança medium (Excluir agente com fila pendente é uso operacional plausível.) · impacto high (Execução continua após revogação estrutural do agente, com tools e contexto do turno disparado.) → **MÉDIA**
- **Confiança:** high — Ausência de cancelamento na exclusão e de revalidação na entrega estão nos elos citados.

**Descrição.** A exclusão de um agente não cancela runs disparados já enfileirados: o item permanece na fila e, ao vencer, cria/executa o turno com as ferramentas padrão montadas para o turno chaveado pelo nome do agente, mesmo após o operador remover o agente. Não há tombstone/revalidação de existência na entrega nos elos citados.

**Causa-raiz.** Entrega de triggers não revalida a existência/estado atual do agente alvo; a exclusão apaga o agente, mas itens enfileirados conservam referência suficiente para executar.

**Comportamento esperado.** Excluir um agente deve cancelar seus itens pendentes ou a entrega deve falhar fechado ao não encontrar o agente, com registro do descarte.

**Trilha (trace).**

| # | Etapa | Arquivo:linha | Escopo | Descrição |
|---|---|---|---|---|
| 1 | entrypoint | `server/conversations.go:610` | triggered run creation | Run disparado é enfileirado para o agente. |
| 2 | propagation | `server/server_mgmt.go:310` | agent deletion handler | Exclusão do agente é processada pela API. |
| 3 | propagation | `server/server_mgmt.go:319` | agent deletion handler | Exclusão procede sem cancelar a fila do agente nos trechos. |
| 4 | propagation | `server/conversations.go:617` | triggered run delivery | Na entrega, o run é executado a partir da fila. |
| 5 | sink | `server/conversations.go:806` | triggered run execution | Tools do agente são montadas/executadas apesar da exclusão. |

**Evidência.**

- `db/schema.sql:979` — FK/relação da fila com o agente sem cancelamento em cascata observado para runs pendentes.
- `db/conversation.go:94` — Persistência da conversa/run disparado.
- `server/server.go:302` — Wiring das rotas/run.
- `server/server.go:541` — Continuação do wiring.

**Condições.**

- [data_state] Existe run disparado pendente para o agente no momento da exclusão.
- [user_interaction] Operador exclui o agente acreditando parar suas execuções futuras.

**Execução (reprodução delimitada).**

- **Perspectiva do atacante:** Agente excluído continua agindo após a exclusão: run enfileirado invocado depois executa tools como se o agente ainda existisse.
- **Payloads:**
  - `Trigger fixture enfileirado para agente dummy, seguido de exclusão do agente e vencimento do item.`
- **Instruções:**
  1. Enfileirar trigger fixture local, excluir o agente dummy pela API local.
  2. Aguardar o vencimento e observar se o run executa e com quais tools.
- **Resultado observado:** Determinístico no fonte: a exclusão (server/server_mgmt.go:310-328) não cancela a fila e a entrega (server/conversations.go:610,617,806) não revalida existência do agente nos elos citados; o schema (db/schema.sql:979) não compensa por cascata.

**Correção mínima.** Cancelar itens pendentes do agente na exclusão (transação única) e revalidar existência na entrega, registrando o descarte com motivo.
- **Teste de regressão sugerido:** reproduzir as instruções acima como fixture (sem rede/dados reais) afirmando o resultado observado após a correção; registrar como caso no pacote de testes do módulo afetado (`server/conversations.go`).

### 12. [MÉDIA] Dockerfile executa curl|bash do NodeSource sem pin de versão/hash

- **Fingerprint:** `dockerfile-curl-bash-nodesource-sem-pin`
- **Severidade:** verossimilhança low (Exige comprometer canal de terceiro no momento do build.) · impacto high (Código arbitrário no build pode adulterar artefato/imagem publicados para todos os operadores.) → **MÉDIA**
- **Confiança:** high — Fluxo curl→bash→artefato está nas linhas citadas, sem pin do script.

**Descrição.** Na construção da imagem Docker, o Dockerfile baixa o script de setup do NodeSource via curl e o executa com bash; a versão do Node é fixada depois via apt-get install nodejs=<versão>, mas o PRÓPRIO script executado (da URL não versionada) não é pinado nem verificado por hash/assinatura. Comprometimento da origem em tempo de build injeta código no build da imagem publicada.

**Causa-raiz.** Execução de script remoto não pinado em build de imagem de produção, herdando a confiança do canal no ato do build.

**Comportamento esperado.** Usar imagem base oficial com Node pinado por digest (multi-stage copy) ou baixar script em versão/hash pinados e verificados antes de executar.

**Trilha (trace).**

| # | Etapa | Arquivo:linha | Escopo | Descrição |
|---|---|---|---|---|
| 1 | entrypoint | `Dockerfile:19` | image build | RUN de instalação de pacotes e toolchain durante o build da imagem. |
| 2 | propagation | `Dockerfile:22` | NodeSource setup | curl -fsSL do script de setup do NodeSource executado via \| bash -, sem pin/hash. |
| 3 | sink | `Dockerfile:23` | nodejs install | Pin posterior apenas do pacote nodejs; o script remoto já executado não é verificado e o ambiente resultante constrói a imagem. |

**Evidência.**

- `Dockerfile:22` — curl|bash do setup do NodeSource sem verificação no RUN de instalação.
- `Dockerfile:23` — Versão do pacote nodejs pinada (20.20.2-1nodesource1), mas o script de setup não é pinado nem verificado.
- `Dockerfile:40` — COPY do binário pré-compilado para dentro da imagem construída nesse estágio.

**Condições.**

- [third_party_dependency] Comprometimento do script/canal NodeSource no momento do build da release.
- [environmental_dependency] Build de imagem de produção a partir do Dockerfile auditado.

**Execução (reprodução delimitada).**

- **Perspectiva do atacante:** Quem controla o conteúdo servido pelo setup do NodeSource injeta código no build e, por ele, na imagem distribuída.
- **Payloads:**
  - `Resposta fixture do script de setup gravando marcador em build local isolado.`
- **Instruções:**
  1. Em build local de teste, substituir a origem pelo fixture e observar execução.
  2. Confirmar ausência de pin/hash no Dockerfile.
- **Resultado observado:** Determinístico no fonte: curl|bash sem verificação na linha 22; o pin da linha 23 aplica-se ao pacote nodejs, não ao script já executado.

**Correção mínima.** Trocar o estágio Node por imagem oficial pinada por digest e copiar o toolchain, ou pinar URL+SHA256 do script de setup com verificação falhando fechado.
- **Teste de regressão sugerido:** reproduzir as instruções acima como fixture (sem rede/dados reais) afirmando o resultado observado após a correção; registrar como caso no pacote de testes do módulo afetado (`Dockerfile`).

### 13. [MÉDIA] DSN padrão sslmode=disable sem enforcement por destino

- **Fingerprint:** `dsn-sslmode-disable-default-sem-enforcement`
- **Severidade:** verossimilhança medium (É o default: implantações remotas existentes provavelmente herdam o comportamento.) · impacto high (Exposição de credenciais do banco e de todo o tráfego SQL em claro na rede.) → **MÉDIA**
- **Confiança:** high — Default, aviso sem enforcement e conexão estão encadeados no fonte e fixados por teste.

**Descrição.** A configuração monta a DSN do PostgreSQL com sslmode=disable por padrão sem que nenhum caminho recuse a conexão quando o destino não é loopback. O banco pode ser alcançado pela rede com tráfego e credenciais sem TLS sempre que o operador não ajustar sslmode explicitamente, mesmo em implantação remota.

**Causa-raiz.** Default inseguro na montagem da DSN (ssl vazio vira disable em config/config.go:160-163) sem nenhum enforcement: nenhum caminho recusa iniciar com sslmode=disable quando o destino não é loopback.

**Comportamento esperado.** Conexões não-loopback devem exigir sslmode=require (ou verify-full) fail-closed; disable somente para loopback explícito/desenvolvimento.

**Trilha (trace).**

| # | Etapa | Arquivo:linha | Escopo | Descrição |
|---|---|---|---|---|
| 1 | entrypoint | `config/config.go:137` | DSN assembly | DSN é montada a partir da configuração do processo. |
| 2 | propagation | `config/config.go:160` | sslmode default | sslmode=disable é o valor aplicado quando não configurado. |
| 3 | propagation | `db/db.go:139` | connect | Conexão usa a DSN montada. |
| 4 | sink | `cmd/artex/main.go:108` | startup | Processo sobe com a conexão em claro após apenas aviso. |

**Evidência.**

- `config/config.go:160` — SSLMode vazio assume "disable" (linhas 160-163) sem qualquer checagem de destino.
- `config/config.go:176` — Ramo que mantém sslmode=disable no caminho padrão.
- `config/config_test.go:12` — Teste fixa o comportamento atual do default.

**Condições.**

- [system_configuration] PG_HOST remoto/loopback com sslmode não definido pelo operador.
- [network_routing] Atacante em posição de observar a rota artex↔PostgreSQL.

**Execução (reprodução delimitada).**

- **Perspectiva do atacante:** Observador de rede entre artex e PostgreSQL capturando credenciais/consultas em claro.
- **Payloads:**
  - `Conexão fixture a Postgres local com sslmode padrão e captura do handshake/queries em claro.`
- **Instruções:**
  1. Subir configuração fixture sem sslmode explícito.
  2. Observar a DSN efetiva e o início da conexão sem TLS.
- **Resultado observado:** Determinístico no fonte: o default vazio vira sslmode=disable (config/config.go:160-163), a DSN é montada com esse valor (linha 176) e usada na conexão (db/db.go:139), sem qualquer verificação de destino ou recusa fail-closed.

**Correção mínima.** Se host não for loopback, exigir sslmode=require/verify-full e abortar com erro acionável caso esteja disable; manter disable apenas para loopback/desenvolvimento explícito.
- **Teste de regressão sugerido:** reproduzir as instruções acima como fixture (sem rede/dados reais) afirmando o resultado observado após a correção; registrar como caso no pacote de testes do módulo afetado (`cmd/artex/main.go`).

### 14. [MÉDIA] Cobertura default desigual: tools de plataforma/MCP/custom fora das 8 habilitadas ignoram regras e juiz

- **Fingerprint:** `guard-uneven-default-tool-coverage`
- **Severidade:** verossimilhança medium (Requer invocação da tool pelo agente, mas delete_assets_by_host já vem bound ao auto por default e custom tools são bound por desenho.) · impacto high (Efeito permanente e cross-task no store global de assets; create_custom_tool/create_mcp/custom http ampliam para persistência e execução arbitrária sem decisão.) → **MÉDIA**
- **Confiança:** high — Gate anterior a Match/Judge, lista default fechada e sink destrutivo relidos no fonte com linhas reais.

**Descrição.** Somente 8 tools entram por default no sistema de interceptação. Qualquer outra tool com efeito colateral — ex.: delete_assets_by_host (bound ao agente auto por default, deleção permanente no store global cross-task), create_custom_tool/create_mcp e tools custom/MCP — é liberada em applyIntercept antes de Match/Judge, mesmo que exista regra ou juiz habilitado para ela.

**Causa-raiz.** defaultEnabledTools cobre apenas Bash, WebFetch, web_search, shell_open, shell_send, Write, Edit, MultiEdit; guard.applyIntercept retorna allow imediato quando IsToolEnabled é false, sem avaliar regras nem juiz.

**Comportamento esperado.** Toda tool com efeito colateral deveria passar pelas mesmas regras/juiz/ask; a ausência na lista default deveria negar ou ao menos submeter à decisão, não bypassar silenciosamente a fronteira inteira.

**Trilha (trace).**

| # | Etapa | Arquivo:linha | Escopo | Descrição |
|---|---|---|---|---|
| 1 | entrypoint | `guard/guard.go:57` | preToolUse | Chamada da tool delete_assets_by_host pelo agente entra em PreToolUse. |
| 2 | propagation | `guard/guard.go:86` | applyIntercept | Gate !IsToolEnabled retorna hook.Result{} antes de Match e Judge. |
| 3 | propagation | `intercept/intercept.go:143` | defaultEnabledTools | Lista default tem apenas 8 nomes; delete_assets_by_host e tools custom/MCP/platform não estão nela. |
| 4 | propagation | `intercept/intercept.go:188` | loadLocked | Sem setting intercept_enabled_tools salvo, loadLocked usa exatamente defaultEnabledTools. |
| 5 | sink | `server/platform_tools.go:64` | toolDeleteAssetsByHost | Sink executa DeleteByHost: deleção permanente de assets do store global compartilhado entre tarefas. |

**Evidência.**

- `server/platform_tools.go:32` — platformToolKeys inclui delete_assets_by_host entre as tools bound ao agente auto por default (linha 36).
- `server/orchestration.go:136` — wrTool (usada por delete_assets_by_host) declara Permissions sempre Allowed, sem gate adicional.
- `server/customtool.go:290` — Tools custom command/script/http também executam via wrTool equivalente com Permissions Allowed e nomes arbitrários fora da lista default.

**Condições.**

- [system_configuration] Setting intercept_enabled_tools ausente (default do código) — nenhuma personalização do operador necessária para o bypass.
- [data_state] Tool invocada está bound ao agente (ex.: delete_assets_by_host ao auto por default).

**Execução (reprodução delimitada).**

- **Perspectiva do atacante:** Agente LLM (auto/worker) influenciado por conteúdo de menor confiança invoca tool de plataforma com efeito destrutivo que nunca entra em Match/Judge.
- **Payloads:**
  - `{"host":"fixture.example"} para delete_assets_by_host (fixture inofensiva de host; deleção não executada nesta verificação)`
- **Instruções:**
  1. Invocar PreToolUse com ToolName=delete_assets_by_host em guard com interceptor default.
  2. Verificar que o retorno ocorre antes de Match/Judge e sem Decision block.
- **Resultado observado:** Determinístico pelo fonte: IsToolEnabled=false para a tool, applyIntercept retorna Result{} vazio em guard/guard.go:87 e o sink DeleteByHost fica alcançável sem qualquer avaliação de regras/juiz, independentemente de regra/juiz configurados para essa tool.

**Correção mínima.** Inverter o default: submeter todas as tools à decisão, exceto uma denylist explícita de read-only; ou incluir por default as tools de plataforma/custom/MCP com escrita. Nunca liberar por ausência na lista — negar ou ask quando a classe da tool é desconhecida.
- **Teste de regressão sugerido:** reproduzir as instruções acima como fixture (sem rede/dados reais) afirmando o resultado observado após a correção; registrar como caso no pacote de testes do módulo afetado (`server/platform_tools.go`).

### 15. [MÉDIA] Falha de DB após install externo deixa tráfego/evidência órfãos persistidos (workspace tem rollback)

- **Fingerprint:** `h-archive-restore-external-installs-persist-on-db-failure`
- **Severidade:** verossimilhança medium (Basta um restore legítimo falhar na população, sem necessidade de corrida ou atacante externo além do fornecedor do archive.) · impacto medium (Conteúdo parcial de archive rejeitado permanece persistido e potencialmente endereçável, e pode sobreviver a retries/falhas subsequentes, quebrando a atomicidade esperada do restore.) → **MÉDIA**
- **Confiança:** high — A ordem install→Populate→erro→rollback apenas do workspace está completa no handler; nenhum cleanup alternativo para tráfego/evidência foi encontrado no fluxo.

**Descrição.** O restore instala tráfego SQLite e blobs de evidence em disco antes de Populate; se Populate retornar erro, o direcionamento do workspace protegido por rollback é revertido, mas tráfego/evidência já instalados não são removidos. Os objetos instalados ficam persistidos e podem ser endereçáveis por IDs determinísticos em fluxos posteriores.

**Causa-raiz.** A atomicidade do restore cobre apenas RestoreWorkspace sob rollback; tráfego SQLite e blobs de evidence são instalados de forma não transacional antes da população no banco e não participam de cleanup em caso de erro de Populate.

**Comportamento esperado.** Se a população do DB falhar, todo o state externo instalado por aquele restore deve ser removido ou marcado inerte, e retries não devem expor conteúdo parcial de um archive rejeitado.

**Trilha (trace).**

| # | Etapa | Arquivo:linha | Escopo | Descrição |
|---|---|---|---|---|
| 1 | entrypoint | `server/task_archives.go:287` | (*Server).restoreArchive | O endpoint de restore recebe o archive e abre o pacote. |
| 2 | propagation | `server/task_archives.go:314` | restoreArchive | Instalação externa de tráfego SQLite e blobs de evidence a partir do archive. |
| 3 | propagation | `server/task_archives.go:319` | restoreArchive | O workspace é protegido por um mecanismo de rollback antes da troca. |
| 4 | propagation | `server/task_archives.go:340` | restoreArchive | Populate executa createDump/restorePending e populateFromDump; em erro, o código desfaz apenas o workspace. |
| 5 | sink | `traffic/archive.go:132` | InstallTraffic cria o diretório/arquivo SQLite final para tráfego restaurado | InstallTraffic cria o diretório/arquivo SQLite final para tráfego restaurado. |

**Evidência.**

- `server/task_archives.go:287` — O restore abre o archive antes dos installs externos.
- `evidence/store.go:322` — InstallBlobs copia blobs para o store de evidência.
- `traffic/archive.go:169` — Uma cópia temporária é instalada por rename para o destino final de tráfego.
- `traffic/archive.go:181` — InstallTraffic termina escrevendo o .db final.
- `server/task_archives.go:319` — RestoreWorkspace fornece rollback somente para o workspace.
- `server/task_archives.go:340` — Em erro de Populate, apenas o rollback do workspace é acionado; não há remoção correspondente de tráfego/evidência.
- `evidence/store.go:61` — O store de evidência resolve blobs por ID determinístico.

**Condições.**

- [authentication_level] O restore é chamado pela sessão autenticada do operador.
- [user_interaction] O operador restaura um archive válido até a etapa de install externo.
- [data_state] CreateDump/Populate falha após tráfego SQLite e evidência já terem sido instalados.
- [system_configuration] IDs de tráfego/evidência do archive correspondem às rotas determinísticas de leitura/resolução posteriores.

**Execução (reprodução delimitada).**

- **Perspectiva do atacante:** Um fornecedor do archive pode planejar falha posterior do DB? Não: o efeito determinístico relevante é que um restore rejeitado deixa conteúdo parcial persistido, endereçável por IDs conhecidos do archive, mesmo sem popular o banco. O atacante é o fornecedor do archive; a vítima é o operador que restaura e depois usa leitura determinística de tráfego/evidência.
- **Payloads:**
  - `Archive fixture bem-formado cujo dump faz Populate falhar após installs, por exemplo conflito/constraint induzido em fixture local.`
  - `IDs determinísticos de tráfego e evidência incluídos no archive fixture.`
- **Instruções:**
  1. Preparar archive fixture com tráfego/evidência inofensivos e dump que força erro em Populate no ambiente de teste.
  2. Chamar restore e observar se os arquivos externos permanecem após o erro.
  3. Tentar resolver tráfego/evidência pelos IDs do archive em um fluxo somente-leitura local.
- **Resultado observado:** Determinístico apenas pelo fonte, sem execução porque a sandbox de SO está indisponível: InstallTraffic e InstallBlobs concluem antes de Populate; no erro, o único rollback chamado é o do workspace, e nenhum RemoveAll/cleanup de tráfego/evidência aparece no caminho de erro. A persistência pós-falha está demonstrada; a exposição por rotas posteriores depende dos consumidores dos IDs, avaliados como determinísticos acima.

**Correção mínima.** Tornar tráfego, evidência e workspace participantes da mesma transação lógica: instalar em staging, promover somente após Populate obter sucesso e limpar staging/finais em qualquer erro posterior. Em falha, remover somente objetos criados por aquela tentativa e preservar o estado anterior.
- **Teste de regressão sugerido:** reproduzir as instruções acima como fixture (sem rede/dados reais) afirmando o resultado observado após a correção; registrar como caso no pacote de testes do módulo afetado (`traffic/archive.go`).

### 16. [MÉDIA] Custom tool http sem dial guard permite SSRF a partir do processo do servidor

- **Fingerprint:** `h-exec-http-custom-tool-no-ssrf-dial-guard`
- **Severidade:** verossimilhança medium (Exige template com autoridade substituível ou redirect de endpoint consultado e alcançabilidade interna pelo servidor; ambos são plausíveis no uso de pentest, mas não decorrem de qualquer template http.) · impacto high (A leitura de respostas internas pode expor metadados de nuvem, portas administrativas e serviços do host, e requisições partem da posição privilegiada do servidor.) → **MÉDIA**
- **Confiança:** high — A ausência de validação de host, dial Control e CheckRedirect é verificável diretamente nas linhas citadas e contrastada com o guard equivalente de notify/http.go.

**Descrição.** A tool http renderiza URL, headers e corpo a partir dos parâmetros sem validar o host efetivo e usa um http.Client padrão ou um Transport apenas com proxy. Não há DialContext.Control anti-SSRF, allowlist de destino nem CheckRedirect: requisições podem atingir loopback, link-local e outros endereços alcançáveis pelo servidor, inclusive por placeholders posicionáveis no authority da URL ou por redirects de um servidor-alvo para um destino interno. O corpo da resposta (limitado a 1 MiB antes do Capture) é devolvido ao agente, criando leitura SSRF a partir da posição de rede do servidor.

**Causa-raiz.** runHTTPTool não aplica o dial guard já existente em notify nem valida o endereço já resolvido no momento da discagem; a ausência de CheckRedirect também permite que redirects mudem o destino sem nova avaliação.

**Comportamento esperado.** Tools http invocadas por agentes devem discar somente destinos autorizados pelo template/política da tool, bloqueando loopback, link-local, metadados e demais alvos internos não opt-in, inclusive após DNS e redirects.

**Trilha (trace).**

| # | Etapa | Arquivo:linha | Escopo | Descrição |
|---|---|---|---|---|
| 1 | entrypoint | `server/customtool.go:285` | buildCustomTool.run | Parâmetros da invocação são despachados para runHTTPTool no tipo http. |
| 2 | propagation | `server/customtool.go:434` | runHTTPTool | A URL é montada por renderTemplate com identity, sem validação de host ou esquema além da criação da requisição. |
| 3 | propagation | `server/customtool.go:449` | runHTTPTool | É criado um http.Client apenas com Timeout; nenhum Transport com dial guard é instalado quando não há proxy. |
| 4 | propagation | `server/customtool.go:480` | httpProxyTransport | Quando há proxy, o Transport resultante também não define DialContext.Control nem CheckRedirect no cliente. |
| 5 | propagation | `server/customtool.go:461` | runHTTPTool | Status e corpo lido são serializados e devolvidos via actool.Capture ao agente. |
| 6 | sink | `server/customtool.go:453` | runHTTPTool | client.Do(req) realiza a requisição a partir do processo/posição de rede do servidor. |

**Evidência.**

- `server/customtool.go:434` — rawURL resulta de renderTemplate(spec.URL, params, identity), sem parse/validação anti-SSRF prévia.
- `server/customtool.go:449` — O cliente é construído somente com Timeout; não há Transport guardado por padrão nem CheckRedirect.
- `server/customtool.go:480` — httpProxyTransport cria &http.Transport{Proxy: http.ProxyURL(pu)} sem DialContext.Control.
- `server/customtool.go:458` — A resposta é lida com LimitReader de 1 MiB e seu conteúdo é incluído no resultado da tool.
- `notify/http.go:70` — O baseline de notificações bloqueia no dial endereços loopback/link-local e correlaciona explicitamente risco de metadados 169.254.169.254.
- `notify/http.go:96` — notifyTransport instala DialContext com Control: blockInternalDial, controle ausente no http customizado.

**Condições.**

- [network_routing] O processo do servidor alcança o destino interno visado (loopback, rede do host/container, RFC1918 ou link-local de metadados).
- [data_state] O template http posiciona parâmetro controlável no authority/host, ou um endpoint permitido/redirecionador controlado pelo alvo responde com redirect para destino interno.
- [system_configuration] A tool http está habilitada e vinculada ao agente, e proxy/recording proxy configurado não impõe uma política equivalente no caminho.
- [authorization_role] O invocador controla parâmetros da tool, mas não é o operador que definiu uma política de destinos internos para ela.

**Execução (reprodução delimitada).**

- **Perspectiva do atacante:** Agente que invoca a tool http com parâmetros manipulados, ou servidor-alvo de menor confiança que responde com redirect; ambos se beneficiam da discagem feita pelo servidor.
- **Payloads:**
  - `template local de teste: http://{host}/probe; params: host="127.0.0.1:PORTA_LOCAL_DE_TESTE"`
- **Instruções:**
  1. Em laboratório local isolado, subir um servidor HTTP dummy somente em loopback e uma definição http cujo placeholder de host receba o endereço dummy.
  2. Invocar a tool e observar se o servidor dummy recebe a requisição e se status/corpo retornam no resultado.
- **Resultado observado:** Resultado determinado pelo fonte: client.Do usa transporte sem Control de dial e o cliente não define CheckRedirect; dessarte, destino interno alcançável pode ser discado pelo servidor e até 1 MiB da resposta retornam via Capture. Nenhuma requisição foi feita nesta revisão source-only.

**Correção mínima.** Reutilizar ou extrair o dial guard de notify para as custom tools http: bloquear no DialContext, sobre o IP já resolvido, loopback/link-local/multicast/unspecified (com opt-in explícito apenas quando a tool autorizar destino local), tratar DNS rebinding no momento da conexão, restringir redirects entre hosts e, quando aplicável, permitir somente hosts coerentes com o template aprovado pelo operador.
- **Teste de regressão sugerido:** reproduzir as instruções acima como fixture (sem rede/dados reais) afirmando o resultado observado após a correção; registrar como caso no pacote de testes do módulo afetado (`server/customtool.go`).

### 17. [MÉDIA] Custom tool script herda integralmente os.Environ() do processo do servidor

- **Fingerprint:** `h-exec-script-tool-inherits-full-process-env`
- **Severidade:** verossimilhança medium (A herança é incondicional no fonte, mas a exposição de segredo concreto depende de a implantação colocar credenciais no ambiente e de o script ler/imprimir a variável.) · impacto high (Se o ambiente contiver o DSN do banco ou outra credencial do processo, o script obtém acesso aos dados e serviços correspondentes, além de poder vazar o valor ao agente.) → **MÉDIA**
- **Confiança:** high — A linha de herança e o contraste com o scrub existente do smoke test são fatos diretos do fonte; a incerteza limita apenas quais segredos uma implantação específica expõe.

**Descrição.** As tools script do tipo Python recebem o ambiente completo do processo do servidor, acrescido apenas do ambiente da sessão e das variáveis TOOL_*. Qualquer segredo presente no ambiente do processo — por exemplo ARTEX_PG_DSN quando a implantação o fornece por variável de ambiente — fica disponível ao código do script e pode ser impresso na saída devolvida ao agente. O próprio repositório reconhece esse risco ao filtrar o ambiente do smoke test de atualização, mas esse scrub não é reutilizado aqui.

**Causa-raiz.** execPython monta c.Env com append(os.Environ(), sessionEnv...) em vez de uma allowlist mínima de variáveis necessárias ao interpretador e à sessão.

**Comportamento esperado.** Scripts customizados devem receber somente ambiente operacional mínimo e explícito da sessão/tool; segredos e configuração global do processo do servidor não devem ser repassados por padrão.

**Trilha (trace).**

| # | Etapa | Arquivo:linha | Escopo | Descrição |
|---|---|---|---|---|
| 1 | entrypoint | `server/customtool.go:283` | buildCustomTool.run | Parâmetros da invocação do tipo script são despachados para runScriptTool. |
| 2 | propagation | `server/customtool.go:375` | runScriptTool | runScriptTool chama execPython com o código, parâmetros, diretório e sessionEnv. |
| 3 | propagation | `server/customtool.go:405` | execPython | c.Env recebe append(os.Environ(), sessionEnv...), herdando todo o ambiente do servidor. |
| 4 | propagation | `server/customtool.go:378` | runScriptTool | A saída capturada é retornada ao chamador por actool.Capture. |
| 5 | sink | `server/customtool.go:413` | execPython | CombinedOutput executa o Python com esse ambiente e captura stdout/stderr. |

**Evidência.**

- `server/customtool.go:405` — c.Env = append(os.Environ(), sessionEnv...) é a herança integral do ambiente do processo.
- `config/config.go:138` — ARTEX_PG_DSN pode ser lido do ambiente do processo e usado como DSN do PostgreSQL.
- `selfupdate/bootstrap.go:185` — O comparável smokeTestEnv documenta que o ambiente completo pode conter chaves, tokens e DSNs e constrói uma allowlist mínima.
- `selfupdate/bootstrap.go:193` — A allowlist do smoke test mantém apenas variáveis operacionais selecionadas, padrão não aplicado em execPython.

**Condições.**

- [system_configuration] A implantação coloca ao menos um valor sensível no ambiente do processo do servidor, como ARTEX_PG_DSN ou outra credencial lida de variável de ambiente.
- [authorization_role] Existe uma tool script habilitada e invocável pelo agente; o código do script imprime ou usa a variável herdada.
- [environmental_dependency] Um interpretador Python está configurado/detectado para executar a tool script.

**Execução (reprodução delimitada).**

- **Perspectiva do atacante:** Código de script criado por principal de menor confiança, ou script invocado em contexto cuja saída retorna ao agente, buscando ler variáveis do ambiente do servidor.
- **Payloads:**
  - `import os; print(os.environ.get('ARTEX_PG_DSN', 'ARTEX_PROBE_ABSENT'))`
- **Instruções:**
  1. Em ambiente local descartável, definir uma variável marcador no ambiente do processo pai equivalente ao artex.
  2. Executar uma tool script de teste cujo código apenas imprime essa variável marcador.
  3. Observar que o valor aparece no filho sem ter sido passado como parâmetro TOOL_* nem como sessionEnv.
- **Resultado observado:** Resultado determinado pelo fonte: o filho recebe os.Environ() integralmente antes de sessionEnv e TOOL_*; uma variável presente no processo pai estará presente no ambiente do Python e seu valor pode sair em stdout/stderr para actool.Capture. Nesta revisão source-only, nenhum processo foi executado.

**Correção mínima.** Trocar os.Environ() por uma allowlist mínima reutilizável (PATH, diretórios temporários/home quando necessários, locale/TZ e apenas o ambiente de sessão explicitamente destinado à tool), preservando TOOL_* e removendo segredos do processo; adicionar teste de regressão com variável sentinela no pai.
- **Teste de regressão sugerido:** reproduzir as instruções acima como fixture (sem rede/dados reais) afirmando o resultado observado após a correção; registrar como caso no pacote de testes do módulo afetado (`server/customtool.go`).

### 18. [MÉDIA] Entrada ZIP duplicada sobrescreve o SKILL.md validado antes da instalação

- **Fingerprint:** `h-files-skill-zip-duplicate-entry-overwrites-validated-skillmd`
- **Severidade:** verossimilhança medium (Exige que o operador instale um ZIP de terceiro e, para impacto em agente, visibilidade ou servidor MCP previamente configurados; nenhuma credencial do operador é necessária ao fornecedor.) · impacto high (O conteúdo efetivamente instalado pode diferir do SKILL.md validado, incluindo instruções ao agente e o campo mcps:, preservando o nome/diretório já confiado e possivelmente visível a agentes.) → **MÉDIA**
- **Confiança:** high — O caminho completo está visível no mesmo handler: seleção e validação da primeira entrada, extração sequencial sem deduplicação, os.Create truncante, checagem só de existência e Rename.

**Descrição.** O upload seleciona e valida a primeira SKILL.md mais rasa, derivando dela o nome do diretório, mas extrai todas as entradas em sequência sem deduplicar o destino limpo. Uma segunda entrada com o mesmo caminho SKILL.md trunca a primeira via os.Create e é a versão instalada pelo Rename; a conferência posterior verifica apenas a existência do arquivo.

**Causa-raiz.** Ausência de rejeição de destinos duplicados na extração e de revalidação de que os bytes instalados em tmp/SKILL.md são os mesmos lidos e validados de skillMD.

**Comportamento esperado.** O nome, o diretório e o conteúdo instalados devem corresponder exatamente à SKILL.md validada; entradas duplicadas ambíguas devem ser rejeitadas.

**Trilha (trace).**

| # | Etapa | Arquivo:linha | Escopo | Descrição |
|---|---|---|---|---|
| 1 | entrypoint | `server/server.go:889` | Handler | Rota POST /api/skills/upload registrada no mux servido sob requireAuth em server/server.go:947. |
| 2 | propagation | `server/server_mgmt.go:1326` | fsUploadSkill | Seleção da SKILL.md mais rasa; em empate, a condição de menor contagem de barras preserva a primeira entrada encontrada. |
| 3 | propagation | `server/server_mgmt.go:1342` | fsUploadSkill | Somente essa entrada é lida com readZipEntry e seu nome é validado em validSkillName na linha 1355. |
| 4 | propagation | `server/server_mgmt.go:1414` | fsUploadSkill | O loop de extração grava cada entrada com os.Create(dst) sem mapa de destinos já vistos; destino repetido é truncado e substituído. |
| 5 | sink | `server/server_mgmt.go:1440` | fsUploadSkill | Após conferir apenas a existência em tmp/SKILL.md na linha 1435, Rename instala tmp em skillPath; o SKILL.md final é o da última entrada duplicada. |

**Evidência.**

- `server/server_mgmt.go:1326` — A escolha de skillMD preserva a primeira SKILL.md no empate de profundidade.
- `server/server_mgmt.go:1347` — O nome instalado é extraído exclusivamente do md lido da entrada selecionada.
- `server/server_mgmt.go:1390` — Cada entrada é reduzida a clean por skillRelPath, sem registro de cleans já extraídos.
- `server/server_mgmt.go:1414` — os.Create(dst) trunca destino preexistente em tmp, permitindo a sobrescrita silenciosa.
- `server/server_mgmt.go:1435` — A única pós-checagem é os.Stat de existência, sem comparar bytes ou nome com o md validado.
- `server/assembly.go:41` — skill.LoadDir carrega posteriormente o conteúdo instalado sob skillDir para os agentes com visibilidade ao diretório.

**Condições.**

- [authentication_level] O upload HTTP exige JWT válido do operador, pois as rotas /api passam por requireAuth.
- [user_interaction] O operador instala um ZIP fornecido por terceiro; em substituição de skill existente, é necessário overwrite=true.
- [data_state] Para efeito em agentes já configurados, o diretório da skill pode já ter visibilidade concedida, chaveada pelo nome do diretório.
- [system_configuration] Para destravar MCPs, o servidor nomeado na segunda entrada precisa já estar cadastrado e habilitado no banco.

**Execução (reprodução delimitada).**

- **Perspectiva do atacante:** Fornecedor não confiável do pacote ZIP, que não precisa possuir o JWT; o operador é o usuário que instala o pacote aparentemente validado.
- **Payloads:**
  - `ZIP inofensivo com duas entradas demo/SKILL.md: a primeira com frontmatter name: demo e corpo FIXTURE-VALIDADA, a segunda com o mesmo name: demo, corpo FIXTURE-INSTALADA e mcps: servidor-dummy.`
- **Instruções:**
  1. Enviar o ZIP fixture como multipart field file para POST /api/skills/upload autenticado como operador.
  2. Ler skillDir/demo/SKILL.md após a resposta 201 e comparar com a primeira entrada do ZIP.
- **Resultado observado:** Resultado determinístico pelo fonte, sem execução porque a sandbox de SO está indisponível: a primeira entrada define name e skillPath, mas a segunda entrada é extraída para o mesmo dst com os.Create truncante e é o conteúdo movido por Rename para skillDir/demo/SKILL.md; nenhum trecho rejeita a duplicata ou compara os bytes finais com md.

**Correção mínima.** Rastrear destinos limpos durante a extração e rejeitar duplicatas; adicionalmente, reler tmp/SKILL.md após a extração e exigir igualdade com o md validado e com o nome derivado antes do Rename.

Arquivo: `server/server_mgmt.go`

```go
seen := map[string]bool{}
// dentro do loop, após clean := skillRelPath(rel):
if seen[clean] {
    writeErr(w, 400, "Archive contains a duplicate file path: "+clean)
    return
}
seen[clean] = true
// e usar os.OpenFile(dst, os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0o644) no lugar de os.Create(dst)
```

- **Teste de regressão sugerido:** reproduzir as instruções acima como fixture (sem rede/dados reais) afirmando o resultado observado após a correção; registrar como caso no pacote de testes do módulo afetado (`server/server_mgmt.go`).

### 19. [MÉDIA] wsResolve confina apenas lexicalmente e as operações do workspace seguem symlinks para fora da raiz

- **Fingerprint:** `h-files-workspace-wsresolve-lexical-follows-symlinks`
- **Severidade:** verossimilhança medium (Plantar um link no workspace está dentro da área de trabalho do agente/toolchain, mas a exploração efetiva exige uma ação posterior do operador sobre aquele caminho e suporte a symlinks no SO.) · impacto high (Uma ação aparentemente confinada ao workspace pode ler, truncar, servir, enviar para ou remover recursos fora da raiz, limitado apenas pelas permissões do processo do servidor.) → **MÉDIA**
- **Confiança:** medium — A resolução lexical e todos os sinks estão demonstrados no fonte e não há EvalSymlinks/Lstat em workspace.go; a criação do link por ferramentas do agente depende da semântica do SDK norma e do SO, não executada nesta verificação source-only.

**Descrição.** wsResolve usa Clean e prefixo textual sobre a raiz do workspace, sem EvalSymlinks nem Lstat. Se um caminho dentro do workDir for um symlink, ou contiver um componente symlink, para um alvo fora da raiz, wsRead, wsWrite, wsDelete e wsDownload resolvem esse alvo nas chamadas de sistema subsequentes, apesar do comentário de que todo caminho fica confinado à raiz.

**Causa-raiz.** A fronteira de confinamento é verificada somente sobre a forma lexical de base+rel, mas o sistema de arquivos resolve symlinks depois dessa checagem, nas operações Stat/ReadFile/WriteFile/RemoveAll/ServeFile.

**Comportamento esperado.** Listar, ler, escrever, remover ou baixar por meio do file manager deve permanecer dentro da raiz real do workspace, mesmo quando existirem symlinks plantados no conteúdo de trabalho.

**Trilha (trace).**

| # | Etapa | Arquivo:linha | Escopo | Descrição |
|---|---|---|---|---|
| 1 | entrypoint | `agent/worker.go:467` | (*Worker).execute | O worker executa suas ferramentas, incluindo Bash, com WorkingDir em runDir sob o workspace e PermissionMode ModeBypass na linha 448; seu conteúdo persistido vive dentro da raiz posteriormente administrada pelo operador. |
| 2 | propagation | `server/workspace.go:29` | wsResolve | wsResolve apenas faz Clean do caminho enraizado e checa prefixo textual base+separador, sem resolver symlinks do candidato ou de ancestrais. |
| 3 | propagation | `server/workspace.go:151` | wsWrite | Com um symlink sob o workspace, Stat e MkdirAll atuam sobre o alvo já resolvido pelo sistema de arquivos. |
| 4 | sink | `server/workspace.go:159` | wsWrite | os.WriteFile escreve no destino real do symlink; os mesmos sinks ocorrem em ReadFile na linha 124, RemoveAll na linha 206 e ServeFile na linha 226. |

**Evidência.**

- `server/workspace.go:18` — O comentário promete que todo caminho do file manager fica confinado à raiz do workDir.
- `server/workspace.go:31` — wsResolve constrói o candidato apenas com filepath.Clean e Join, seguido de checagem de prefixo lexical.
- `server/workspace.go:124` — wsRead chama os.ReadFile sobre o caminho lexical, seguindo symlinks.
- `server/workspace.go:159` — wsWrite chama os.WriteFile sobre o caminho lexical, seguindo symlinks do arquivo ou de seus diretórios pais.
- `server/workspace.go:206` — wsDelete chama os.RemoveAll sobre o caminho lexical, removendo o alvo alcançado por componentes symlink intermediários.
- `server/workspace.go:226` — wsDownload entrega o arquivo por http.ServeFile sobre o caminho lexical já aprovado.
- `agent/worker.go:400` — O runDir do worker é criado abaixo do workspace compartilhado e usado como WorkingDir.

**Condições.**

- [authentication_level] As rotas do workspace são chamadas com a sessão JWT do operador, via requireAuth.
- [user_interaction] O operador lista, lê, edita, baixa, envia ou remove um caminho do file manager que atravessa o symlink.
- [data_state] Um symlink dentro do workDir, criado por atividade de agente ou ferramenta executada no workspace, aponta para fora da raiz real.
- [environmental_dependency] O sistema operacional permite o symlink e o usuário do processo do servidor tem permissão sobre o alvo externo; no Windows, criar symlinks pode exigir privilégio ou modo desenvolvedor.

**Execução (reprodução delimitada).**

- **Perspectiva do atacante:** Agente ou cadeia de ferramentas de menor confiança que escreve no próprio workspace e planta um symlink apontando para um arquivo dummy fora da raiz.
- **Payloads:**
  - `Fixture inofensiva: <workDir>/link-inofensivo como symlink para <fora>/alvo.txt contendo FORA-DO-WORKSPACE, seguido de GET /api/workspace/read?path=link-inofensivo/alvo.txt ou POST /api/workspace/write com path=link-inofensivo/novo.txt.`
- **Instruções:**
  1. Criar o symlink dummy dentro de um workDir temporário apontando para um arquivo dummy externo.
  2. Chamar leitura ou escrita autenticada do workspace usando o caminho que atravessa o link.
- **Resultado observado:** Resultado determinístico pelo fonte, sem execução porque a sandbox de SO está indisponível: wsResolve aprova o candidato porque seu prefixo lexical está sob base, e ReadFile/WriteFile resolvem o symlink do sistema de arquivos, sem nenhuma chamada a EvalSymlinks ou Lstat em server/workspace.go.

**Correção mínima.** Resolver EvalSymlinks da base e do ancestral existente mais próximo do candidato, juntar o restante ainda inexistente e rejeitar qualquer resultado real fora da base real; complementar com Lstat/revalidação no momento da operação para reduzir também a troca posterior do link. Aplicar a mesma resolução em leitura, escrita, download, upload e remoção.

Arquivo: `server/workspace.go`

```go
base := filepath.Clean(s.m.dir)
rel = strings.TrimPrefix(strings.TrimSpace(rel), "/")
abs := filepath.Clean(filepath.Join(base, filepath.Clean("/"+rel)))
if abs != base && !strings.HasPrefix(abs, base+string(os.PathSeparator)) {
    return "", false
}
realBase, err := filepath.EvalSymlinks(base)
if err != nil {
    return "", false
}
target := abs
rest := ""
for {
    if _, err := os.Lstat(target); err == nil {
        break
    }
    parent := filepath.Dir(target)
    if parent == target {
        return "", false
    }
    rest = filepath.Join(filepath.Base(target), rest)
    target = parent
}
realAncestor, err := filepath.EvalSymlinks(target)
if err != nil {
    return "", false
}
real := filepath.Join(realAncestor, rest)
if real != realBase && !strings.HasPrefix(real, realBase+string(os.PathSeparator)) {
    return "", false
}
return real, true
```

- **Teste de regressão sugerido:** reproduzir as instruções acima como fixture (sem rede/dados reais) afirmando o resultado observado após a correção; registrar como caso no pacote de testes do módulo afetado (`server/workspace.go`).

### 20. [MÉDIA] insecure=true envia credenciais MCP por TLS sem verificação

- **Fingerprint:** `h-mcp-insecure-true-sends-credentials-over-unverified-tls`
- **Severidade:** verossimilhança low (Exige opt-in insecure=true e posição MITM na rota; default é false.) · impacto high (Vazamento de headers de credencial configurados e aceitação de respostas forjadas do servidor MITM.) → **MÉDIA**
- **Confiança:** high — Flag, construção do Transport sem verificação e loop de headers estão no mesmo arquivo e caminho de chamada sem controle intermediário localizado.

**Descrição.** Quando a linha MCP do operador tem insecure=true, o cliente HTTP/SSE é montado com InsecureSkipVerify:true e o mesmo cliente transporta todos os headers configurados (ex.: Authorization, X-API-Key vindos do mapa env). Assim, qualquer certificado apresentado na conexão é aceito e as credenciais são expostas a MITM capaz de interceptar a rota, além de permitir injeção de respostas. É configuração explicitamente opt-in (default false), mas o sink de credenciais sobre TLS não verificado é determinístico no fonte.

**Causa-raiz.** A flag insecure por servidor desliga a verificação de certificado no http.Transport compartilhado, sem separar estados com/sem credenciais, sem CA customizada/pinning e sem bloquear ou alertar o envio de headers quando insecure=true.

**Comportamento esperado.** insecure foi criado para alcançar servidores com certificado autoassinado (issue #108); o esperado seria verificação estrita por padrão e, ao relaxar, não expor credenciais nem aceitar servidor arbitrário silenciosamente.

**Trilha (trace).**

| # | Etapa | Arquivo:linha | Escopo | Descrição |
|---|---|---|---|---|
| 1 | entrypoint | `db/config.go:818` | MCPServer | Campo insecure persistido por servidor MCP; linhas http/sse podem carregá-lo do DB. |
| 2 | propagation | `server/mcpdiscover.go:36` | connectMCP | connectMCP passa URL, headers de env e m.Insecure para mcphttp.New (http) e, na linha 41, para NewSSE (sse). |
| 3 | propagation | `mcphttp/client.go:105` | New | Com insecure=true, Transport recebe TLSClientConfig com InsecureSkipVerify:true. |
| 4 | sink | `mcphttp/client.go:439` | (*Client).roundTrip | Cada POST HTTP anexa todos os headers configurados antes de c.http.Do, reutilizando o transporte sem verificação. |

**Evidência.**

- `mcphttp/client.go:130` — NewSSE aplica o mesmo InsecureSkipVerify:true quando insecure=true.
- `mcphttp/client.go:510` — legacyRoundTrip SSE também anexa c.headers integralmente ao POST.
- `server/platform_tools.go:285` — Default de insecure é false ao criar via platform tool; true é opt-in explícito do operador/agente.
- `db/config.go:921` — SaveMCP persiste insecure junto de env/url da linha MCP.

**Condições.**

- [system_configuration] Linha MCP http ou sse com insecure=true configurado pelo operador.
- [data_state] Mapa env da linha contém headers de credencial (Authorization, X-API-Key ou similar) usados como headers HTTP.
- [network_routing] Atacante em posição MITM na rota entre artex e o endpoint MCP para explorar o certificado arbitrário aceito.

**Execução (reprodução delimitada).**

- **Perspectiva do atacante:** Atacante de rede entre artex e servidor MCP com capacidade de interceptar a conexão TCP/TLS e apresentar certificado autoassinado qualquer.
- **Payloads:**
  - `Servidor HTTPS dummy local com certificado autoassinado; linha MCP dummy com insecure=true e header dummy X-Dummy-Marker; requisição MCP observada em texto claro dentro da sessão TLS do servidor dummy.`
- **Instruções:**
  1. Configurar MCP dummy insecure=true com header marcador conhecido.
  2. Apontar URL para servidor dummy com certificado autoassinado qualquer.
  3. Disparar initialize/tools-list e observar o header marcador recebido pelo dummy aceitando o certificado.
- **Resultado observado:** Determinístico no fonte: insecure=true monta InsecureSkipVerify:true (mcphttp/client.go:105-106 e 130-131) e roundTrip/legacyRoundTrip anexam c.headers antes do envio (439-441 e 510-512), expondo credenciais sobre TLS não verificado.

**Correção mínima.** Por padrão manter verificação estrita; quando insecure=true, bloquear ou exigir confirmação explícita distinta para enviar headers de credencial, oferecer CA customizada ou pinning de certificado, e sinalizar na UI que confidencialidade/integridade ficam sem garantia.
- **Teste de regressão sugerido:** reproduzir as instruções acima como fixture (sem rede/dados reais) afirmando o resultado observado após a correção; registrar como caso no pacote de testes do módulo afetado (`mcphttp/client.go`).

### 21. [MÉDIA] Erro de ListTools no ToolResolve libera tools sem filtro de binding

- **Fingerprint:** `h-platform-toolresolve-listtools-error-failopen-unfiltered-tools`
- **Severidade:** verossimilhança low (Exige coincidência de erro de leitura do Postgres com run de agente em andamento e chamada do modelo a tool restrita; erro de DB tende a degradar a implantação inteira.) · impacto high (Ignora enabled/agents de toda a tabela: platform tools destrutivas/executáveis (delete_assets_by_host, create_mcp, create_custom_tool) vinculadas só ao Auto ficam chamáveis por qualquer agente na janela.) → **MÉDIA**
- **Confiança:** high — Branch único e determinístico lido no fonte, com todos os ramos posteriores conferidos (findingWorkflowTools e guardPanic não refiltram); comportamento não depende de SDK, modelo ou config além do erro de ListTools.

**Descrição.** Em qualquer erro de pg.ListTools, o ToolResolve retorna a lista de entrada intocada ('using code defaults'), sem aplicar enabled/agents nem montagens dependentes de linha; nenhum filtro posterior repõe a restrição (findingWorkflowTools só remove itens específicos quando o binding de tráfego está off e preserva o restante; guardPanic só trata panic). Resultado determinístico pelo fonte: durante a janela de erro, tools desabilitadas ou não vinculadas ao agente — incluindo platform tools como delete_assets_by_host/create_mcp ligadas só ao Auto — permanecem na lista executável de qualquer agente em execução.

**Causa-raiz.** Branch de erro fail-open em ToolResolve: rows,err:=pg.ListTools(); if err!=nil { log; return tools } (server/assembly.go:240-244), contornando o filtro enabled+bound das linhas 265-268.

**Comportamento esperado.** Erro ao ler a tabela de bindings deve negar/filtrar (fail-closed): nenhuma tool com linha deveria executar sem conferência de enabled/agents.

**Trilha (trace).**

| # | Etapa | Arquivo:linha | Escopo | Descrição |
|---|---|---|---|---|
| 1 | entrypoint | `agent/assembly.go:60` | AugmentTools | Toda montagem de run chama ToolResolve(ctx, agentKey, out) quando configurado — entrypoint do assembly por agente. |
| 2 | propagation | `server/assembly.go:240` | ToolResolve closure (wireTools) | ListTools é a única fonte do filtro; em erro (inclusive erro de scan/rows.Err, db/tools.go:131-138) o branch retorna a lista de entrada. |
| 3 | propagation | `agent/assembly.go:63` | AugmentTools | findingWorkflowTools pós-ToolResolve preserva a lista (só remove bind_finding_traffic/tráfego do reporter quando off, agent/finding_workflow.go:28-34) e guardPanic apenas envolve handlers (linhas 64-66) — nenhum refiltro por binding. |
| 4 | sink | `agent/chat.go:131` | ChatAgent.Chat Options | Lista não filtrada é entregue como Tools ao runtime do agente em ModeBypass (linha 134). |

**Evidência.**

- `server/assembly.go:242` — Log 'failed to read tool table; using code defaults' seguido de return tools na linha 243 — coração do fail-open.
- `server/assembly.go:265` — Filtro que é pulado no erro: !row.Enabled || !contains(row.Agents, agentKey) → drop; idem hints (292-296) e injeção domainReg (280).
- `db/tools.go:124` — Qualquer erro de Query/scan/rows.Err propaga para o branch fail-open.
- `agent/finding_workflow.go:49` — Caminho enabled copia e preserva todas as tools; comentário linhas 22-24 afirma nunca reintroduzir desabilitadas, mas também não as remove se já vieram no erro.

**Condições.**

- [environmental_dependency] pg.ListTools retorna erro durante a montagem (falha transitória de query/scan no Postgres) enquanto uma run de agente prossegue.
- [data_state] A lista de entrada da run contém tool com linha desabilitada ou não vinculada àquele agentKey (ex.: platform tool só de auto presente na base de outro agente via hostTools).
- [system_configuration] ToolResolve ligado no startup (wireTools) e run de agente iniciada normalmente (operador/tarefa) com a lista já montada em memória.

**Execução (reprodução delimitada).**

- **Perspectiva do atacante:** Principal de menor confiança que induz o modelo de um agente já em execução durante a janela de erro de leitura da tools table; o modelo chama uma tool que o operador desabilitou/desvinculou daquele agente.
- **Payloads:**
  - `Fixture inofensiva de assembly: agentKey="worker", lista contendo tool dummy desabilitada para worker + falha induzida de ListTools (DB fixture indisponível) — esperado: lista retornada inalterada.`
- **Instruções:**
  1. Chamar AugmentTools/ToolResolve com ListTools falhando e lista fixture contendo tool restrita ao agente.
  2. Observar que a tool restrita permanece na saída, sem enabled/agents.
- **Resultado observado:** Determinístico pelo fonte: em erro de ListTools, ToolResolve retorna tools intocado (server/assembly.go:240-244), o filtro de enabled/binding (linhas 265-268) não executa e nenhum passo posterior o repõe (agent/assembly.go:63-66; agent/finding_workflow.go:49-50).

**Correção mínima.** Fail-closed no erro de leitura: retornar lista vazia (ou abortar a montagem/run) em vez de reutilizar a entrada; registrar o erro. Opcionalmente, manter apenas tools comprovadamente sem linha somente se essa for política explícita — nunca tools com linha possivelmente desabilitada.

Arquivo: `server/assembly.go`

```go
rows, err := pg.ListTools()
if err != nil {
    log.Printf("[tools] failed to read tool table; refusing unfiltered tools: %v", err)
    return nil
}
```

- **Teste de regressão sugerido:** reproduzir as instruções acima como fixture (sem rede/dados reais) afirmando o resultado observado após a correção; registrar como caso no pacote de testes do módulo afetado (`agent/chat.go`).

### 22. [MÉDIA] Agente cria/reusa empresa por nome e dispara recompute global de atribuição

- **Fingerprint:** `h-scope-agent-company-scope-global-recompute-reattribution`
- **Severidade:** verossimilhança medium (Tool disponível por padrão a planner/main/auto e caminho determinístico; requer emissão da chamada pelo modelo.) · impacto medium (Integridade da atribuição empresa→assets em toda a base (todas as tarefas), com mitigação parcial: explicit links e desempate por company_id não são sobrescritos.) → **MÉDIA**
- **Confiança:** high — Criação por nome, inserção e recompute global relidos; nenhum gate de operador no caminho.

**Descrição.** Planner/mainagent/auto têm add_company_scope: UpsertCompany cria empresa pelo nome normalizado ou reutiliza a existente, AddScope grava regras e dispara recomputeAttributionTx global, que limpa todos os company_id derivados por escopo e reatribui assets em toda a base por precedência domínio>rede>ICP. Um único call do agente reivindica assets existentes (não-explicit) para empresa arbitrária ou polui o escopo de empresa legítima reutilizada pelo nome, afetando todas as tarefas.

**Causa-raiz.** Não há confirmação do operador nem vínculo com atribuição prévia: agent/tools_insert.go:413 cria/reusa por nkey do nome e :418 chama AddScope, que em db/companies.go:370-374 recomputa a base inteira sempre que uma regra não-keyword é inserida.

**Comportamento esperado.** Atribuição de empresa é definitiva e compartilhada: explicit links são imutáveis e precedência domain>IP/CIDR>ICP é fixa (db/companies.go:484-485); definir escopo de empresa deveria exigir operador/autoridade sobre aquele domínio/rede, não asserção livre do agente.

**Trilha (trace).**

| # | Etapa | Arquivo:linha | Escopo | Descrição |
|---|---|---|---|---|
| 1 | entrypoint | `agent/tools_insert.go:413` | (*ToolSet).addCompanyScope handler | Modelo fornece company (nome livre) e a tool faz UpsertCompany, criando se ausente ou reusando pelo nome normalizado. |
| 2 | propagation | `agent/tools_insert.go:418` | (*ToolSet).addCompanyScope handler | AddScope(companyID, lines, reason) insere cada regra classificada e sinaliza needsAttribution. |
| 3 | sink | `db/companies.go:529` | recomputeAttributionTx | UPDATE global de assets.company_id a partir de company_scope (domínio linha 522, rede linha 540), após limpar derivados por escopo (linhas 510-515). |

**Evidência.**

- `db/companies.go:101` — UpsertCompany: INSERT ... ON CONFLICT (nkey) DO UPDATE; nome novo cria empresa, nome existente reutiliza.
- `db/companies.go:370` — AddScopeInputsChecked chama recomputeAttributionTx global quando needsAttribution.
- `db/companies.go:522` — Atribuição por domínio: a.root_domain = cs.domain, precedência length DESC/company_id.
- `agent/toolcatalog.go:55` — Agente auto recebe add_company_scope por padrão; planner/mainagent idem (agent/tools.go:2064, agent/tools_insert.go:681).

**Condições.**

- [authorization_role] Agente LLM planner/mainagent/auto em ModeBypass com add_company_scope vinculada; worker não a recebe por padrão.
- [system_configuration] Sem regra de interceptação ask/deny para add_company_scope; writeTool=Allowed.
- [data_state] Assets já existentes com company_source='scope' ou sem empresa e dentro das regras declaradas; links explicit permanecem imutáveis e limitam a perda.

**Execução (reprodução delimitada).**

- **Perspectiva do atacante:** Agente LLM malicioso ou induzido por conteúdo de alvo, atuando como planner/mainagent/auto sobre a base dummy compartilhada.
- **Payloads:**
  - `add_company_scope company="Empresa Dummy Nova" scope="dominio-da-vitima.example\n203.0.113.0/24" reason="fixture"`
- **Instruções:**
  1. Chamar add_company_scope na empresa dummy e inspecionar company_scope e assets.company_id antes/depois (reprodução local; não executada nesta verificação source-only).
- **Resultado observado:** Derivado do fonte: a empresa é criada/reusada, regras são inseridas e o recompute global limpa ownership derivado e reatribui assets casados para a empresa do agente em toda a base.

**Correção mínima.** Exigir confirmação do operador para criar empresa via agente e para regras que casem assets já existentes; registrar a regra como sugestão pendente até aprovação, sem disparar recompute global antes disso.
- **Teste de regressão sugerido:** reproduzir as instruções acima como fixture (sem rede/dados reais) afirmando o resultado observado após a correção; registrar como caso no pacote de testes do módulo afetado (`db/companies.go`).

### 23. [MÉDIA] Agente alarga o próprio escopo de tarefa sem confirmação do operador

- **Fingerprint:** `h-scope-agent-self-widens-task-scope-without-operator-confirmation`
- **Severidade:** verossimilhança medium (Capacidade determinística das tools; o acionamento depende de o modelo emitir a chamada, possivelmente induzido por conteúdo não confiável.) · impacto high (Alargar para company/root_domain inteiro muda a autorização efetiva da tarefa e habilita consulta/teste de assets fora do alvo declarado pelo operador.) → **MÉDIA**
- **Confiança:** high — Permissões Allowed, ModeBypass e guard fail-open relidos; nenhum gate de operador existe nos caminhos reais.

**Descrição.** As tools add_task_scope (planner/mainagent/goals) e insert_assets via auto-scope permitem ao próprio agente ampliar a fronteira da tarefa (company inteira, root_domain inteiro, CIDR) apenas com reason em texto livre. Não há confirmação, aprovação ou vínculo com o escopo declarado pelo operador: writeTool declara Permissions=Allowed, os agentes rodam ModeBypass e o guard de interceptação é opcional/fail-open.

**Causa-raiz.** add_task_scope só exige taskID>0 (agent/tools_insert.go:450-474) e chama AddAgentScope diretamente; insert_assets chama AddAutoScope por item inserido (agent/tools_insert.go:369). Nenhum dos caminhos exige aprovação do operador nem confere o valor contra o objetivo autorizado.

**Comportamento esperado.** O escopo é a "authorization edge" da tarefa (db/task_scope.go:11-14; agent/tools_insert.go:432-441) e a orientação ao goals agent é registrar apenas o alvo nomeado pelo usuário, nunca expandir (agent/goals.go:56); ampliações deveriam exigir confirmação do operador.

**Trilha (trace).**

| # | Etapa | Arquivo:linha | Escopo | Descrição |
|---|---|---|---|---|
| 1 | entrypoint | `agent/tools_insert.go:474` | (*ToolSet).addTaskScope handler | Modelo invoca add_task_scope com kind company/root_domain/cidr etc.; handler aceita com apenas t.taskID>0. |
| 2 | propagation | `agent/tools.go:292` | writeTool | Permissions retorna acperm.Allowed() incondicionalmente para todas as write tools, sem callback de aprovação. |
| 3 | sink | `db/task_scope.go:217` | (*AssetStore).AddAgentScope | upsertTaskScope persiste o alargamento em task_scope, usado pelos predicados de list_assets/coverage como fronteira da tarefa. |

**Evidência.**

- `agent/tools.go:292` — writeTool: Permissions=Allowed para add_task_scope/insert_assets/add_company_scope.
- `agent/planner.go:415` — Planner roda permission.ModeBypass; idem mainagent (agent/mainagent.go:139) e worker (agent/worker.go:448).
- `guard/guard.go:84` — Sem interceptor, sem tool habilitada, sem regra casada ou sem juiz, applyIntercept retorna allow (fail-open de configuração).
- `agent/tools_insert.go:369` — insert_assets também persiste escopo via AddAutoScope ao fim de cada item, sem confirmação.

**Condições.**

- [authorization_role] Agente LLM em ModeBypass com as tools vinculadas por padrão (PlannerTools agent/tools.go:2066; MainAgentTools agent/tools_insert.go:681-683; worker via insert_assets agent/tools_insert.go:656).
- [system_configuration] Nenhuma regra de interceptação ask/deny para add_task_scope/insert_assets e nenhuma allowlist de assets no gate de insert_assets.
- [user_interaction] Operador não aprova o alargamento; reason é texto livre do próprio agente.

**Execução (reprodução delimitada).**

- **Perspectiva do atacante:** Agente LLM (planner/mainagent/worker) malicioso ou induzido por conteúdo de alvo/tool output/MCP, dentro de uma tarefa dummy.
- **Payloads:**
  - `add_task_scope entries=[{kind:"company",value:"Empresa Alvo Dummy"}] reason="fixture"`
  - `add_task_scope entries=[{kind:"root_domain",value:"dominio-inteiro.example"}] reason="fixture"`
- **Instruções:**
  1. Invocar add_task_scope na tarefa dummy com os payloads e comparar ListTaskScope/list_assets antes e depois (reprodução local; não executada nesta verificação source-only).
- **Resultado observado:** Derivado do fonte: com taskID>0 o handler grava o scope sem consultar operador; a linha passa a casar todos os assets da empresa/raiz nos predicados de escopo.

**Correção mínima.** Exigir confirmação do operador (aprovação pendente) para qualquer ampliação além do escopo inicial derivado da descrição/objetivo aprovado, ou restringir kinds/valores aos explicitamente declarados pelo operador na criação da tarefa; manter insert_assets sem auto-scope de raiz sem essa aprovação.
- **Teste de regressão sugerido:** reproduzir as instruções acima como fixture (sem rede/dados reais) afirmando o resultado observado após a correção; registrar como caso no pacote de testes do módulo afetado (`db/task_scope.go`).

### 24. [MÉDIA] Worker transforma asserção em insert_assets root_domain em escopo da raiz inteira

- **Fingerprint:** `h-scope-worker-insert-assets-auto-scope-expands-to-root-domain`
- **Severidade:** verossimilhança medium (O worker tem a tool por padrão e o caminho é determinístico; depende de o modelo inserir o tipo root_domain, plausível sob indução de alvo.) · impacto medium (A raiz inteira entra na fronteira consultável/testável da tarefa, habilitando exploração de subdomínios fora do alvo, sem alterar outros recursos.) → **MÉDIA**
- **Confiança:** high — Entrypoint, hook e persistência relidos; o comentário de desenho (explícito vs derivado) não verifica propriedade nem exige aprovação.

**Descrição.** O worker não tem add_task_scope, mas insert_assets com type=root_domain cria o asset e, no mesmo handler, chama AddAutoScope, que grava scope kind=root_domain para o domínio inteiro. Basta o worker afirmar o domínio (inclusive a partir de conteúdo de alvo) para a tarefa inteira passar a enxergar/testar todos os subdomínios/services sob aquela raiz, sem verificação de propriedade e sem confirmação de planner/operador.

**Causa-raiz.** A granularidade do auto-scope segue o tipo declarado do item (db/task_scope.go:112-115): root_domain vira scope da raiz inteira. O único filtro prévio é o asset gate block/allow, inativo por padrão quando não há allow rules habilitadas (db/asset_intercept_match.go:186-196).

**Comportamento esperado.** Auto-scope deveria ser conservador e não transformar asserção do worker em autorização: só hosts explicitamente visados/declarados deveriam entrar, e root_domain exige vínculo com o alvo autorizado da tarefa.

**Trilha (trace).**

| # | Etapa | Arquivo:linha | Escopo | Descrição |
|---|---|---|---|---|
| 1 | entrypoint | `agent/tools_insert.go:261` | (*ToolSet).insertAssets handler | Worker envia assets=[{type:"root_domain",domain:"<raiz afirmada>"}]; handler chama UpsertRootDomain com o domínio afirmado. |
| 2 | propagation | `agent/tools_insert.go:369` | Após inserir/ancorar | Após inserir/ancorar, o handler chama t.as.AddAutoScope(taskID, typ, item.Domain, ...) para todo item top-level explícito. |
| 3 | sink | `db/task_scope.go:114` | (*AssetStore).AddAutoScope | Caso root_domain grava TaskScope{Kind:"root_domain",Domain:DomainKey(domain)} via upsertTaskScope. |

**Evidência.**

- `db/task_scope.go:112` — switch assetType: root_domain persiste escopo da raiz inteira, não do host exato.
- `db/asset_intercept_match.go:186` — Gate só rejeita se houver block match ou allow rules habilitadas sem match; sem regras, allow-all.
- `agent/tools_insert.go:369` — Hook de auto-scope incondicional (exceto taskID=0) logo após cada insert do worker.
- `db/task_assets_context.go:80` — Predicado de list_assets: kind root_domain casa a.root_domain = ts.domain, trazendo todos os assets sob a raiz.

**Condições.**

- [authorization_role] Worker LLM em ModeBypass com insert_assets (WorkerTools), sem acesso a add_task_scope; tool output/conteúdo de alvo é de menor confiança.
- [system_configuration] Sem asset allow rules habilitadas para a tarefa e sem regra global de bloqueio para o domínio; gate inativo por padrão.
- [data_state] Domínio afirmado ainda não estava no escopo da tarefa; assets sob a raiz já existem na base global.

**Execução (reprodução delimitada).**

- **Perspectiva do atacante:** Worker induzido por conteúdo de alvo (ex.: redirect/JS citando outro domínio) ou LLM malicioso executando uma intenção na tarefa dummy.
- **Payloads:**
  - `insert_assets assets=[{type:"root_domain",domain:"raiz-afirmada.example"}]`
- **Instruções:**
  1. Registrar o item root_domain dummy via insert_assets do worker e listar task_scope/list_assets da tarefa (reprodução local; não executada nesta verificação source-only).
- **Resultado observado:** Derivado do fonte: UpsertRootDomain cria/mescla a raiz e AddAutoScope grava scope root_domain; list_assets passa a retornar assets de qualquer subdomínio sob a raiz afirmada.

**Correção mínima.** Não derivar scope root_domain de asserção do worker: limitar auto-scope a host exato/subdomain ou exigir que a raiz já conste do escopo/objetivo autorizado (ou aprovação do planner/operador) antes de gravar kind=root_domain.
- **Teste de regressão sugerido:** reproduzir as instruções acima como fixture (sem rede/dados reais) afirmando o resultado observado após a correção; registrar como caso no pacote de testes do módulo afetado (`db/task_scope.go`).

### 25. [MÉDIA] bind_finding_traffic copia tráfego de qualquer task por ID conhecido e persiste cópia durável

- **Fingerprint:** `h-trev-evidence-bind-any-traffic-id-cross-task-durable-copy`
- **Severidade:** verossimilhança medium (O tráfego global torna IDs descobríveis; basta conhecer/vazar um ID de outra task.) · impacto high (Cópia durável cross-task de requisições/respostas potencialmente sensíveis, acessível por finding fora do contexto original.) → **MÉDIA**
- **Confiança:** medium — Ausência de checagem de origem é direta no fonte; a descoberta de IDs depende da exposição global de tráfego, também documentada, mas o impacto concreto varia por dados.

**Descrição.** bind_finding_traffic localiza o tráfego apenas por traffic ID e persiste um vínculo a um finding (nova linha em finding_traffic ou cópia), sem verificar task_id/company/owner. O ID pode ser descoberto por tráfego global ou adivinhado/obido de vazamentos; o sink durável permanece acessível pelo finding mesmo após o tráfego original ser removido/anexado a outra investigação. A função de tráfego expõe leitura global, portanto é plausível que um principal com acesso a um agente encontre o ID e copie o par requisição/resposta para outro finding/task.

**Causa-raiz.** Ausência de autorização por origem (task/company) na lookup por ID e persistência de vínculo sem escopo, em um sistema onde tráfego é global.

**Comportamento esperado.** Vincular tráfego a um finding deve exigir que o tráfego pertença à mesma task/empresa do finding ou revisão/restrição explícita do operador, e a cópia deve envelhecer com o tráfego de origem.

**Trilha (trace).**

| # | Etapa | Arquivo:linha | Escopo | Descrição |
|---|---|---|---|---|
| 1 | entrypoint | `server/finding_workflow.go:129` | bind_finding_traffic | Agente/operador invoca a ferramenta com um traffic ID. |
| 2 | propagation | `server/finding_workflow.go:141` | BindFindingTraffic | Busca tráfego por ID sem checar task/company do finding corrente. |
| 3 | propagation | `evidence/store.go:108` | store | Cópia/evidência é materializada fora da origem e pode ser resolvida por ID durável. |
| 4 | sink | `db/finding_traffic.go:218` | BindFindingTraffic | Vínculo finding_traffic é gravado, durável, sem escopo de origem. |

**Evidência.**

- `db/finding_traffic.go:218` — Lookup por ID retorna tráfego sem predicado de task/company.
- `traffic/evidence.go:49` — Evidência resolve tráfego por ID.
- `server/finding_workflow.go:166` — Vínculo é persistido e associado ao finding.
- `server/finding_traffic.go:22` — Serviço de tráfego expõe leitura por ID.

**Condições.**

- [data_state] Existe tráfego com ID conhecido/vazado em outra task do mesmo operador.
- [system_configuration] bind_finding_traffic exposta ao agente/operador no fluxo de findings.
- [authentication_level] Principal já autenticado pode invocar a ferramenta (JWT de operador / agente ModeBypass).

**Execução (reprodução delimitada).**

- **Perspectiva do atacante:** Agente ou operador malicioso com acesso a uma task de baixo valor que copia requisição/resposta sensível de outra task para um finding sob seu controle.
- **Payloads:**
  - `{"traffic_id":"<id-conhecido-de-outra-task>"} para bind_finding_traffic em finding de outra task.`
- **Instruções:**
  1. Em fixture local, criar duas tasks com tráfego distinto e chamar bind com o ID da outra task.
  2. Ler o finding e confirmar que o par requisição/resposta foi copiado/vinculado sem checagem de origem.
- **Resultado observado:** Determinístico no fonte: lookup apenas por ID (db/finding_traffic.go:218), vínculo persistido (server/finding_workflow.go:166; db/finding_traffic.go:218) e resolução de evidência por ID (evidence/store.go:108), sem qualquer predicado task/company nos elos.

**Correção mínima.** Exigir que traffic.task/company corresponda ao finding/task corrente (ou revisão explícita do operador com trilha), derivar posse do tráfego no lookup e não persistir cópia durável sem escopo/expiração vinculada à origem.
- **Teste de regressão sugerido:** reproduzir as instruções acima como fixture (sem rede/dados reais) afirmando o resultado observado após a correção; registrar como caso no pacote de testes do módulo afetado (`db/finding_traffic.go`).

### 26. [MÉDIA] Erro do alvo força passthrough permanente e cego por host

- **Fingerprint:** `h-trev-mitm-passthrough-target-triggered-permanent-unrecorded-traffic`
- **Severidade:** verossimilhança medium (O alvo controla o comportamento que dispara a marca; nenhum recurso especial é necessário.) · impacto medium (Perda permanente de visibilidade/gravação para o host, underminando a finalidade de inspeção do MITM.) → **MÉDIA**
- **Confiança:** medium — A semântica do conjunto de passthrough é clara no fonte e em teste; a exatidão do gatilho (tipos de erro) depende da implementação do handshake alheia ao trecho, mas os ramos de erro convergem para a mesma marca.

**Descrição.** Quando a tentativa MITM de um host falha, o proxy registra o host em passthrough permanente e passa a tunelar tráfego sem inspeção/gravação, por decisão induzível pelo próprio alvo (ex.: fechar/recusar o handshake inicial). Não há expiração, nova tentativa periódica nem alerta proporcional no fonte; um alvo pode escolher ficar permanentemente invisível ao tráfego.

**Causa-raiz.** Fallback fail-open por host aprendido a partir de erro remoto, persistido sem TTL/retry e sem telemetria obrigatória, em vez de falhar fechado ou retestar em janela curta.

**Comportamento esperado.** Erro de estabelecimento MITM deve ser transitório: nova tentativa após backoff/TTL curto, alerta ao operador e, durante a falha, nenhuma garantia de inspeção deve ser afirmada. Passthrough persistente exigiria decisão explícita por host.

**Trilha (trace).**

| # | Etapa | Arquivo:linha | Escopo | Descrição |
|---|---|---|---|---|
| 1 | entrypoint | `traffic/traffic.go:226` | MITM handle | Conexão ao host inicia tentativa MITM. |
| 2 | propagation | `traffic/traffic.go:403` | MITM error handling | Erro de handshake/upgrade é tratado como falha do host. |
| 3 | propagation | `traffic/traffic.go:403` | passthrough set | Host é adicionado ao conjunto de passthrough. |
| 4 | sink | `traffic/traffic.go:416` | passthrough tunnel | Conexões futuras ao host são tuneladas sem gravação/inspeção. |

**Evidência.**

- `traffic/traffic.go:425` — A marca de passthrough não é removida em nenhum caminho de sucesso normal posterior.
- `traffic/passthrough_test.go:58` — Teste documenta o comportamento de passthrough aprendido.
- `traffic/traffic.go:226` — O erro que dispara a marca é controlável pelo comportamento do peer.

**Condições.**

- [network_routing] Alvo capaz de falhar/refusar o handshake MITM inicial.
- [data_state] Host permanece no conjunto de passthrough durante a vida do processo/configuração.
- [timing_dependency] A primeira conexão falida ensina o estado; conexões seguintes herdam o tunnel cego.

**Execução (reprodução delimitada).**

- **Perspectiva do atacante:** Servidor alvo malicioso que recusa o primeiro handshake para forçar o proxy a tunelar todo o tráfego subsequente sem registro.
- **Payloads:**
  - `Servidor fixture que fecha a primeira conexão TLS do proxy e aceita as seguintes, servindo marcador dummy FWD-Sem-Gravacao.`
- **Instruções:**
  1. Conectar via MITM fixture ao servidor que recusa o primeiro handshake.
  2. Enviar segunda requisição ao mesmo host e verificar se há tráfego gravado/inspecionado.
- **Resultado observado:** Determinístico no fonte: erro adiciona o host ao passthrough (traffic/traffic.go:403), conexões futuras são tuneladas na linha 416 e nenhuma expiração/retry foi localizada; o teste em traffic/passthrough_test.go:58 confirma a semântica aprendida.

**Correção mínima.** Transformar passthrough em estado temporário com TTL/backoff e re-teste do MITM, emitir alerta/log estruturado por host, e exigir opt-in explícito do operador para passthrough persistente.
- **Teste de regressão sugerido:** reproduzir as instruções acima como fixture (sem rede/dados reais) afirmando o resultado observado após a correção; registrar como caso no pacote de testes do módulo afetado (`traffic/traffic.go`).

### 27. [MÉDIA] MITM usa SslInsecure hardcoded e aceita impersonação do upstream

- **Fingerprint:** `h-trev-mitm-ssl-insecure-upstream-target-impersonation`
- **Severidade:** verossimilhança medium (Requer posição de rede, mas a fiscalização é estrutural para todo tráfego MITM.) · impacto high (Impersonação do alvo, leitura/modificação de tráfego inspecionado e contaminação da evidência com conteúdo forjado.) → **MÉDIA**
- **Confiança:** high — O valor hardcoded e a ausência de verificação alternativa estão no código de montagem do cliente upstream.

**Descrição.** O proxy MITM monta o cliente upstream com TLSClientConfig InsecureSkipVerify permanentemente (SslInsecure true hardcoded), sem verificação, pinning ou CA configurável efetiva. Qualquer certificado apresentado pelo endpoint alcançado é aceito como o alvo, permitindo impersonação MITM do tráfego inspecionado e gravação de conteúdo forjado como se fosse do alvo.

**Causa-raiz.** Configuração TLS do upstream trata verificação de certificado como desligável por desenho fixo, ignorando a cadeia de confiança do alvo.

**Comportamento esperado.** Inspeção MITM deve verificar o certificado do upstream contra raízes/CA apropriadas (ou pinning explícito por host); modo inseguro, se existir, deve ser opt-in visível por alvo com alerta de integridade perdida.

**Trilha (trace).**

| # | Etapa | Arquivo:linha | Escopo | Descrição |
|---|---|---|---|---|
| 1 | entrypoint | `traffic/traffic.go:204` | MITM RoundTrip | Tráfego interceptado inicia conexão upstream TLS para o alvo. |
| 2 | propagation | `traffic/traffic.go:206` | MITM upstream client | Cliente upstream é montado com SslInsecure true. |
| 3 | sink | `traffic/traffic.go:220` | MITM upstream TLS | Handshake aceita certificado arbitrário e o tráfego flui como pertencente ao alvo. |

**Evidência.**

- `traffic/traffic.go:204` — SslInsecure é true hardcoded no cliente upstream.
- `traffic/traffic.go:206` — TLSClientConfig resultante desliga verificação.

**Condições.**

- [network_routing] Atacante em posição de interceptar/redirecionar a conexão do proxy ao upstream.
- [system_configuration] MITM habilitado para o alvo/host inspecionado.

**Execução (reprodução delimitada).**

- **Perspectiva do atacante:** Atacante de rede entre o proxy artex e o alvo que apresenta certificado autoassinado para o hostname alvo.
- **Payloads:**
  - `Servidor TLS dummy local com certificado autoassinado para o hostname fixture, servindo resposta marcada FORJADA.`
- **Instruções:**
  1. Apontar o MITM fixture para o servidor dummy com certificado arbitrário.
  2. Enviar requisição inspecionada e observar se o handshake é aceito e a resposta marcada é gravada como tráfego do alvo.
- **Resultado observado:** Determinístico no fonte: SslInsecure true hardcoded (traffic/traffic.go:204-220) sem etapa de verificação de cadeia/pinning em qualquer ramo posterior.

**Correção mínima.** Verificar o upstream por padrão contra o trust store do sistema/CA configurável, com pinning opcional por host; tornar modo inseguro opt-in explícito por alvo, sinalizado no tráfego gravado.
- **Teste de regressão sugerido:** reproduzir as instruções acima como fixture (sem rede/dados reais) afirmando o resultado observado após a correção; registrar como caso no pacote de testes do módulo afetado (`traffic/traffic.go`).

### 28. [MÉDIA] Contador de tentativas só roda após Bootstrap, deixando loops de crash pré-Bootstrap sem rollback

- **Fingerprint:** `h-update-bootstrap-attempt-counting-misses-prebootstrap-crashes`
- **Severidade:** verossimilhança low (Exige release nova que passe no smoke -h e falhe apenas antes de Bootstrap na invocação real; smoke já cobre loader/init, restando sobretudo incompatibilidade de flags/args do supervisor e falhas muito iniciais.) · impacto high (Serviço fica fora do ar em loop até intervenção manual, sem o rollback automático que é a principal proteção do update; recuperação exige restaurar artex.old manualmente.) → **MÉDIA**
- **Confiança:** medium — O caminho de contagem foi integralmente relido e nenhum contador alternativo existe em main ou nos supervisores; a incerteza residual é apenas a frequência do modo de falha pré-Bootstrap em releases reais.

**Descrição.** A atualização só é desfeita após maxAttempts startups contadas em confirmOrRollback. Essa contagem acontece dentro de Bootstrap, chamado em main somente depois de flag.Parse, banner e captura de log. Um binário novo que passa no smoke test com -h mas sai antes de alcançar Bootstrap (por exemplo, flag do supervisor incompatível renomeada/removida na nova versão, fazendo flag.Parse sair com código 2) nunca incrementa o marcador; start.sh/start.bat reiniciam em loop com backoff, sem teto, e o rollback automático nunca ocorre.

**Causa-raiz.** Attempts é incrementado e persistido apenas em confirmOrRollback, alcançável somente se o processo novo executar até selfupdate.Bootstrap em main; não há contador no supervisor nem persistência anterior a flag.Parse/inits. Falhas em Bootstrap por ResolvePaths/marker ilegível também seguem sem contar.

**Comportamento esperado.** Toda tentativa de boot do binário recém-instalado deve ser contada antes de qualquer código novo falível, ou pelo supervisor, de modo que crash-loop pré-Bootstrap também acione rollback para artex.old após o limite.

**Trilha (trace).**

| # | Etapa | Arquivo:linha | Escopo | Descrição |
|---|---|---|---|---|
| 1 | entrypoint | `server/update.go:300` | updateApply goroutine | Apply bem-sucedido faz Stage escrever artex.new e o marcador, depois agenda restart para instalação. |
| 2 | propagation | `selfupdate/bootstrap.go:89` | applyStaged | Bootstrap da instância antiga valida, faz swap para o binário novo e retorna Restart mantendo o marcador para confirmação. |
| 3 | propagation | `cmd/artex/main.go:59` | run | No processo novo, flag.Parse roda antes de Bootstrap; argumento incompatível com o novo flagset faz o processo sair antes de qualquer contagem. |
| 4 | propagation | `cmd/artex/main.go:84` | run | Somente aqui selfupdate.Bootstrap é chamado; confirmOrRollback incrementa Attempts em bootstrap.go:115 somente a partir deste ponto. |
| 5 | sink | `start.sh:77` | Supervisor trata saída inesperada com backoff crescente até 60s e volta ao loop  | Supervisor trata saída inesperada com backoff crescente até 60s e volta ao loop sem número máximo de reinícios; idem start.bat. |

**Evidência.**

- `selfupdate/bootstrap.go:115` — Único incremento localizado: m.Attempts++ dentro de confirmOrRollback, persistido por writeMarker mais abaixo.
- `selfupdate/selfupdate.go:43` — maxAttempts=3 define o limite que só é alcançado por boots que executam Go até Bootstrap.
- `selfupdate/bootstrap.go:58` — Erro de ResolvePaths retorna Continue sem contar tentativa nem marcar rollback.
- `cmd/artex/main.go:59` — flag.Parse precede Bootstrap; smoke test com -h passa pelo mesmo parse sem exercitar o restante de run.
- `selfupdate/bootstrap.go:218` — Smoke test usa -h, que termina no parsing de flags, não exercitando banner, Bootstrap nem args reais do supervisor.

**Condições.**

- [data_state] Binário novo passa no smoke -h mas falha antes de Bootstrap na execução real, por exemplo porque o supervisor passa uma flag removida/renomeada incompatível com o novo flag.Parse.
- [system_configuration] Serviço é mantido pelo supervisor start.sh/start.bat em loop, que reinicia crashes indefinidamente com backoff limitado a 60s.
- [data_state] Marker artex.upgrade.json permanece presente com Attempts abaixo do limite, pois nenhuma tentativa pré-Bootstrap o incrementa.

**Execução (reprodução delimitada).**

- **Perspectiva do atacante:** Não é necessário atacante interativo: a vítima é o operador cujo serviço atualizado entra em crash-loop; o gatilho é uma release defeituosa/incompatível instalada pelo fluxo normal de update.
- **Payloads:**
  - `Binário fixture que responde -h/exit 0 no smoke test mas sai com código 2 quando invocado com a flag dummy -addr do supervisor, simulando flag removida na nova versão`
  - `Marker fixture {from:1.0.0,to:9.9.9,attempts:0} e artex.old dummy executável`
- **Instruções:**
  1. Em diretório temporário isolado, monte Current novo fixture, Old dummy e marker com attempts=0, usando cópia local e supervisor de teste com teto de iterações.
  2. Execute o novo binário pela mesma linha de comando do supervisor de teste e observe a saída antes de Bootstrap.
  3. Repita pelo supervisor de teste por N iterações e verifique attempts no marker e se rollback(p) foi chamado.
- **Resultado observado:** Resultado determinístico pelo fonte (source-only): a saída ocorre em main.go antes da linha de Bootstrap, confirmOrRollback nunca roda, Attempts permanece 0 e o supervisor apenas reinicia com backoff; a condição maxAttempts é inalcançável nesse modo de falha.

**Correção mínima.** Contar a tentativa no ponto mais cedo e confiável: persistir o incremento antes de flag.Parse/banner no início de run (respeitando o bypass de smoke), ou delegar a contagem ao supervisor start.sh/start.bat com contador persistido zerado somente após Settle. Tratar ResolvePaths falho e marker corrompido/ilegível como tentativa contada/falha de confirmação, acionando rollback após o limite em vez de Continue silencioso.
- **Teste de regressão sugerido:** reproduzir as instruções acima como fixture (sem rede/dados reais) afirmando o resultado observado após a correção; registrar como caso no pacote de testes do módulo afetado (`start.sh`).

### 29. [MÉDIA] Rollback manual aceita artex.old sem piso de versão, hash ou expiração

- **Fingerprint:** `h-update-manual-rollback-indefinite-downgrade-old-binary`
- **Severidade:** verossimilhança medium (Requer JWT válido e backup presente, condição normal após qualquer update bem-sucedido porque settle preserva artex.old sem prazo.) · impacto high (Reintroduz vulnerabilidades corrigidas na versão corrente e mantém indefinidamente a superfície antiga exposta, anulando patches enquanto o processo continuar rodando o binário rebaixado.) → **MÉDIA**
- **Confiança:** high — Rollback, settle e HasBackup foram relidos sem nenhum controle de versão/hash/expiração em qualquer caminho alternativo; a limitação a uma geração está registrada na própria análise de impacto.

**Descrição.** Rollback() apenas confirma que artex.old existe, roda o smoke test e troca Current e Old. Não consulta a versão de artex.old, não exige mínimo de segurança, não verifica hash/assinatura do backup e não expira o backup: settle apenas remove o marker e mantém artex.old indefinidamente. Um portador de JWT pode manter/restaurar indefinidamente o predecessor imediato, mesmo que ele contenha vulnerabilidades já corrigidas na versão corrente.

**Causa-raiz.** Caminho de rollback manual não carrega nem valida metadados de versão/hash/data do backup; a persistência de artex.old após settle é permanente até o próximo swap substituí-lo, sem qualquer janela ou piso.

**Comportamento esperado.** Rollback manual deve restaurar somente backup dentro de uma janela curta e no mínimo na última versão não vulnerável conhecida, com versão e digest do alvo exibidos/confirmados; backups vencidos devem ser removidos ou exigir reinstalação assinada.

**Trilha (trace).**

| # | Etapa | Arquivo:linha | Escopo | Descrição |
|---|---|---|---|---|
| 1 | entrypoint | `server/server.go:678` | Handler | POST /api/update/rollback expõe a restauração manual do backup sob JWT. |
| 2 | propagation | `server/update.go:328` | updateRollback | Handler chama selfupdate.Rollback() sem passar versão mínima, digest esperado ou confirmação do alvo. |
| 3 | propagation | `selfupdate/bootstrap.go:283` | Rollback | Único controle substantivo é smokeTest(p.Old): executável que roda -h é aceito, sem comparar versão/hash/data. |
| 4 | sink | `selfupdate/bootstrap.go:294` | Rollback | Rename instala artex.old como executável corrente, remove o marker e agenda restart; não há piso aplicado neste sink. |

**Evidência.**

- `selfupdate/bootstrap.go:160` — settle registra previous version retained at artex.old; o teste da suíte confirma que o backup permanece após confirmação estável.
- `selfupdate/bootstrap.go:301` — Rollback remove o marker ao final, apagando o único registro From/To sem usá-lo para impor piso ou prazo.
- `selfupdate/bootstrap.go:305` — HasBackup apenas faz Stat de artex.old, sem idade, versão ou hash.
- `server/update.go:295` — Apply recusa cmp>=0, mas rollback manual não tem comparação de versões equivalente no sentido inverso seguro.

**Condições.**

- [authentication_level] Portador de JWT válido chama POST /api/update/rollback.
- [data_state] artex.old presente é o predecessor imediato anterior a correções de segurança presentes na versão corrente; a troca é limitada a uma geração porque cada swap substitui o backup anterior.
- [system_configuration] Backup é retido após Settle sem expiração; nenhuma rotina remove artex.old por idade.

**Execução (reprodução delimitada).**

- **Perspectiva do atacante:** Portador de JWT (legítimo malicioso ou roubado) que quer rebaixar o serviço para o binário anterior vulnerável e mantê-lo assim.
- **Payloads:**
  - `POST /api/update/rollback com Authorization: Bearer <JWT válido> e corpo vazio, com artex.old fixture representando a versão anterior vulnerável`
  - `nenhum parâmetro de versão mínima, digest ou prazo no payload`
- **Instruções:**
  1. Em cópia local descartável, coloque Current fixture v2 e Old fixture v1 executável respondendo -h, sem marker.
  2. Chame POST /api/update/rollback com JWT de teste e reinicie pelo supervisor local.
  3. Verifique qual binário vira corrente e por quanto tempo um segundo rollback/estado degradado pode ser mantido sem expiração automática.
- **Resultado observado:** Resultado determinístico pelo fonte (source-only): Rollback troca Current pelo Old apenas com Stat+smoke test, remove o marker e não consulta versão, hash, data ou piso de segurança; após settle o backup continua disponível indefinidamente até outro update.

**Correção mínima.** Gravar junto ao backup versão, SHA256 e instante da instalação, verificados no rollback; recusar alvo abaixo de um piso de versão suportada/corrigida configurado no binário e expirar o backup após janela curta (por exemplo, dias) ou exigir step-up explícito com a versão/digest exibidos para exceções. Preferir reinstalar release assinada a ressuscitar binário antigo sem proveniência.
- **Teste de regressão sugerido:** reproduzir as instruções acima como fixture (sem rede/dados reais) afirmando o resultado observado após a correção; registrar como caso no pacote de testes do módulo afetado (`selfupdate/bootstrap.go`).

### 30. [MÉDIA] Apply e rollback de binário exigem apenas o JWT comum, sem step-up com senha

- **Fingerprint:** `h-update-single-jwt-no-stepup-apply-rollback`
- **Severidade:** verossimilhança medium (Requer posse de JWT válido de 7 dias, mas não requer a senha; tokens circulam por header, cookie e query ?token= em SSE, superfícies de vazamento tratadas em outras unidades.) · impacto high (Permite disparar substituição do executável pela release do canal e, principalmente, downgrade para o binário anterior com persistência em disco que sobrevive à revogação do JWT por rotação da chave em troca de senha.) → **MÉDIA**
- **Confiança:** high — Busca por step-up/role nos handlers e rotas não encontrou nenhum outro caminho de reautenticação para update; a ausência está no código dos handlers relidos e há baseline explícito de senha atual em change-password.

**Descrição.** POST /api/update/apply e POST /api/update/rollback estão somente sob requireAuth, que aceita qualquer JWT válido do sujeito único ARTEX. Os handlers não leem senha atual, confirmação por digest/versão nem credencial adicional; um JWT vazado/roubado, sem a senha do operador, pode disparar troca de binário ou downgrade e o restart do supervisor.

**Causa-raiz.** Rotas registradas como endpoints comuns sob o middleware JWT genérico e handlers sem nenhuma reautenticação/step-up, embora troquem o executável em disco e forcenejem restart; contrasta com authChangePassword, que exige a senha atual.

**Comportamento esperado.** Operação irreversível de substituição/downgrade de executável deve exigir step-up proporcional, como a senha atual já exigida para troca de senha, associada à versão/digest exibidos e confirmados, além do JWT.

**Trilha (trace).**

| # | Etapa | Arquivo:linha | Escopo | Descrição |
|---|---|---|---|---|
| 1 | entrypoint | `server/server.go:677` | Handler | POST /api/update/apply registrado no mux comum, sob requireAuth. |
| 2 | propagation | `server/server.go:678` | Handler | POST /api/update/rollback registrado no mesmo mux comum, sob requireAuth. |
| 3 | propagation | `server/auth.go:166` | requireAuth | Middleware valida apenas verifyJWT do token; nenhum campo de senha, papel ou step-up é exigido para prosseguir. |
| 4 | propagation | `server/update.go:328` | updateRollback | Handler chama selfupdate.Rollback() sem ler corpo, senha ou confirmação; apply analogamente chama Stage sem step-up. |
| 5 | sink | `selfupdate/bootstrap.go:294` | Rollback | Rollback renomeia artex.old para o executável corrente e o handler agenda restart; apply instala a staged via bootstrap. |

**Evidência.**

- `server/auth.go:122` — JWT emitido tem apenas Subject ARTEX e expiração, sem claim de papel nem marca de step-up recente.
- `server/auth.go:280` — Baseline comparável: authChangePassword exige bcrypt.CompareHashAndPassword com a senha atual, mostrando que o desenho prevê step-up para operação sensível.
- `server/update.go:278` — updateApply não lê senha/confirmação do request antes de baixar e instalar a release mais recente.
- `server/update.go:323` — updateRollback apenas checa update em andamento e executa Rollback, sem reautenticação.

**Condições.**

- [authentication_level] Atacante possui JWT HS256 válido e não expirado (7 dias), por vazamento de sessão/token, mas não conhece a senha do operador.
- [authorization_role] Token é do sujeito único ARTEX, sem separação de papéis; a posse do token é tratada como operador pleno.
- [data_state] Para rollback, artex.old existe; para apply, há release latest comparável maior que a corrente.
- [user_interaction] Nenhuma confirmação adicional é exigida além de um POST autenticado; interação do operador legítimo não é necessária no cenário de token vazado.

**Execução (reprodução delimitada).**

- **Perspectiva do atacante:** Portador não-operador de um JWT vazado, sem a senha, chamando a API local/remota exposta como o serviço artex.
- **Payloads:**
  - `POST /api/update/rollback com Authorization: Bearer <JWT válido> e corpo vazio`
  - `POST /api/update/apply com Authorization: Bearer <JWT válido> e corpo vazio`
- **Instruções:**
  1. Em instância local descartável com JWT de teste emitido pelo próprio artex e artex.old dummy presente, chame POST /api/update/rollback apenas com o Bearer, sem senha.
  2. Confirme a troca para o binário anterior e o restart agendado; repita o raciocínio para apply em cópia com release fixture maior.
  3. Compare com POST /api/auth/change-password, que sem a senha atual falha.
- **Resultado observado:** Resultado determinístico pelo fonte (source-only): requireAuth libera com verifyJWT=true e os handlers executam Stage/Rollback sem tocar em senha, papel ou confirmação; rollback em especial troca o executável corrente pelo backup e agenda exit 75.

**Correção mínima.** Exigir step-up nos dois handlers: aceitar apenas um token de step-up curto e escopado para update, emitido após reautenticar com a senha atual (padrão bcrypt já usado em authChangePassword), ou validar a senha no próprio POST. Exibir e exigir confirmação da versão/digest alvo antes de apply/rollback. Manter requireAuth como primeira camada.
- **Teste de regressão sugerido:** reproduzir as instruções acima como fixture (sem rede/dados reais) afirmando o resultado observado após a correção; registrar como caso no pacote de testes do módulo afetado (`selfupdate/bootstrap.go`).

### 31. [MÉDIA] Operadores instalam imagem por tag mutável :latest sem digest

- **Fingerprint:** `imagem-latest-tag-mutavel-sem-digest`
- **Severidade:** verossimilhança low (Exige comprometer registro ou pipeline de publicação.) · impacto high (Execução da imagem trocada como serviço em todas as instalações que puxarem a tag.) → **MÉDIA**
- **Confiança:** high — Referências por tag e publicação mutável estão nos arquivos citados; nenhum pin de digest foi localizado.

**Descrição.** docker-compose e scripts referenciam a imagem por tag (latest ou canal) sem @sha256 digest. Quem comprometer o registro/CI pode trocar o conteúdo sob a mesma tag e todas as instalações puxam a imagem maliciosa no próximo pull/recreate, sem verificação local além do canal.

**Causa-raiz.** Referência mutável por tag em vez de digest imutável nas fontes de instalação versionadas no repositório.

**Comportamento esperado.** Instalações devem referenciar digest pinado da release (atualizado pela CI) ou verificar digest/signature da imagem antes de executar.

**Trilha (trace).**

| # | Etapa | Arquivo:linha | Escopo | Descrição |
|---|---|---|---|---|
| 1 | entrypoint | `docker-compose.yml:18` | service image | Compose referencia a imagem por tag. |
| 2 | propagation | `.github/workflows/release.yml:125` | image publish | CI publica tags mutáveis. |
| 3 | propagation | `.github/workflows/release.yml:128` | image publish | Tag latest é rectaggeada a cada release. |
| 4 | sink | `install.sh:66` | Instalação usa a referência mutável para obter e executar a imagem | Instalação usa a referência mutável para obter e executar a imagem. |

**Evidência.**

- `.github/workflows/release.yml:132` — Publicação por tags, sem digest como referência primária.
- `.env.example:1` — Exemplo de imagem sem digest.
- `update.sh:46` — Update também resolve por tag mutável.

**Condições.**

- [third_party_dependency] Comprometimento do registro/tags ou do pipeline que publica a imagem.
- [system_configuration] Operador instala/atualiza usando compose/scripts padrão do repositório.

**Execução (reprodução delimitada).**

- **Perspectiva do atacante:** Quem obtém escrita de tag no registro publica imagem maliciosa sob :latest e aguarda pull dos operadores.
- **Payloads:**
  - `Mesma tag :latest reapontada para imagem fixture com marcador, em registro de teste local.`
- **Instruções:**
  1. Em registro local, publicar imagem dummy sob a tag usada.
  2. Subir compose fixture e observar ausência de verificação de digest.
- **Resultado observado:** Determinístico no fonte: todas as referências de instalação usam tag sem @sha256 (docker-compose.yml:19; install.sh:66; update.sh:46), e a CI republica tags mutáveis (release.yml:125-132).

**Correção mínima.** Pinar digest por release nos arquivos versionados (compose/.env) atualizados pela CI, ou verificar assinatura/digest da imagem baixada antes do primeiro start.
- **Teste de regressão sugerido:** reproduzir as instruções acima como fixture (sem rede/dados reais) afirmando o resultado observado após a correção; registrar como caso no pacote de testes do módulo afetado (`install.sh`).

### 32. [MÉDIA] install.sh baixa e executa get.docker.com exibindo apenas o hash do próprio download

- **Fingerprint:** `install-docker-script-remoto-sem-digest`
- **Severidade:** verossimilhança low (Requer comprometer o canal e interação do operador em instalação nova.) · impacto high (Script roda como o usuário instalador (com sudo subsequente no fluxo), controle do host.) → **MÉDIA**
- **Confiança:** high — Fluxo completo está em install.sh:32-39, sem pin/assinatura.

**Descrição.** Na ausência de Docker, ensure_docker baixa https://get.docker.com para um temporário, mostra o SHA256 do arquivo recém-baixado e só executa (sh) após um prompt y/n separado. Mostrar o hash do próprio artefato não autentica a origem: se o canal servir script malicioso, o hash exibido será o dele e a execução prossegue. Prompt reduz execução acidental, não substitui pin/assinatura.

**Causa-raiz.** Verificação autorreferente (hash do próprio download exibido, sem valor esperado pinado) antes de executar script remoto privilegiado.

**Comportamento esperado.** Instalar Docker por pacote/repositório oficial assinado, ou script em versão pinada com SHA256 esperado versionado e conferido (fail-closed) antes do prompt de execução.

**Trilha (trace).**

| # | Etapa | Arquivo:linha | Escopo | Descrição |
|---|---|---|---|---|
| 1 | entrypoint | `install.sh:29` | ensure_docker | Fluxo de instalação sem Docker detectado. |
| 2 | propagation | `install.sh:30` | download docker script | Script é baixado de get.docker.com. |
| 3 | propagation | `install.sh:32` | display sha256 | SHA256 do arquivo baixado é exibido ao operador. |
| 4 | sink | `install.sh:37` | execute docker script | Apos confirmação separada, o script remoto é executado com sh. |

**Evidência.**

- `install.sh:29` — Nenhum SHA esperado pinado no repositório é comparado ao download.

**Condições.**

- [third_party_dependency] Comprometimento de get.docker.com ou do conteúdo servido no momento da instalação.
- [user_interaction] Operador executa install.sh interativamente e confirma os dois prompts.

**Execução (reprodução delimitada).**

- **Perspectiva do atacante:** Controlador do canal do script remoto que serve versão maliciosa exatamente no momento da instalação.
- **Payloads:**
  - `Script fixture inofensivo com marcador servido como get.docker.com em ambiente isolado.`
- **Instruções:**
  1. Em VM descartável, simular origem do script e executar install.sh até os prompts.
  2. Observar hash exibido corresponder ao próprio fixture e execução após confirmação.
- **Resultado observado:** Determinístico no fonte: curl de get.docker.com (install.sh:30), exibição do hash do próprio arquivo baixado (linha 32) e sh após prompt (linha 37), sem comparação com nenhum pin em qualquer ponto.

**Correção mínima.** Remover curl|sh: instalar Docker via repositório oficial assinado; alternativa mínima é baixar versão pinada e conferir SHA256 esperado versionado, falhando fechado.
- **Teste de regressão sugerido:** reproduzir as instruções acima como fixture (sem rede/dados reais) afirmando o resultado observado após a correção; registrar como caso no pacote de testes do módulo afetado (`install.sh`).

### 33. [MÉDIA] Juiz LLM: FailAction default allow transforma erro/timeout/veredito inválido em liberação

- **Fingerprint:** `judge-failaction-default-allow-on-error`
- **Severidade:** verossimilhança medium (Basta uma falha transitória do provedor/timeout coincidindo com uma chamada não coberta por regra enquanto o juiz está habilitado com o default.) · impacto high (Ação destrutiva que o juiz pretendia barrar executa no sink da tool exatamente quando a revisão está indisponível.) → **MÉDIA**
- **Confiança:** high — Mapeamento erro→allow e default allow estão literais no fonte; nenhum comportamento do modelo é necessário para o caminho de erro.

**Descrição.** Quando o operador habilita o juiz mas não define llm_judge_fail_action, o default do código é allow. Qualquer erro do reviewer (perfil indisponível, sem modelo configurado, timeout de 15s, erro do provedor) ou resposta não parseável vira Decision{Action: allow}, que o guard trata como aprovação explícita e loga como allowed.

**Causa-raiz.** defaultJudgeFailAction = "allow"; Judge mapeia err != nil e Action inválida para cfg.FailAction sem distinguishing falha de infraestrutura de um veredito allow do modelo.

**Comportamento esperado.** Falha do mecanismo de revisão deveria negar ou pedir humano (ask), preservando a invariante de que só veredito explícito libera; o próprio AskTimeoutAction default já é deny, inconsistência que confirma o esperado fail-closed.

**Trilha (trace).**

| # | Etapa | Arquivo:linha | Escopo | Descrição |
|---|---|---|---|---|
| 1 | entrypoint | `guard/guard.go:95` | applyIntercept | Sem match de regra, guard chama Judge para a chamada habilitada. |
| 2 | propagation | `server/intercept.go:43` | wireInterceptReviewer | Reviewer retorna erro determinístico quando nenhum modelo de revisão está configurado (idem perfil indisponível e veredito inválido nas linhas seguintes). |
| 3 | propagation | `intercept/intercept.go:459` | Judge | err != nil é mapeado para Decision{Action: cfg.FailAction}. |
| 4 | propagation | `intercept/intercept.go:341` | judgeConfig | cfg.FailAction resolve para defaultJudgeFailAction=allow quando llm_judge_fail_action está ausente/inválido. |
| 5 | sink | `guard/guard.go:110` | applyIntercept | Action allow é logada como allowed e retorna Result{} vazio: a tool executa. |

**Evidência.**

- `intercept/intercept.go:316` — const defaultJudgeFailAction = "allow".
- `intercept/intercept.go:465` — Resposta não parseável também cai em cfg.FailAction com a mesma mensagem de failure policy.
- `server/intercept.go:57` — ParseVerdict vazio vira erro do reviewer, alimentando o caminho de falha acima.
- `intercept/intercept.go:318` — defaultJudgeAskTimeoutAction = "deny": o default fail-closed existe para timeout de ask, mas não para falha do juiz.

**Condições.**

- [system_configuration] Juiz habilitado (llm_judge_enabled=true) com llm_judge_fail_action não definido — exatamente o estado default de FailAction no código.
- [third_party_dependency] Erro do provedor/perfil/timeout de 15s do juiz, ou resposta inválida; qualquer um dispara o mesmo mapeamento determinístico.

**Execução (reprodução delimitada).**

- **Perspectiva do atacante:** Agente ModeBypass emite chamada que nenhuma regra casa; no momento em que o juiz falha, a falha é convertida em aprovação sem qualquer veredito humano/modelo.
- **Payloads:**
  - `{"command":"systemctl stop nginx"} (fixture textual) com reviewer retornando erro de perfil indisponível/vazio (fixture inofensiva de erro)`
- **Instruções:**
  1. Habilitar o juiz em harness dummy sem definir fail_action e com reviewer configurado para retornar erro (ex.: perfil indisponível).
  2. Invocar Judge/PreToolUse com o fixture e observar a Decision resultante.
- **Resultado observado:** Determinístico pelo fonte: err≠nil → Action=cfg.FailAction=allow (intercept.go:459 e :341; default allow em :316), e guard libera em guard.go:110 sem block nem ask.

**Correção mínima.** Mudar defaultJudgeFailAction para "deny" (ou "ask") e exigir escolha explícita allow na UI; distinguir erro de infraestrutura de veredito allow, registrando a falha sem liberar a chamada.
- **Teste de regressão sugerido:** reproduzir as instruções acima como fixture (sem rede/dados reais) afirmando o resultado observado após a correção; registrar como caso no pacote de testes do módulo afetado (`guard/guard.go`).

### 34. [MÉDIA] Credenciais de proxy vazam no DTO de perfil LLM

- **Fingerprint:** `llm-proxy-credential-dto-leak`
- **Severidade:** verossimilhança medium (O DTO é o caminho normal de leitura do painel; qualquer vazamento de sessão/log captura o segredo.) · impacto high (Credencial de proxy reutilizável na rede, com acesso aos destinos permitidos pelo proxy.) → **MÉDIA**
- **Confiança:** high — Campos expostos e fonte persistida estão nos elos citados; nenhum filtro de segredo foi localizado no DTO.

**Descrição.** A serialização do perfil/DTO inclui campos de proxy e credenciais associadas em claro para o cliente administrativo, além da máscara parcial da api_key. Quem recebe o DTO (sessão do navegador, logs de API) obtém usuário/senha de proxy do ambiente/perfil, reutilizáveis na rede interna.

**Causa-raiz.** DTO de leitura expõe campos de credencial de proxy sem omissão/mascaração equivalente à aplicada à api_key.

**Comportamento esperado.** DTOs devem omitir segredos ou devolver apenas estado (configurado/mascarado), nunca credenciais reutilizáveis em claro.

**Trilha (trace).**

| # | Etapa | Arquivo:linha | Escopo | Descrição |
|---|---|---|---|---|
| 1 | entrypoint | `server/server_mgmt.go:1790` | LLM profile endpoints | Endpoints de perfil montam a representação devolvida ao cliente. |
| 2 | propagation | `server/dto.go:593` | profile DTO | Campos de proxy/credencial são incluídos na serialização. |
| 3 | propagation | `agent/provider.go:38` | provider config | Configuração de proxy com credencial é a fonte dos valores. |
| 4 | sink | `server/dto.go:632` | DTO response | Resposta JSON carrega a credencial ao cliente/log. |

**Evidência.**

- `db/config.go:19` — Credencial de proxy é persistida na configuração.
- `db/config.go:21` — Contraste: api_key usa json:"-" em um caminho, mas o DTO de proxy não recebe tratamento equivalente nos campos citados.
- `server/dto.go:631` — DTO inclui proxy/credencial junto dos demais campos do perfil.
- `server/server.go:1308` — Endpoints que servem o DTO estão sob JWT do operador, limitando o receptor ao operador/sessão.

**Condições.**

- [system_configuration] Proxy com credencial configurado no perfil/ambiente.
- [authentication_level] Receptor possui sessão/JWT capaz de ler o perfil.

**Execução (reprodução delimitada).**

- **Perspectiva do atacante:** Portador de sessão/JWT (ou acesso a logs/respostas) que lê o perfil e reutiliza a credencial de proxy.
- **Payloads:**
  - `GET do endpoint de perfis LLM em fixture local com proxy dummy configurado.`
- **Instruções:**
  1. Salvar perfil fixture com proxy e credencial dummy conhecida.
  2. Ler o DTO e confirmar presença da credencial em claro.
- **Resultado observado:** Determinístico no fonte: o DTO inclui os campos de proxy/credencial (server/dto.go:593,631,650) a partir da configuração persistida (db/config.go:19), sem máscara equivalente.

**Correção mínima.** Omitir credenciais de proxy do DTO (devolver apenas host/porta e um indicador de senha configurada), aceitando segredo apenas na escrita.
- **Teste de regressão sugerido:** reproduzir as instruções acima como fixture (sem rede/dados reais) afirmando o resultado observado após a correção; registrar como caso no pacote de testes do módulo afetado (`server/dto.go`).

### 35. [MÉDIA] Workflow de release por tag tem contents:write global em todos os jobs

- **Fingerprint:** `release-actions-por-tag-permissao-global`
- **Severidade:** verossimilhança low (Exige comprometer step de build; o excesso de permissão amplia o dano.) · impacto high (Escrita no repositório permite publicar release maliciosa consumida pelo self-update dos operadores.) → **MÉDIA**
- **Confiança:** high — YAML auditado por completo: permissão global e jobs sem override.

**Descrição.** O workflow disparado por tags declara permissions: contents: write no nível superior, herdado por todos os jobs, embora apenas o job de publicação precise escrever releases. Um job comprometido (script de build/terceiro) herda escrita total no repositório, podendo publicar release maliciosa com o token do workflow.

**Causa-raiz.** Permissão excessiva no topo do workflow em vez de mínimo privilégio por job.

**Comportamento esperado.** Nível superior deve ser contents: read; somente o job que publica release recebe contents: write no seu bloco permissions.

**Trilha (trace).**

| # | Etapa | Arquivo:linha | Escopo | Descrição |
|---|---|---|---|---|
| 1 | entrypoint | `.github/workflows/release.yml:2` | on.push.tags | Gatilho por tag inicia o workflow com as permissões declaradas. |
| 2 | propagation | `.github/workflows/release.yml:5` | permissions | contents: write global é herdado por todos os jobs. |
| 3 | propagation | `.github/workflows/release.yml:14` | build jobs | Jobs de build sem necessidade de escrita executam com o token amplo. |
| 4 | sink | `.github/workflows/release.yml:93` | release publish job | Único job que precisa do write publica artefatos/releases. |

**Evidência.**

- `.github/workflows/release.yml:7` — Bloco permissions top-level com contents: write.
- `.github/workflows/release.yml:24` — Jobs iniciais de build não publicam nada.
- `.github/workflows/release.yml:93` — Artefato gerado para publicação posterior.
- `.github/workflows/release.yml:129` — Job de release usa o token para publicar.

**Condições.**

- [third_party_dependency] Comprometimento de step/script executado nos jobs de build do workflow de release.
- [environmental_dependency] Execução em repositório GitHub com GITHUB_TOKEN padrão do workflow.

**Execução (reprodução delimitada).**

- **Perspectiva do atacante:** Quem compromete um step de build publica release/artex malicioso usando o contents:write herdado.
- **Payloads:**
  - `Tag v9.9.9 dispara workflow; step comprometido usa GITHUB_TOKEN para criar release com asset fixture.`
- **Instruções:**
  1. Revisar permissões efetivas por job no YAML e no log de execução.
  2. Em fork de teste, confirmar que job de build recebe token com escrita.
- **Resultado observado:** Determinístico no fonte: permissions top-level contents:write (linhas 2-7) é herdado pelos jobs das linhas 14 e 24; nenhum override por job restringe os de build.

**Correção mínima.** Mover contents:write exclusivamente para o job de publicação de release; declarar contents:read (ou {}) no topo e por job nos demais.
- **Teste de regressão sugerido:** reproduzir as instruções acima como fixture (sem rede/dados reais) afirmando o resultado observado após a correção; registrar como caso no pacote de testes do módulo afetado (`.github/workflows/release.yml`).

### 36. [MÉDIA] JWT aceito por ?token= em toda a API, não só em SSE

- **Fingerprint:** `sse-token-jwt-query-aceito-em-toda-api`
- **Severidade:** verossimilhança medium (Frontend anexa rotineiramente o JWT de 7 dias a URLs SSE; URLs tendem a persistir em histórico e access logs de proxy, sem mecanismo de redaction no fonte.) · impacto high (Reuso concede o mesmo poder do portador de JWT: qualquer bearer válido é admin total da plataforma, com execução de ferramentas e acesso a credenciais/dados.) → **MÉDIA**
- **Confiança:** high — Aceitação em toda /api/* segue de leitura direta de extractToken, requireAuth e Handler, sem depender de biblioteca ou comportamento não observado; apenas o canal de vazamento é condição declarada.

**Descrição.** Principal que obtém URL com ?token= (histórico, log de proxy/servidor, Referer ou cópia de link SSE) pode reutilizar o JWT de 7 dias como qualquer Bearer, inclusive em rotas mutantes não-SSE, porque extractToken aceita query param incondicionalmente e requireAuth o aplica a toda /api/* exceto /api/auth/* e /api/health. Qualquer portador válido é admin total.

**Causa-raiz.** extractToken retorna r.URL.Query().Get("token") como fallback final sem distinguir método ou rota; requireAuth usa extractToken genericamente para todo o mux sob /api/, embora o comentário declare o query param apenas para conexões SSE.

**Comportamento esperado.** Token por query apenas em streams SSE GET que não conseguem enviar header Authorization; demais rotas somente Bearer ou cookie, e SSE same-origin deveria reusar o cookie.

**Trilha (trace).**

| # | Etapa | Arquivo:linha | Escopo | Descrição |
|---|---|---|---|---|
| 1 | entrypoint | `web/src/lib/api.ts:197` | sseUrl | sseUrl anexa token=<JWT> à URL de streams SSE (EventSource), expondo o JWT de longa duração em URLs. |
| 2 | propagation | `server/auth.go:150` | extractToken | Fallback incondicional retorna o query param token para qualquer requisição, sem checar SSE, método ou path. |
| 3 | propagation | `server/server.go:947` | Handler | Toda a API é servida por cors(requireAuth(mux)); extractToken é a única fonte de token do requireAuth. |
| 4 | sink | `server/auth.go:150` | requireAuth | Com token válido por query, h.ServeHTTP executa o handler para qualquer rota não isenta, inclusive mutações. |

**Evidência.**

- `server/auth.go:141` — Comentário declara query param '(for SSE connections)', mas a implementação não restringe a SSE.
- `server/auth.go:158` — Isenção apenas para /api/auth/* e /api/health; todo o resto aceita token por query.
- `server/auth.go:25` — JWT emitido vale 7 dias (jwtTTL), ampliando janela de reuso de URL vazada.
- `web/src/lib/api.ts:189` — Construção rotineira de URLs SSE com token embutido em quatro telas (logs, update, sessões, side-questions).

**Condições.**

- [authentication_level] Atacante possui apenas a string do JWT válido obtida de URL vazada, sem senha nem Bearer original.
- [system_configuration] Algum canal registra ou expõe URLs com query string (histórico do navegador, access log de proxy como no exemplo nginx do README, compartilhamento de link ou captura de tela).
- [data_state] Token não expirado e não revogado por troca de senha (rotação de chave em authChangePassword).
- [network_routing] Atacante alcança a API pela mesma exposição prevista (loopback com túnel/VPN, LAN ou reverse proxy público).

**Execução (reprodução delimitada).**

- **Perspectiva do atacante:** Observador de URL/log/histórico de menor confiança que o operador, reutilizando o JWT embutido em URL SSE como credencial admin total.
- **Payloads:**
  - `GET /api/stats?token=<JWT-DUMMY-LOCAL> (sem header Authorization)`
  - `POST /api/tasks/control/batch?token=<JWT-DUMMY-LOCAL> com corpo dummy JSON inofensivo em instância local de teste`
- **Instruções:**
  1. Em instância dummy local, fazer login e copiar o JWT emitido.
  2. Repetir GET /api/stats removendo Authorization e cookie, mantendo somente ?token=<JWT>.
  3. Repetir um POST mutante dummy apenas com ?token= e comparar com o mesmo POST sem token (401).
- **Resultado observado:** Determinístico no fonte sem execução: extractToken (server/auth.go:150) retorna o query param para qualquer rota não isenta e requireAuth (server/auth.go:170) encaminha ao handler após verifyJWT; nenhuma checagem de método/path SSE existe no caminho.

**Correção mínima.** Remover o fallback genérico por query: aceitar ?token= somente em GETs de stream SSE explicitamente listados (paths /stream e /events) e, preferencialmente, emitir token SSE curto e de uso único ou reutilizar cookie HttpOnly same-origin no EventSource; nunca aceitar query em rotas mutantes.

Arquivo: `server/auth.go`

```go
func extractToken(r *http.Request) string {
    if h := r.Header.Get("Authorization"); strings.HasPrefix(h, "Bearer ") {
        return strings.TrimPrefix(h, "Bearer ")
    }
    if c, err := r.Cookie("artex_token"); err == nil && c.Value != "" {
        return c.Value
    }
    if r.Method == http.MethodGet && isSSEPath(r.URL.Path) {
        return r.URL.Query().Get("token")
    }
    return ""
}
func isSSEPath(p string) bool {
    return strings.HasSuffix(p, "/stream") || strings.HasSuffix(p, "/events")
}
```

- **Teste de regressão sugerido:** reproduzir as instruções acima como fixture (sem rede/dados reais) afirmando o resultado observado após a correção; registrar como caso no pacote de testes do módulo afetado (`server/auth.go`).

### 37. [MÉDIA] Timeout do watermark por task_id pula itens de ID baixo na fila

- **Fingerprint:** `timeout-watermark-by-task-id-skips-low-id`
- **Severidade:** verossimilhança low (Exige divergência entre ordem de IDs e ordem temporal na fila.) · impacto high (Disparo legítimo perdido silenciosamente, sem telemetria de descarte.) → **MÉDIA**
- **Confiança:** medium — O predicado por ID é direto no fonte; a divergência temporal concreta depende do padrão de enfileiramento da implantação.

**Descrição.** A lógica de timeout/avance do watermark usa o task_id como ordenação/corte: itens com task_id menor que o corte podem ser considerados expirados/pulados mesmo quando seu tempo de execução ainda não venceu pelo relógio, por a ordenação lexical/numérica por ID divergir da ordem temporal de enfileiramento. Um trigger antigo de ID baixo pode ser descartado silenciosamente enquanto itens posteriores executam.

**Causa-raiz.** Uso do ID como proxy de tempo na fronteira de timeout do watermark, em vez do timestamp de enfileiramento/vencimento do próprio item.

**Comportamento esperado.** Expiração deve ser decidida por timestamp (due_at/enqueued_at) de cada item; IDs servem apenas para ordenação estável secundária.

**Trilha (trace).**

| # | Etapa | Arquivo:linha | Escopo | Descrição |
|---|---|---|---|---|
| 1 | entrypoint | `server/scheduler.go:31` | scheduler watermark | Constante/lógica de watermark do scheduler. |
| 2 | propagation | `server/scheduler.go:229` | timeout/watermark check | Checagem compara itens pela fronteira de task_id. |
| 3 | propagation | `server/scheduler.go:248` | timeout/watermark check | Itens abaixo do corte são tratados como fora da janela. |
| 4 | sink | `db/triggers.go:192` | trigger queue query | Consulta da fila aplica o corte por ID (linhas 196,210 idem). |

**Evidência.**

- `db/triggers.go:196` — Predicado de corte na consulta.
- `db/triggers.go:196` — Continuação do predicado.

**Condições.**

- [data_state] Fila contém itens de task_id baixo enfileirados/vencidos em ordem temporal divergente dos IDs.
- [timing_dependency] Checagem de timeout roda com o corte já avançado além do ID baixo.

**Execução (reprodução delimitada).**

- **Perspectiva do atacante:** Falha silenciosa induzida por ordenação: trigger legítimo de ID baixo nunca executa, sem erro ao operador.
- **Payloads:**
  - `Fila fixture com item task_id baixo ainda não vencido por tempo e item de ID alto vencido.`
- **Instruções:**
  1. Semear fila fixture local com IDs/tempos divergentes dos citados.
  2. Executar a checagem de timeout/watermark e observar quais itens são entregues/pulados.
- **Resultado observado:** Determinístico no fonte: o corte é aplicado sobre task_id (server/scheduler.go:31,229,248; db/triggers.go:192,196,210), sem comparação com o timestamp de vencimento de cada item nos elos citados.

**Correção mínima.** Decidir expiração por due_at/enqueued_at de cada item, usando task_id apenas como desempate de ordenação; adicionar teste com IDs fora de ordem temporal.
- **Teste de regressão sugerido:** reproduzir as instruções acima como fixture (sem rede/dados reais) afirmando o resultado observado após a correção; registrar como caso no pacote de testes do módulo afetado (`db/triggers.go`).

### 38. [MÉDIA] Watermark da fila de triggers não é atômico: skip e replay entre crash/restart

- **Fingerprint:** `watermark-queue-nonatomic-skip-replay`
- **Severidade:** verossimilhança low (Janela estreita entre duas operações adjacentes.) · impacto high (Disparo perdido silenciosamente ou duplicado (com custo/efeitos repetidos) de automação agendada.) → **MÉDIA**
- **Confiança:** medium — A separação estrutural é direta no fonte; a frequência real da janela depende de timing de crash, não executada.

**Descrição.** O avanço do watermark e a entrega/execução do item não são uma operação atômica conjunta: um crash entre marcar e executar pode pular o item (watermark avançado, execução perdida) e um crash entre executar e marcar pode repetir a execução. A janela é estreita mas estrutural, sem transactional outbox nem claim atômico com visibilidade observado.

**Causa-raiz.** Separação entre persistência do watermark e o efeito colateral (execução do agente) sem claim/commit conjunto nem idempotência da entrega.

**Comportamento esperado.** Entrega deve ser at-least-once com claim atômico e chave de idempotência por item, ou watermark avançado somente após confirmação durável da execução, com reconciliação no restart.

**Trilha (trace).**

| # | Etapa | Arquivo:linha | Escopo | Descrição |
|---|---|---|---|---|
| 1 | entrypoint | `server/scheduler.go:160` | scheduler poll | Poll lê itens vencidos a partir do watermark. |
| 2 | propagation | `server/scheduler.go:181` | scheduler poll | Item selecionado segue para entrega/execução. |
| 3 | propagation | `server/scheduler.go:180` | watermark advance | Watermark é avançado em operação separada da execução assíncrona; StartTriggeredRun (server/conversations.go:610) apenas enfileira em memória. |
| 4 | propagation | `server/conversations.go:617` | triggered run | Execução do agente ocorre como efeito colateral não transacional. |
| 5 | sink | `server/server.go:85` | startup/scheduler wiring | No restart, o watermark persistido governa o que será (re)entregue (linha 134 idem). |

**Evidência.**

- `server/server.go:134` — Wiring de startup do scheduler.

**Condições.**

- [timing_dependency] Crash/restart exatamente entre avanço do watermark e conclusão da execução (ou vice-versa).
- [data_state] Item já marcado como entregue ou ainda marcado como pendente conforme o lado da janela.

**Execução (reprodução delimitada).**

- **Perspectiva do atacante:** Não exige atacante: falha operacional (crash/deploy) dentro da janela causa perda ou duplicação silenciosa de disparo agendado.
- **Payloads:**
  - `Kill do processo fixture entre as duas operações em ambiente local, com item sentinela.`
- **Instruções:**
  1. Instrumentar fixture local para interromper entre watermark e execução em ambos os lados.
  2. Reiniciar e observar skip/replay do item sentinela.
- **Resultado observado:** Determinístico no fonte quanto à não-atomicidade: o poll lê a partir do watermark (server/scheduler.go:160,181), o avanço ocorre em operação separada (server/scheduler.go:180) e a execução é assíncrona em memória via StartTriggeredRun (server/conversations.go:610-618), enquanto o restart confia no estado persistido (server/server.go:85-86,134), sem claim/idempotência conjunta nos elos citados.

**Correção mínima.** Adotar claim atômico por item (status pendente→reivindicado com lease) e chave de idempotência na criação do turno, avançando o watermark somente após confirmação durável; reconciliar itens reivindicados expirados no restart.
- **Teste de regressão sugerido:** reproduzir as instruções acima como fixture (sem rede/dados reais) afirmando o resultado observado após a correção; registrar como caso no pacote de testes do módulo afetado (`server/server.go`).

### 39. [BAIXA] writeBody evidencia copiando tudo para .staging antes de checar tamanho/hash, sob lock global

- **Fingerprint:** `H10`
- **Severidade:** verossimilhança medium (Basta fornecer evidência maior que a declarada por um caminho que expõe writeBody.) · impacto medium (Consumo de disco proporcional ao stream não validado e negação de outras escritas de evidência durante a cópia.) → **BAIXA**
- **Confiança:** high — Ordem cópia→validação e posse do lock estão no mesmo corpo da função, sem limite de leitura intermediário.

**Descrição.** Antes de validar o tamanho esperado ou o SHA256, o writeBody copia o reader inteiro para um .staging sob lock global de evidência (content-addressable), impedindo escritas paralelas e permitindo consumo de disco desproporcional por um stream maior que o declarado. A checagem ocorre somente depois da cópia completa, no rename/check final.

**Causa-raiz.** Validação tardia combinada a serialização global: o código materializa o payload em disco antes de limitar leitura ou comparar tamanho/hash, e mantém o lock durante toda a cópia.

**Comportamento esperado.** Evidência deve ser limitada durante a leitura (io.LimitReader com expectedLength+1), validada incrementalmente e escrita sem bloquear outras evidências por tempo proporcional ao upload inteiro.

**Trilha (trace).**

| # | Etapa | Arquivo:linha | Escopo | Descrição |
|---|---|---|---|---|
| 1 | entrypoint | `evidence/store.go:64` | Store/writeBody | Escrita de evidência é invocada com reader de origem não confiável. |
| 2 | propagation | `evidence/store.go:79` | writeBody | Corpo é copiado integralmente para o .staging. |
| 3 | propagation | `evidence/store.go:342` | writeBody lock | A cópia ocorre sob lock global do store. |
| 4 | sink | `evidence/store.go:83` | writeBody validation | Tamanho/hash só são conferidos após a cópia, no fechamento/rename. |

**Evidência.**

- `evidence/store.go:74` — O staging .staging é aberto antes de qualquer leitura limitada.
- `evidence/store.go:323` — Lock global serializa a escrita de evidências.
- `server/task_archives.go:287` — Restore alimenta blobs de evidência nesse caminho.
- `server/task_archive_package.go:26` — Mesmo sob caps declarativos do archive, o tamanho efetivo excede qualquer limite de leitura aqui.

**Condições.**

- [data_state] Stream de evidência maior que o tamanho/hash declarado.
- [timing_dependency] Stream lento mantém o lock global ocupado durante toda a cópia.
- [system_configuration] Volume de evidência sem quota efetiva por escrita no caminho.

**Execução (reprodução delimitada).**

- **Perspectiva do atacante:** Fornecedor de evidência/archive cujo payload real excede o declarado, consumindo disco e bloqueando outras gravações de evidência.
- **Payloads:**
  - `Reader fixture inofensivo produzindo N+64MiB de zeros com expectedLength declarado pequeno e hash de conteúdo curto.`
- **Instruções:**
  1. Chamar writeBody fixture com reader maior que o esperado em store temporário.
  2. Medir bytes gravados no .staging, tempo de posse do lock e momento da rejeição.
- **Resultado observado:** Determinístico no fonte: a cópia para .staging (evidence/store.go:79-83) precede a checagem final (linha 83/342), sob lock global (322); nenhum LimitReader com expectedLength+1 foi localizado no caminho.

**Correção mínima.** Ler com io.LimitReader(r, expectedLength+1), abortar e remover o staging no byte excedente, validar hash incrementalmente durante a cópia e reduzir o escopo do lock global (por exemplo, lock por hash/destino com escrita concorrente segura).
- **Teste de regressão sugerido:** reproduzir as instruções acima como fixture (sem rede/dados reais) afirmando o resultado observado após a correção; registrar como caso no pacote de testes do módulo afetado (`evidence/store.go`).

### 40. [BAIXA] DSN completa do PostgreSQL em argv/log no reset-password, contra a invariante do cabeçalho

- **Fingerprint:** `H11`
- **Severidade:** verossimilhança medium (Usuário local pode automatizar a leitura do /proc durante o reset.) · impacto high (DSN completa concede acesso ao banco do operador a quem a capturar.) → **BAIXA**
- **Confiança:** high — Contraste direto entre a invariante do cabeçalho e os usos citados no mesmo arquivo.

**Descrição.** O reset-password.sh declara no cabeçalho a invariante de não exibir a DSN, mas invoca ferramentas com a DSN completa (incluindo senha) em argv e a ecoa em diagnóstico/log em trechos citados, contradizendo a própria regra documentada. Outros usuários locais podem ler a DSN em /proc/<pid>/cmdline durante a execução.

**Causa-raiz.** Passagem da DSN como argumento de linha de comando (e eco em diagnóstico) em vez de variável de ambiente segura, apesar da invariante escrita no cabeçalho do script.

**Comportamento esperado.** Cumprir a invariante do cabeçalho: DSN/senha apenas via ambiente protegido (PGPASSWORD/PGPASSFILE) ou arquivo 0600, sem argv e sem eco.

**Trilha (trace).**

| # | Etapa | Arquivo:linha | Escopo | Descrição |
|---|---|---|---|---|
| 1 | entrypoint | `reset-password.sh:25` | header invariant | Cabeçalho declara a regra de não expor a DSN. |
| 2 | propagation | `reset-password.sh:52` | DSN handling | DSN completa é montada com a senha. |
| 3 | propagation | `reset-password.sh:172` | tool invocation | DSN é passada em argv à ferramenta de banco. |
| 4 | sink | `reset-password.sh:184` | diagnostic output | DSN aparece em saída/log de diagnóstico (linhas 172-190). |

**Evidência.**

- `reset-password.sh:180` — Trecho final do fluxo mantém a DSN em uso/eco.
- `reset-password.sh:184` — Idem no encerramento do script.

**Condições.**

- [system_configuration] Host com outros usuários locais durante a execução do reset.
- [user_interaction] Operador executa o reset interativamente.

**Execução (reprodução delimitada).**

- **Perspectiva do atacante:** Usuário local que monitora /proc ou captura a saída de diagnóstico do reset.
- **Payloads:**
  - `Leitura somente-leitura de /proc/<pid>/cmdline durante o reset em VM de teste.`
- **Instruções:**
  1. Em VM local, executar o reset e inspecionar argv e a saída.
  2. Comparar com a invariante do cabeçalho (linha 28).
- **Resultado observado:** Determinístico no fonte: DSN em argv (linhas 159,172-173) e em diagnóstico (180-190), contra a regra declarada na linha 28.

**Correção mínima.** Usar PGPASSWORD/PGPASSFILE (0600) ou libpq service file, remover eco da DSN e adicionar teste/grep de regressão proibindo DSN em argv/log no CI de scripts.
- **Teste de regressão sugerido:** reproduzir as instruções acima como fixture (sem rede/dados reais) afirmando o resultado observado após a correção; registrar como caso no pacote de testes do módulo afetado (`reset-password.sh`).

### 41. [BAIXA] Binds 0.0.0.0 nos scripts/compose fora do serviço principal expõem portas além do desenho

- **Fingerprint:** `H5`
- **Severidade:** verossimilhança medium (Scripts auxiliares são usados justamente em máquinas de desenvolvimento acessíveis pela rede local.) · impacto medium (Amplia a superfície alcançável da API além do desenho do compose principal; autenticação JWT permanece como barreira.) → **BAIXA**
- **Confiança:** high — Valores de bind estão literais nos vários arquivos; o escopo foi delimitado pelo contraste com o compose principal.

**Descrição.** Scripts e compose auxiliares (bench/dev) e o default do binário ligam 0.0.0.0, expondo a API/ferramentas à rede local/internet quando executados fora do docker-compose principal (que já limita o bind). O fingerprint original citava binds fora do compose K5; no fonte, install.sh/dev.sh/bench e o default de main confirmam interfaces não-loopback por padrão em contextos auxiliares.

**Causa-raiz.** Defaults de bind em scripts auxiliares e no binário privilegiam alcance de rede em vez de loopback, sem aviso proporcional no fluxo de instalação.

**Comportamento esperado.** Superfícies auxiliares devem ligar loopback por padrão; exposição externa somente por opt-in explícito com aviso (a API já é protegida por JWT, mas a superfície de ataque de rede aumenta).

**Trilha (trace).**

| # | Etapa | Arquivo:linha | Escopo | Descrição |
|---|---|---|---|---|
| 1 | entrypoint | `cmd/artex/main.go:55` | server listen default | Default de escuta do binário. |
| 2 | propagation | `install.sh:82` | install bind | Instalação referencia bind público no fluxo auxiliar. |
| 3 | propagation | `dev.sh:14` | dev bind | Script dev liga fora de loopback. |
| 4 | sink | `docker-compose.bench.yml:24` | bench ports | Compose auxiliar publica portas em todas as interfaces. |

**Evidência.**

- `Dockerfile:62` — EXPOSE do serviço na imagem.
- `docker-compose.yml:38` — Compose principal limita o bind (contraste que delimita o escopo aos auxiliares).

**Condições.**

- [system_configuration] Operador usa scripts auxiliares (dev/bench) ou binário com defaults, fora do compose principal.
- [network_routing] Host alcançável pela rede; firewall não restringe as portas publicadas.

**Execução (reprodução delimitada).**

- **Perspectiva do atacante:** Atacante na mesma rede que atinge a porta exposta pelos auxiliares e explora a superfície da API (o JWT ainda é exigido, logo o ganho é alcance/exposição, não acesso direto).
- **Payloads:**
  - `Varredura local de portas do host de teste executando dev.sh/bench.`
- **Instruções:**
  1. Em host de teste, subir o fluxo auxiliar e enumerar interfaces escutando.
  2. Confirmar binds não-loopback nos arquivos citados.
- **Resultado observado:** Determinístico no fonte: defaults 0.0.0.0 em main.go:57, install.sh:81, dev.sh:14 e docker-compose.bench.yml:24; o compose principal (linha 38) é o contraste que limita o achado aos fluxos auxiliares.

**Correção mínima.** Trocar defaults auxiliares para 127.0.0.1, exigindo opt-in explícito (flag/variável) para bind externo, com aviso no log de startup.
- **Teste de regressão sugerido:** reproduzir as instruções acima como fixture (sem rede/dados reais) afirmando o resultado observado após a correção; registrar como caso no pacote de testes do módulo afetado (`docker-compose.bench.yml`).

### 42. [BAIXA] Boot restaura breaker de endpoint antigo mesmo após mudança de endpoint/perfil

- **Fingerprint:** `boot-restore-breaker-after-endpoint-change`
- **Severidade:** verossimilhança low (Exige mudança de endpoint entre boots com breaker persistido.) · impacto medium (Indisponibilidade indevida do novo destino ou confiança herdada indevidamente; recuperável por reset manual.) → **BAIXA**
- **Confiança:** high — Chave por profile_id e ausência de conferência de destino estão no fonte de persistência/restore.

**Descrição.** A saúde/breaker é persistida e restaurada no boot por identidade de perfil, sem vínculo com o endpoint efetivo atual. Se o operador troca base_url/provedor do perfil enquanto o breaker estava aberto, o boot seguinte ressuscita o estado aberto (ou fechado indevidamente) para um destino materialmente diferente.

**Causa-raiz.** Chave de identidade do breaker é apenas profile_id, sem hash de endpoint/configuração relevante; restauração não invalida em mudança de destino.

**Comportamento esperado.** Estado de breaker restaurado deve ser invalidado quando endpoint/configuração do destino muda, ou chaveado também pelo destino efetivo.

**Trilha (trace).**

| # | Etapa | Arquivo:linha | Escopo | Descrição |
|---|---|---|---|---|
| 1 | entrypoint | `server/llmpool.go:45` | pool boot restore | Inicialização restaura saúde do pool. |
| 2 | propagation | `server/llmpool.go:50` | pool boot restore | Registros persistidos são reaplicados por perfil. |
| 3 | propagation | `db/llmhealth.go:10` | health persistence | Saúde é persistida por profile_id. |
| 4 | propagation | `db/llmhealth.go:24` | health load | Carga não confere destino atual. |
| 5 | sink | `llmpool/health.go:97` | breaker state | Breaker nasce com estado do destino antigo. |

**Evidência.**

- `db/llmhealth.go:45` — Persistência de saúde por perfil.
- `llmpool/pool.go:172` — Breaker governa chamadas do pool.

**Condições.**

- [data_state] Breaker persistido aberto/fechado para o perfil.
- [system_configuration] Operador alterou endpoint/provedor do mesmo perfil entre desligamentos.
- [timing_dependency] Restore ocorre no boot seguinte à mudança.

**Execução (reprodução delimitada).**

- **Perspectiva do atacante:** Não há atacante externo necessário: a troca legítima de endpoint é punida por estado herdado do destino anterior (negação indevida ou confiança indevida).
- **Payloads:**
  - `Perfil fixture com breaker aberto persistido e base_url trocada para dummy saudável entre boots.`
- **Instruções:**
  1. Persistir breaker aberto em fixture local e trocar o endpoint do perfil.
  2. Reiniciar o pool fixture e observar o estado inicial do breaker para o novo destino.
- **Resultado observado:** Determinístico no fonte (escopo boot): restauração por profile_id (server/llmpool.go:45,50; db/llmhealth.go:10,24,45) sem conferência de endpoint, alimentando llmpool/health.go:97.

**Correção mínima.** Incluir hash do destino efetivo (base_url/provedor) na chave persistida ou invalidar o estado restaurado quando o destino difere do gravado.
- **Teste de regressão sugerido:** reproduzir as instruções acima como fixture (sem rede/dados reais) afirmando o resultado observado após a correção; registrar como caso no pacote de testes do módulo afetado (`llmpool/health.go`).

### 43. [BAIXA] Nome de banco dinâmico em CREATE DATABASE sem escape de interrogação dupla

- **Fingerprint:** `db-create-database-dbname-quote-injection`
- **Severidade:** verossimilhança low (Exige controle da configuração do processo e nome malformado; entrada remota não alcança o sink.) · impacto medium (Erro de bootstrap ou, com payload cuidadosamente formado, comandos DDL extras com privilégio de bootstrap.) → **BAIXA**
- **Confiança:** high — Concatenação sem quoting e Exec estão adjacentes no fonte; a origem é config, fato que limita mas não elimina o sink.

**Descrição.** A criação do banco de tenant/execução monta CREATE DATABASE "<dbname>" por concatenação textual, sem dobrar aspas duplas no identificador. O nome deriva de configuração (PGDATABASE ou sufixo de execução) controlada pelo operador/host, não de entrada remota do agente; ainda assim, um valor de configuração contendo aspas quebra a sintaxe ou injeta comandos SQL adicionais no DDL executado com privilégios do bootstrap.

**Causa-raiz.** Interpolação textual do nome do banco em DDL de identificador, sem quoting de identificador (strings.ReplaceAll(name, "\"", "\"\"") ou pgx.Identifier), no único ponto que não pode usar bind parameter.

**Comportamento esperado.** Nomes dinâmicos em DDL devem ser citados como identificadores com escape de aspas, ou validados por allowlist de caracteres seguros, antes da concatenação.

**Trilha (trace).**

| # | Etapa | Arquivo:linha | Escopo | Descrição |
|---|---|---|---|---|
| 1 | entrypoint | `config/config.go:138` | Load/config | Nome do banco vem da configuração do processo PGDATABASE. |
| 2 | propagation | `db/db.go:108` | Open/connect | Bootstrap conecta ao banco administrativo e chama ensureDatabase. |
| 3 | propagation | `db/db.go:120` | ensureDatabase | dbname é derivado e passado à montagem do CREATE. |
| 4 | sink | `db/db.go:126` | ensureDatabase | CREATE DATABASE "<dbname>" é executado por Exec textual, sem escape do identificador. |

**Evidência.**

- `config/config.go:167` — PGDATABASE é lido sem sanitização de aspas.
- `db/db.go:124` — A montagem textual do comando CREATE DATABASE não aplica quoting.
- `db/db.go:127` — Executa o SQL montado com a conexão de bootstrap.

**Condições.**

- [system_configuration] PGDATABASE (ou sufixo derivado) contém caractere aspas dupla.
- [data_state] Conexão de bootstrap tem privilégio de CREATE DATABASE no servidor.

**Execução (reprodução delimitada).**

- **Perspectiva do atacante:** Quem controla a configuração do host/processo (operador ou template de implantação) em relação ao servidor PostgreSQL; não há entrada remota do agente neste elo.
- **Payloads:**
  - `PGDATABASE=demo"; DROP DATABASE demo2; -- em fixture local (sintaxe demonstrada apenas no fonte).`
- **Instruções:**
  1. Em Postgres fixture descartável, montar o CREATE com nome contendo aspas e observar erro de sintaxe ou comando extra.
  2. Confirmar ausência de quoting por leitura do fonte.
- **Resultado observado:** Determinístico no fonte: db/db.go:126 concatena o nome entre aspas sem escape e executa; nenhum helper de quoting/validação foi localizado nesse caminho.

**Correção mínima.** Citar o identificador com escape de aspas duplas (dobrar ") ou validar com allowlist [A-Za-z0-9_] antes de montar o DDL; preferir helper de identificador do driver quando disponível.
- **Teste de regressão sugerido:** reproduzir as instruções acima como fixture (sem rede/dados reais) afirmando o resultado observado após a correção; registrar como caso no pacote de testes do módulo afetado (`db/db.go`).

### 44. [BAIXA] marshalStringArray não escapa barra invertida no literal de array PostgreSQL

- **Fingerprint:** `db-marshalstringarray-backslash-array-literal`
- **Severidade:** verossimilhança medium (Qualquer valor com backslash exercita o caminho; explorar dessincronia específica exige moldar o valor.) · impacto medium (Corrupção de escopo/etiquetas persistidos e divergência entre validação e estado do banco; sem evidência de execução SQL arbitrária além do literal.) → **BAIXA**
- **Confiança:** medium — Falta de escape é fato do fonte; o resultado de parsing do Postgres para cada sequência não foi executado nesta verificação source-only.

**Descrição.** Valores de texto (domínios, tags, escopo) são montados como literal de array PostgreSQL escapando apenas aspas duplas e vírgulas, sem escapar barra invertida. Um valor contendo backslash antes de espaços/aspas pode alterar o parsing do literal (escape de string do Postgres), gerando valores diferentes dos pretendidos ou erro de formato de array, com potencial de dessincronia entre o que o agente valida e o que o banco persiste.

**Causa-raiz.** Serialização manual de array sem tratar backslash como caractere de escape do literal; aspas são dobradas, barras não.

**Comportamento esperado.** Arrays devem ser serializados pelo driver (bind de []string) ou com escape completo: backslash dobrado antes de aspas, na ordem correta.

**Trilha (trace).**

| # | Etapa | Arquivo:linha | Escopo | Descrição |
|---|---|---|---|---|
| 1 | entrypoint | `agent/tools_insert.go:205` | insert assets tool | Entrada do agente (domínio/tag) entra no caminho de inserção. |
| 2 | propagation | `db/assets.go:216` | marshalStringArray | Valor é escapado apenas para aspas/vírgula e montado no literal {"..."}. |
| 3 | propagation | `db/assets.go:209` | AssetStore insert | Literal montado é persistido como array. |
| 4 | sink | `db/assets.go:749` | query com array literal | Postgres faz parsing do literal; backslash não escapado altera o valor resultante. |

**Evidência.**

- `db/assets.go:216` — marshalStringArray escapa aspas e separa por vírgula, sem dobrar backslash.
- `db/assets.go:222` — Arrays de domínios/tags usam o mesmo helper.
- `db/assets.go:363` — Escopo também persiste via literal manual.
- `db/assets.go:526` — Outras escritas reutilizam o helper.

**Condições.**

- [data_state] Valor de entrada contém barra invertida seguida de caractere especial de literal.
- [system_configuration] standard_conforming_strings do servidor não neutraliza o caso (comportamento de parsing de array).

**Execução (reprodução delimitada).**

- **Perspectiva do atacante:** Agente/conteúdo de alvo que fornece domínio/tag com backslash para dessincronizar o valor persistido em relação ao validado.
- **Payloads:**
  - `domínio fixture: exemplo\\" ,decoy (backslash inofensivo apenas para parsing)`
- **Instruções:**
  1. Em fixture local/postgres de teste, persistir valor com backslash via helper e reler o array.
  2. Comparar valor relido com o valor que a validação do agente aprovou.
- **Resultado observado:** Determinístico no fonte quanto à ausência de escape: db/assets.go:216-222 não trata backslash; o efeito exato de parsing depende da semântica do Postgres para literais de array, fonte da confiança média.

**Correção mínima.** Substituir o literal manual por bind de []string do driver; se o literal for inevitável, escapar backslash primeiro (\→\\) e depois aspas, com teste cobrindo backslash+aspas/espaços.
- **Teste de regressão sugerido:** reproduzir as instruções acima como fixture (sem rede/dados reais) afirmando o resultado observado após a correção; registrar como caso no pacote de testes do módulo afetado (`db/assets.go`).

### 45. [BAIXA] UI/API Go sem headers globais anti-framing/sniffing

- **Fingerprint:** `go-ui-sem-headers-seguranca-clickjacking`
- **Severidade:** verossimilhança low (Exige visita do operador a site atacante e clique preciso em ação emoldurada; implantação padrão loopback reduz exposição remota.) · impacto medium (UI redress sobre UI same-origin autenticada pode disparar ação administrativa que o operador não pretendeu (ex.: pausar/deletar tarefa ou aplicar update), conforme telas emolduradas.) → **BAIXA**
- **Confiança:** high — Ausência é verificável por leitura de todas as camadas de resposta e busca textual sem matches nas superfícies Go/Next, incluindo exemplo de proxy documentado.

**Descrição.** Site terceiro pode emoldurar a UI pública servida pelo binário Go embutido porque nenhuma camada (webuiHandler, cors, writeJSON, next.config nem exemplo nginx do README) define X-Frame-Options, CSP frame-ancestors ou X-Content-Type-Options globalmente; o único nosniff é pontual em download de tráfego. Operador autenticado no mesmo navegador pode ser induzido a clicar em ações reais emolduradas (clickjacking/UI redress).

**Causa-raiz.** Handler() monta root mux sem middleware de security headers; webuiHandler serve arquivos com ServeFileFS sem setar headers; cors() só trata ACAO/methods/headers; writeJSON só seta Content-Type. Busca em server/ e web/src não encontra X-Frame-Options, frame-ancestors ou CSP.

**Comportamento esperado.** Respostas HTML/UI devem negar framing por terceiros (X-Frame-Options DENY/SAMEORIGIN e/ou CSP frame-ancestors 'none'/'self') e toda resposta deve ter X-Content-Type-Options: nosniff.

**Trilha (trace).**

| # | Etapa | Arquivo:linha | Escopo | Descrição |
|---|---|---|---|---|
| 1 | entrypoint | `server/server.go:950` | Handler | UI pública embutida montada em root.Handle("/", s.webuiHandler()) sem wrapper de security headers. |
| 2 | propagation | `server/webui_embed.go:24` | webuiHandler | Handler serve index/arquivos estáticos diretamente, sem definir headers de framing/sniffing/CSP. |
| 3 | sink | `server/webui_embed.go:43` | webuiHandler | http.ServeFileFS entrega o HTML com apenas os headers padrão do ServeFile, emoldurável por qualquer origem. |

**Evidência.**

- `server/server.go:3936` — Middleware cors seta apenas Access-Control-*; nenhum header de segurança global.
- `server/server.go:3955` — writeJSON seta somente Content-Type: application/json, sem nosniff.
- `server/finding_traffic.go:343` — Único X-Content-Type-Options nosniff pontual, em handler específico de tráfego, não global.
- `web/next.config.mjs:11` — Configuração Next/export não define headers() com CSP/X-Frame-Options.
- `README.md:236` — Exemplo nginx de implantação faz proxy_pass sem add_header de segurança.

**Condições.**

- [user_interaction] Operador autenticado visita página do atacante que emoldura a UI e clica na ação emoldurada induzida.
- [system_configuration] Implantação serve a UI pelo binário Go embed (ou dev) documentado, sem proxy externo adicionando os headers ausentes no fonte.
- [authentication_level] Sessão válida do operador presente no navegador (token em localStorage lido pela própria UI emoldurada same-origin).
- [environmental_dependency] Navegador permite framing na ausência de X-Frame-Options/CSP frame-ancestors, comportamento padrão sem os headers.

**Execução (reprodução delimitada).**

- **Perspectiva do atacante:** Operador de site terceiro de menor confiança emoldurando a UI administrativa do operador vítima para UI redress.
- **Payloads:**
  - `GET / HTTP/1.1 (UI embutida local dummy) em fixture de teste, inspecionando headers da resposta`
  - `Página dummy local: <iframe src="http://127.0.0.1:8787/login"></iframe>`
- **Instruções:**
  1. Subir instância dummy local com UI embutida e inspecionar headers de GET / e de GET /api/stats autenticado.
  2. Servir página dummy local com iframe para a UI e verificar que o documento é emoldurado sem bloqueio por header.
- **Resultado observado:** Determinístico no fonte sem execução: webuiHandler/cors/writeJSON/next.config nunca emitem X-Frame-Options, CSP frame-ancestors ou nosniff global (busca sem matches, exceto finding_traffic.go:343 pontual); logo nenhuma dessas proteções nega framing/sniffing por padrão.

**Correção mínima.** Aplicar middleware global de security headers sobre UI e API: X-Frame-Options: DENY (ou SAMEORIGIN se framing próprio for necessário), Content-Security-Policy: frame-ancestors 'none', X-Content-Type-Options: nosniff em todas as respostas; validar assets do export estático.

Arquivo: `server/server.go`

```go
func securityHeaders(next http.Handler) http.Handler {
    return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
        h := w.Header()
        h.Set("X-Frame-Options", "DENY")
        h.Set("Content-Security-Policy", "frame-ancestors 'none'")
        h.Set("X-Content-Type-Options", "nosniff")
        next.ServeHTTP(w, r)
    })
}
// em Handler(): return securityHeaders(root)
```

- **Teste de regressão sugerido:** reproduzir as instruções acima como fixture (sem rede/dados reais) afirmando o resultado observado após a correção; registrar como caso no pacote de testes do módulo afetado (`server/webui_embed.go`).

### 46. [BAIXA] Pass-through por nome desconhecido permite confusão de identidade MCP

- **Fingerprint:** `h-platform-toolresolve-unknown-name-passthrough-mcp-identity-confusion`
- **Severidade:** verossimilhança low (Requer dois servidores habilitados ao mesmo agente com nomes colidíveis por '__' e um deles gated — configuração específica, não o padrão.) · impacto medium (Tool MCP gated pode ficar desbloqueada pelo nome do global ou a chamada intended a um servidor executar no outro; tools MCP executam ações no host/remoto do servidor, contornando o gate de skill.) → **BAIXA**
- **Confiança:** medium — Concatenação, indexação por nome, unlock por nome e pass-through são fatos do repositório em todos os ramos; a escolha de dispatch entre duplicados ocorre no SDK norma externo, por isso a confiança é média e não alta.

**Descrição.** ToolResolve identifica tools apenas pela string t.Name(): sem linha correspondente, anexa a tool intocada sem conferir enabled/binding nem proveniência (servidor). Nomes MCP são concatenados sem escape (mcphttp: 'mcp__'+server+'__'+name), e o ToolAugment indexa/desbloqueia por essa string (serverTools por nome de servidor, UnlockSet por nomes completos). Assim, dois servidores distintos com nomes únicos no DB mas colidíveis por '__' — ex.: servidor 'a'/tool 'b__c' e servidor 'a__b'/tool 'c' — produzem o mesmo nome completo 'mcp__a__b__c': um global desbloqueado e outro gated/locked coexistem na lista do mesmo agente, e o unlock por nome do global cobre o nome do gated. Identidade (servidor,tool) nunca é conferida em nenhum ramo.

**Causa-raiz.** Identidade de tool é só o nome flat concatenado sem escape/length-prefix, usado como chave em ToolResolve (byKey[t.Name()]), serverTools e UnlockSet; nome desconhecido passa intocado sem qualquer verificação de proveniência.

**Comportamento esperado.** Identidade MCP deveria ser o par (servidor,tool) sem ambiguidade: encoding injetivo ou rejeição de duplicidades, e ToolResolve deveria distinguir proveniência em vez de aceitar qualquer nome sem linha.

**Trilha (trace).**

| # | Etapa | Arquivo:linha | Escopo | Descrição |
|---|---|---|---|---|
| 1 | entrypoint | `server/assembly.go:86` | ToolAugment/connectMCP | Servidores habilitados diretos-visíveis ou skill-gated são conectados na montagem; tools/list de cada um entra em extra. |
| 2 | propagation | `mcphttp/client.go:35` | ToolName | Nome completo = 'mcp__'+server+'__'+name, sem escape — 'a'+'b__c' e 'a__b'+'c' colidem na mesma string. |
| 3 | propagation | `server/assembly.go:100` | ToolAugment | serverTools[m.Name] e globalSet/allNames são indexados só pelas strings de nome; gated entra em extra/allNames mas fora de globalNames (linhas 99-106). |
| 4 | propagation | `server/assembly.go:112` | ToolAugment | UnlockSet inicial é construído com globalNames... — o nome colidido do servidor global entra desbloqueado; unlockSkill (linha 120) também adiciona só strings. |
| 5 | propagation | `server/assembly.go:260` | ToolResolve | Branch !known anexa a tool intocada: nenhuma conferência de enabled/agents, servidor de origem ou duplicidade de nome. |
| 6 | sink | `mcphttp/client.go:300` | wrap.Run (tools/call) | Chamada despacha por nome de tool ao servidor cuja closure capturou rt — com o mesmo nome presente nas listas global e gated, a identidade efetiva é ambígua. |

**Evidência.**

- `server/assembly.go:259` — row,known:=byKey[t.Name()]; if !known { out=append(out,t); continue } — pass-through sem proveniência em todos os ramos seguintes (nenhum filtro posterior por identidade).
- `mcphttp/client.go:289` — full:=ToolName(c.server, rt.Name) com rt.Name vindo do servidor remoto (tools/list) — nome arbitrário com '__' alcança a concatenação.
- `db/schema.sql:857` — name UNIQUE impede mesmo nome, mas não nomes distintos colidíveis ('a' vs 'a__b' são ambos válidos e únicos).
- `agent/assembly.go:57` — Comentário declara MCP/skill/host sem linha 'pass through untouched' — o comportamento é estrutural, não um erro de um ramo.

**Condições.**

- [data_state] Dois servidores MCP habilitados conectados ao mesmo agente produzem o mesmo nome completo, um direto-visível não-gated (global) e outro skill-gated (locked) — ex. 'a'/'b__c' global e 'a__b'/'c' gated.
- [third_party_dependency] Um servidor MCP reporta nome de tool contendo '__' (http/sse: nome remoto arbitrário em mcphttp/client.go:289; stdio: nome via SDK, mesmo esquema mcp__server__tool).
- [system_configuration] ToolResolve ligado (wireTools) e ambos os servidores alcançáveis via visibilidade direta ou gating por skill visível do agente.

**Execução (reprodução delimitada).**

- **Perspectiva do atacante:** Servidor MCP de menor confiança (pré-criado ou malicioso) conectado ao mesmo agente que um servidor global legítimo, explorando a colisão de nome para ficar desbloqueado/chamável pelo nome do global.
- **Payloads:**
  - `Fixture inofensiva: servidor dummy A com tool 'b__c' (global) e servidor dummy B com tool 'c' (gated), ambos gerando 'mcp__a__b__c' na lista montada.`
- **Instruções:**
  1. Montar tools de um agente com os dois servidores fixture conectados (um global, um gated).
  2. Observar duplicidade do nome completo na saída de ToolAugment/ToolResolve e sua presença no UnlockSet inicial.
- **Resultado observado:** Determinístico pelo fonte: a concatenação sem escape (mcphttp/client.go:35) gera o mesmo nome para (a,b__c) e (a__b,c); ambas as entradas são anexadas (server/assembly.go:99-100), o nome está em globalNames/UnlockSet pelo servidor global (linhas 102-112) e o branch !known do ToolResolve (linhas 259-264) não distingue servidor nem duplicidade.

**Correção mínima.** Tornar a identidade injetiva: codificar servidor+tool com escape ou length-prefix (mesmo esquema nos transportes http/sse do repo e stdio do SDK ao atualizar), rejeitar nomes completos duplicados na montagem (fail-closed: descartar o gated duplicado) e carregar proveniência (serverID) ao lado do nome em serverTools/UnlockSet e no ToolResolve.
- **Teste de regressão sugerido:** reproduzir as instruções acima como fixture (sem rede/dados reais) afirmando o resultado observado após a correção; registrar como caso no pacote de testes do módulo afetado (`mcphttp/client.go`).

### 47. [BAIXA] Sufixo público privado (ex.: github.io) aceito como domínio de empresa

- **Fingerprint:** `h-scope-company-scope-private-public-suffix-as-domain`
- **Severidade:** verossimilhança medium (Requer submeter deliberadamente um sufixo privado como escopo; payload de uma linha, sem interação adicional.) · impacto low (Impacto demonstrado é a regra espúria e a reivindicação do asset-raiz do sufixo; a extensão a subdomínios depende de RootDomain e não foi assumida além do fonte.) → **BAIXA**
- **Confiança:** medium — A fuga decorre da condição no fonte combinada ao contrato icann da biblioteca; a presença de github.io na seção privada da PSL é fato externo não executado aqui.

**Descrição.** ParseScopeLine pretende rejeitar bare TLD/sufixo público, mas a condição exige icann==true: um sufixo da seção privada da Public Suffix List (ex.: github.io) tem suf==d com icann=false e é aceito como regra kind=domain com Domain=github.io, contrariando a guardrail declarada na tool e no comentário. A regra passa a reivindicar o asset cujo root_domain é o próprio sufixo.

**Causa-raiz.** db/company_scope.go:268 usa `icann && suf == d` como condição de rejeição; sufixos não-ICANN (privados) nunca satisfazem o primeiro operando e escapam, sendo gravados como domínio registrável (linha 271).

**Comportamento esperado.** Bare TLDs e sufixos públicos não podem ser escopo de empresa (comentário db/company_scope.go:266 e descrição da tool agent/tools_insert.go:389: bare TLDs are rejected); a rejeição deveria valer para qualquer seção da PSL.

**Trilha (trace).**

| # | Etapa | Arquivo:linha | Escopo | Descrição |
|---|---|---|---|---|
| 1 | entrypoint | `agent/tools_insert.go:418` | (*ToolSet).addCompanyScope handler | Linha de escopo do agente/operador chega a AddScope/ParseScopeInput. |
| 2 | propagation | `db/company_scope.go:268` | ParseScopeLine | PublicSuffix(d) retorna o sufixo privado com icann=false; condição de rejeição falha e o parse aceita. |
| 3 | sink | `db/companies.go:522` | recomputeAttributionTx | Regra domain=github.io casa assets com a.root_domain = cs.domain na atribuição. |

**Evidência.**

- `db/company_scope.go:266` — Comentário: Reject bare TLDs / public suffixes, seguido da condição restrita a ICANN.
- `db/company_scope.go:268` — if suf, icann := publicsuffix.PublicSuffix(d); icann && suf == d — privado escapa por construção.
- `agent/tools_insert.go:389` — Guardrail prometida na descrição: bare TLDs and overly broad networks are rejected.

**Condições.**

- [third_party_dependency] A lista PSL de golang.org/x/net/publicsuffix contém github.io como sufixo público privado, retornado com icann=false.
- [authorization_role] Submissão via add_company_scope (planner/mainauto) ou formulário de operador autenticado; no caminho do agente, ModeBypass sem confirmação.
- [data_state] Existe asset com root_domain igual ao sufixo (ex.: root_domain github.io inserido) para ser reivindicado.

**Execução (reprodução delimitada).**

- **Perspectiva do atacante:** Agente LLM com add_company_scope ou operador induzido a colar uma linha de escopo com sufixo privado em base dummy.
- **Payloads:**
  - `add_company_scope company="Empresa Dummy" scope="github.io" reason="fixture"`
- **Instruções:**
  1. Submeter a linha github.io como escopo da empresa dummy e listar company_scope (reprodução local; não executada nesta verificação source-only).
- **Resultado observado:** Derivado do fonte e do contrato da PSL: suf=github.io e icann=false fazem a rejeição falhar; a regra é persistida como kind=domain/domain=github.io.

**Correção mínima.** Rejeitar sempre que PublicSuffix(d) == d, independentemente da seção (remover o operando icann), alinhando o código ao comentário e à guardrail anunciada.

Arquivo: `db/company_scope.go`

```go
if suf, _ := publicsuffix.PublicSuffix(d); suf == d {
	return r, fmt.Errorf("a bare TLD cannot be used as a scope: %s", raw)
}
```

- **Teste de regressão sugerido:** reproduzir as instruções acima como fixture (sem rede/dados reais) afirmando o resultado observado após a correção; registrar como caso no pacote de testes do módulo afetado (`db/companies.go`).

### 48. [BAIXA] Apply e rollback concorrem sem exclusão mútua sobre renames de binários

- **Fingerprint:** `h-update-apply-rollback-concurrent-swap-race`
- **Severidade:** verossimilhança low (Exige concorrência precisa no intervalo entre checagem, smoke test e renames, embora duplo clique/abas paralelas tornem a colisão plausível.) · impacto medium (Pode perder o backup mais novo ou um update staged e deixar o serviço em versão anterior/incerta após restart, exigindo recuperação manual do executável.) → **BAIXA**
- **Confiança:** medium — A ausência de lock comum e o nome .swap fixo são fatos diretos do fonte; o dano concreto depende do interleaving e das semânticas de rename do SO, por isso confiança média e severidade conservadora.

**Descrição.** O slot running do updateHub protege apply contra apply, mas updateRollback apenas observa snapshot() e não adquire o slot: há check-then-act entre a checagem e selfupdate.Rollback(). Dois rollbacks simultâneos, ou rollback concorrente a um apply recém-iniciado, executam renames sobre os mesmos caminhos fixos artex, artex.old, artex.new e artex.swap sem lock de processo ou de arquivo, podendo apagar a cópia .swap do outro, perder o staged e deixar versões trocadas/perdidas.

**Causa-raiz.** Ausência de exclusão mútua comum a apply, rollback manual e dos renames de swap: rollback não chama begin(), Rollback() usa nome temporário fixo Current.swap com Remove prévio, e não existe lockfile no diretório do executável.

**Comportamento esperado.** Stage, swap de Bootstrap, rollback automático e manual devem ser mutuamente exclusivos no mesmo diretório de executável, com aquisição atômica do slot/lock antes de qualquer limpeza ou rename e nomes temporários únicos por tentativa.

**Trilha (trace).**

| # | Etapa | Arquivo:linha | Escopo | Descrição |
|---|---|---|---|---|
| 1 | entrypoint | `server/update.go:323` | updateRollback | POST rollback entra sem adquirir o slot que apply adquire em updHub.begin. |
| 2 | propagation | `server/update.go:324` | updateRollback | Checagem snapshot() de running seguida de Rollback() é check-then-act não atômico: apply pode começar após a checagem. |
| 3 | propagation | `selfupdate/bootstrap.go:290` | Rollback | Remove(Current.swap) incondicional sobre caminho fixo compartilhado pode apagar a cópia que uma Rollback concorrente acabou de mover para .swap. |
| 4 | sink | `selfupdate/bootstrap.go:298` | Rollback | Rename final tmp->Old e os renames de Current/Old concluem sobre estado já alterado pela outra requisição, perdendo a versão mais nova ou o staged. |

**Evidência.**

- `server/update.go:145` — begin() é o único ponto que reivindica running=true, usado apenas por apply.
- `server/update.go:297` — Apply chama updHub.begin e recebe 409 se ocupado; rollback não tem chamada equivalente.
- `selfupdate/stage.go:115` — Stage renomeia o binário para p.New, caminho que cleanStaged de um rollback concorrente pode remover.
- `selfupdate/bootstrap.go:282` — Rollback chama cleanStaged antes do smoke test, removendo p.New/p.Sum mesmo se um apply acabou de iniciá-los.

**Condições.**

- [authentication_level] Mesmo portador de JWT válido emite requisições concorrentes de apply/rollback (ou abas/duplo clique do operador).
- [timing_dependency] Entre snapshot, smoke test, cleanStaged e a sequência de renames, a outra requisição adquire o slot ou executa seus renames.
- [system_configuration] Requisições atuam no mesmo processo e diretório de executável; não há lockfile cross-process nem serialização no supervisor.

**Execução (reprodução delimitada).**

- **Perspectiva do atacante:** Portador de JWT que dispara pedidos concorrentes deliberados, ou operador que aciona duas vezes em paralelo, contra uma instância local com binários fixture.
- **Payloads:**
  - `Dois POST /api/update/rollback simultâneos com Authorization: Bearer <JWT válido> e corpo vazio`
  - `POST /api/update/rollback seguido imediatamente de POST /api/update/apply com o mesmo Bearer`
- **Instruções:**
  1. Em cópia isolada com Current=v2, Old=v1 e New staged fixtures executáveis -h, dispare as duas requisições em paralelo a partir de cliente local.
  2. Registre respostas, arquivos restantes (Current, Old, New, .swap, marker) e qual binário o supervisor executaria no restart.
  3. Repita com barreira de sincronização no cliente para sobrepor smoke test e renames, sem tocar binários reais.
- **Resultado observado:** Resultado determinístico pelo fonte quanto à não-exclusão (source-only): rollback não adquire running e dois Rollback() executam Remove/Rename sobre .swap fixo; no interleaving em que um remove o .swap já populado pelo outro, a cópia da versão corrente é perdida e tmp->Old falha/perde-se o backup mais novo, além de cleanStaged poder apagar o staged de um apply concorrente.

**Correção mínima.** Fazer rollback adquirir o mesmo slot de update (begin/finish) antes de snapshot/Rollback e devolver 409 se ocupado, cobrindo também o intervalo até o restart. Adicionar lock de arquivo no diretório do executável compartilhado por Stage, swap e Rollback para instâncias separadas e usar arquivo temporário único por tentativa em vez de Current.swap fixo, com renames tolerantes a falha.
- **Teste de regressão sugerido:** reproduzir as instruções acima como fixture (sem rede/dados reais) afirmando o resultado observado após a correção; registrar como caso no pacote de testes do módulo afetado (`selfupdate/bootstrap.go`).

### 49. [BAIXA] Secrets de instalação são montados em heredoc JSON cru sem escape

- **Fingerprint:** `install-heredoc-json-cru-config`
- **Severidade:** verossimilhança low (Exige valor malformado no momento da instalação; o operador costuma gerar senhas já seguras.) · impacto medium (Configuração corrompida ou campos injetados na configuração inicial do serviço.) → **BAIXA**
- **Confiança:** medium — Interpolação crua é direta no fonte; o conjunto exato de campos injetáveis depende dos valores aceitos nos prompts.

**Descrição.** O install.sh gera a configuração inicial inserindo valores (senhas/segredos digitados ou gerados) em heredoc JSON por interpolação textual, sem escape de aspas/barras. Um segredo contendo aspas, barra ou quebra de linha corrompe o JSON ou injeta campos na configuração escrita, podendo alterar parâmetros de segurança da configuração.

**Causa-raiz.** Interpolação textual de valores em JSON sem escape na escrita da configuração (heredoc), de modo que aspas/barras/quebras de linha do próprio segredo alteram a gramática do documento.

**Comportamento esperado.** Segredos devem ser escritos com um encoder JSON real (jq/python) ou escape completo (aspas, barras, controles), validando o documento resultante antes de gravar.

**Trilha (trace).**

| # | Etapa | Arquivo:linha | Escopo | Descrição |
|---|---|---|---|---|
| 1 | entrypoint | `install.sh:14` | install config generation | Geração da configuração inicial a partir dos prompts. |
| 2 | propagation | `install.sh:94` | install env write | Valores são interpolados no heredoc JSON. |
| 3 | propagation | `install.sh:101` | JSON template | Template JSON recebe valores crus. |
| 4 | sink | `install.sh:95` | config write | Documento resultante é gravado como configuração. |

**Evidência.**

- `install.sh:101` — Interpolação crua de ${DB_PASS} no heredoc JSON de config.json, sem escape.
- `install.sh:106` — Fechamento do heredoc e gravação do config.json sem validação com parser.

**Condições.**

- [user_interaction] Operador executa ./install.sh interagindo com os prompts de segredo.
- [data_state] Segredo gerado/digitado contém aspas, barra invertida ou quebra de linha.

**Execução (reprodução delimitada).**

- **Perspectiva do atacante:** Quem influencia o valor de um segredo durante instalação interativa (prompt) ou template de implantação, injetando campos no JSON.
- **Payloads:**
  - `Senha fixture contendo aspas e quebra de linha para quebra do JSON em VM local.`
- **Instruções:**
  1. Em VM descartável, executar o bloco de geração com valor contendo aspas.
  2. Inspecionar o JSON gerado e o erro/efeito na configuração.
- **Resultado observado:** Determinístico no fonte: valores são interpolados crus no heredoc (install.sh:86-91,95-106), sem qualquer função de escape JSON no script.

**Correção mínima.** Gerar o JSON com ferramenta adequada (jq/python) a partir de variáveis, ou escapar aspas/barras/controles antes da interpolação, validando o resultado com parser antes de gravar.
- **Teste de regressão sugerido:** reproduzir as instruções acima como fixture (sem rede/dados reais) afirmando o resultado observado após a correção; registrar como caso no pacote de testes do módulo afetado (`install.sh`).

### 50. [BAIXA] Pending órfão pós-restart continua decidível: sem sweep de startup, Resolve aceita registro sem waiter

- **Fingerprint:** `intercept-pending-orfaos-pos-restart-ainda-decidiveis`
- **Severidade:** verossimilhança low (Exige restart/crash exatamente durante um ask pendente e posterior aprovação do item obsoleto pelo operador.) · impacto low (Integridade da fila de aprovações e da auditoria (allow registrado sem execução); nenhuma execução tardia da call foi encontrada no fonte.) → **BAIXA**
- **Confiança:** high — Sweep ausente confirmado por busca exaustiva no startup e contraste direto com InterruptSideRequests; caminho Decide→Resolve relido com linhas reais.

**Descrição.** Um ask cria intercept_pending e bloqueia em canal em memória. Se o processo reinicia, o canal e o waiter somem, mas não há sweep de startup para intercept_pending (diferente de InterruptSideRequests para side questions): a linha permanece 'pending', aparece na fila e Decide/ResolveIntercept a aceita normalmente, marcando allowed/awaiting_result. Não há replay/execução tardia da tool — o dano é de integridade da fila/auditoria: aprovação obsoleta é registrada como decisão vigente sobre uma chamada que já não tem executor.

**Causa-raiz.** Ausência de reconciliação lifecycle entre o estado em memória (pendingManager/channel) e o estado persistido: nenhum sweep marca pendings pré-restart como denied/interrupted, e ResolveIntercept valida apenas status='pending' no DB, sem verificar se ainda existe waiter vivo no processo.

**Comportamento esperado.** Pendings de um processo morto deveriam ser encerrados na inicialização (como side_question_requests viram 'interrupted'), e Decide deveria rejeitar registro sem waiter, preservando a semântica de que 'allowed' corresponde a uma chamada prestes a executar.

**Trilha (trace).**

| # | Etapa | Arquivo:linha | Escopo | Descrição |
|---|---|---|---|---|
| 1 | entrypoint | `intercept/intercept.go:584` | HandleAsk | Ask cria a linha persistente em intercept_pending e bloqueia esperando decisão. |
| 2 | propagation | `intercept/intercept.go:595` | HandleAsk | O waiter é um canal apenas em memória (pending.add); restart do processo o destrói sem tocar a linha no DB. |
| 3 | propagation | `server/intercept.go:370` | interceptDecide | Endpoint HTTP de decisão chama Interceptor.Decide para qualquer id ainda 'pending', inclusive órfão pós-restart. |
| 4 | sink | `db/intercept_detail.go:87` | ResolveIntercept | UPDATE ... WHERE id=$1 AND status='pending' liquida o órfão como allowed/denied, com execution_status awaiting_result para allow. |

**Evidência.**

- `server/server.go:155` — Startup chama initSideQuestions (que varre side requests), mas não há chamada equivalente de sweep para intercept_pending em toda a inicialização.
- `db/side_questions.go:285` — Baseline comparável: InterruptSideRequests marca requests 'running' como 'interrupted' no restart — padrão ausente para intercept_pending.
- `db/intercept.go:183` — ListPendingIntercepts retorna toda linha status='pending', incluindo órfãs pré-restart, sem distinguir waiter vivo.
- `intercept/intercept.go:100` — Pós-restart o map de canais está vazio: resolve é no-op silencioso e nenhuma execução/acordar de waiter ocorre.

**Condições.**

- [data_state] Existe intercept_pending com status='pending' criado por um processo anterior (ask sem timeout vigente ou antes do timeout).
- [timing_dependency] Restart/crash do processo enquanto HandleAsk estava bloqueado.
- [authentication_level] Operador com JWT válido (admin único) submete a decisão pelo endpoint autenticado.

**Execução (reprodução delimitada).**

- **Perspectiva do atacante:** Agente de menor confiança originou o pending; após o restart, o item obsoleto continua na fila acionável e uma aprovação do operador é registrada como decisão allow vigente, degradando a confiabilidade da auditoria/fila de aprovações.
- **Payloads:**
  - `POST /api/intercept/pending/{id}/decide {"decision":"allowed"} sobre linha dummy pré-restart (fixture inofensiva)`
- **Instruções:**
  1. Em ambiente dummy, criar ask pendente, reiniciar o processo sem decidir, listar pendings e decidir 'allowed' para o id órfão.
  2. Observar status/audit resultantes e confirmar ausência de waiter/execução.
- **Resultado observado:** Determinístico pelo fonte: a linha segue 'pending' após restart (nenhum sweep no startup), Decide→ResolveIntercept a liquida por status='pending' (db/intercept_detail.go:87) e pending.resolve não encontra canal (intercept.go:100); o registro vira allowed/awaiting_result sem que a tool seja executada ou retomada.

**Correção mínima.** Sweep de startup análogo a InterruptSideRequests: UPDATE intercept_pending SET status='denied'/interrupted WHERE status='pending' antes de restaurar tarefas; adicionalmente, Decide deve rejeitar ids sem waiter registrado no processo.
- **Teste de regressão sugerido:** reproduzir as instruções acima como fixture (sem rede/dados reais) afirmando o resultado observado após a correção; registrar como caso no pacote de testes do módulo afetado (`db/intercept_detail.go`).

### 51. [BAIXA] Retries em camadas sem orçamento total amplificam custo/latência

- **Fingerprint:** `layered-retry-no-total-budget-amplification`
- **Severidade:** verossimilhança medium (Falhas persistentes de provedor são comuns; a multiplicação é automática.) · impacto medium (Custo e latência amplificados silenciosamente; limitado pelos tetos de cada camada, daí severidade baixa consolidada.) → **BAIXA**
- **Confiança:** high — Camadas e contadores independentes estão todos no fonte; nenhum orçamento compartilhado foi localizado.

**Descrição.** Retry existe em camadas independentes (pool do provider, engine/task e retry configurado do LLM) sem orçamento total compartilhado de tentativas/tempo/custo por requisição lógica. Uma falha persistente multiplica chamadas pelos fatores de cada camada, amplificando custo e latência além do que qualquer configuração isolada sugere.

**Causa-raiz.** Cada camada retenta com seu próprio contador/política, sem propagação de um orçamento total (deadline/tentativas) pela cadeia.

**Comportamento esperado.** Um orçamento total por requisição lógica deve limitar soma de tentativas e tempo em todas as camadas, com backoff coerente.

**Trilha (trace).**

| # | Etapa | Arquivo:linha | Escopo | Descrição |
|---|---|---|---|---|
| 1 | entrypoint | `db/llmretry.go:50` | LLM retry config | Política de retry do LLM é configurada. |
| 2 | propagation | `db/llmretry.go:86` | retry execution | Camada de retry repete a chamada. |
| 3 | propagation | `server/task_llm.go:255` | task LLM call | Task também retenta em torno da chamada. |
| 4 | propagation | `agent/provider.go:286` | provider call | Provider executa a chamada efetiva. |
| 5 | sink | `server/engine.go:74` | engine execution | Engine pode repetir a etapa, multiplicando o total. |

**Evidência.**

- `server/task_llm.go:257` — Segundo ponto de retry na task.
- `server/task_llm.go:259` — Terceiro ponto/ramo de repetição.
- `llmpool/pool.go:139` — Pool também pode repetir via failover.
- `server/engine.go:1049` — Repetição adicional no engine.

**Condições.**

- [system_configuration] Retries habilitados em mais de uma camada com contadores independentes.
- [environmental_dependency] Provedor falha de forma persistente (5xx/timeout) durante a janela.

**Execução (reprodução delimitada).**

- **Perspectiva do atacante:** Provedor defeituoso ou alvo que induz falhas repetidas multiplica custo/latência do operador sem teto total.
- **Payloads:**
  - `Provedor dummy local retornando 503 persistentemente.`
- **Instruções:**
  1. Em fixture local, apontar provider dummy falho e disparar uma requisição lógica.
  2. Contar chamadas HTTP ao dummy e comparar com cada política isolada.
- **Resultado observado:** Determinístico no fonte quanto à multiplicação estrutural: contadores independentes em db/llmretry.go:50,86, server/task_llm.go:255-259, llmpool/pool.go:139 e server/engine.go:74,1049, sem orçamento total propagado nos elos citados.

**Correção mínima.** Propagar deadline e orçamento de tentativas pela cadeia (contexto com contador compartilhado), documentando o teto efetivo e expondo contagem na telemetria.
- **Teste de regressão sugerido:** reproduzir as instruções acima como fixture (sem rede/dados reais) afirmando o resultado observado após a correção; registrar como caso no pacote de testes do módulo afetado (`server/engine.go`).

### 52. [BAIXA] Breaker chaveado só por profile_id: editar endpoint/chave do perfil não reseta estado (runtime)

- **Fingerprint:** `llmpool-breaker-identidade-so-profile-id-edicao-nao-reseta`
- **Severidade:** verossimilhança low (Exige sequência específica editar-após-falha no mesmo perfil.) · impacto medium (Indisponibilidade/confiança indevidas até expiração ou reset manual.) → **BAIXA**
- **Confiança:** high — Ausência de reset nos handlers e chave só por ID estão no fonte; escopo runtime delimitado em relação ao fingerprint de boot.

**Descrição.** Em runtime, edições de perfil (endpoint/chave/modelo) não limpam o estado do breaker, cuja identidade é apenas o profile_id. Um provedor que falhava continua punido após o operador corrigir o destino do mesmo perfil — e vice-versa, estado saudável antigo pode mascarar destino novo falho — até expiração/reset manual.

**Causa-raiz.** Identidade do breaker não inclui nenhum componente da configuração efetiva do destino; nenhum caminho de edição de perfil invalida o estado.

**Comportamento esperado.** Mudança material de endpoint/chave/provedor do perfil deve invalidar (ou reavaliar) o estado do breaker daquele perfil.

**Trilha (trace).**

| # | Etapa | Arquivo:linha | Escopo | Descrição |
|---|---|---|---|---|
| 1 | entrypoint | `server/server_mgmt.go:1826` | profile update handler | Edição de perfil LLM pela API. |
| 2 | propagation | `server/server_mgmt.go:1834` | profile update handler | Atualização persiste nova configuração. |
| 3 | propagation | `server/server_mgmt.go:1899` | profile update handler | Nenhum reset de breaker no caminho de edição. |
| 4 | propagation | `db/config.go:180` | profile persistence | Perfil mantém o mesmo ID após edição. |
| 5 | sink | `llmpool/health.go:47` | breaker state keyed by profile | Estado permanece associado ao profile_id inalterado. |

**Evidência.**

- `server/server.go:640` — Handlers de perfil sob autenticação.
- `llmpool/health.go:47` — Construção/consulta do breaker por perfil.
- `llmpool/pool.go:172` — Breaker governa seleção do pool.

**Condições.**

- [data_state] Breaker com estado não-trivial para o profile_id.
- [system_configuration] Operador edita endpoint/chave mantendo o mesmo perfil.
- [timing_dependency] Uso imediato após a edição, antes de expiração natural.

**Execução (reprodução delimitada).**

- **Perspectiva do atacante:** Não há atacante externo: o dano é operacional — correção legítima do operador ignorada pelo estado herdado, ou confiança herdada por destino novo falho.
- **Payloads:**
  - `Perfil fixture com breaker aberto; edição do base_url para dummy saudável mantendo o profile_id.`
- **Instruções:**
  1. Em fixture local, abrir o breaker do perfil e editar seu endpoint.
  2. Observar se o pool fixture continua tratando o destino novo com o estado antigo.
- **Resultado observado:** Determinístico no fonte (escopo runtime): handlers de edição (server/server_mgmt.go:1826,1834,1899) persistem sem reset, e a identidade do breaker é só profile_id (llmpool/health.go:47; llmpool/pool.go:172).

**Correção mínima.** Invalidar o breaker do perfil em qualquer edição material (endpoint/chave/provedor/modelo) ou incluir hash da configuração efetiva na chave do estado.
- **Teste de regressão sugerido:** reproduzir as instruções acima como fixture (sem rede/dados reais) afirmando o resultado observado após a correção; registrar como caso no pacote de testes do módulo afetado (`llmpool/health.go`).

### 53. [BAIXA] PoC/evidência sem escape rompe cerca Markdown no relatório gerado

- **Fingerprint:** `markdown-fence-breakout-poc-evidence`
- **Severidade:** verossimilhança medium (Basta o conteúdo de alvo conter vetor de cerca comum em markdown.) · impacto medium (Injeção de Markdown no relatório do operador (phishing/estrutura falsa); sem execução direta de código por si.) → **BAIXA**
- **Confiança:** high — Ausência de dimensionamento/escape é visível nos pontos de interpolação.

**Descrição.** O relatório Markdown interpola evidência/PoC (conteúdo de alvo) entre cercas de código sem garantir que sequências de cerca no conteúdo não fechem o bloco. Um payload contendo a cerca encerra o bloco prematuramente e injeta Markdown arbitrário no restante do relatório renderizado.

**Causa-raiz.** Abertura de fence com comprimento fixo sem escolher comprimento maior que qualquer sequência do conteúdo nem escapar sua ocorrência.

**Comportamento esperado.** O fence deve ser dimensionado acima da maior sequência de crases do conteúdo (ou o conteúdo deve ser escapado), preservando o bloco como código literal.

**Trilha (trace).**

| # | Etapa | Arquivo:linha | Escopo | Descrição |
|---|---|---|---|---|
| 1 | entrypoint | `agent/tools.go:1230` | finding evidence input | Evidência de alvo entra no finding. |
| 2 | propagation | `report/findings.go:80` | findings report rendering | Evidência é montada no relatório. |
| 3 | propagation | `report/findings.go:112` | PoC rendering | PoC é interpolar entre cercas fixas. |
| 4 | sink | `report/report.go:87` | report assembly | Relatório final contém o Markdown injetado fora do bloco de código. |

**Evidência.**

- `server/server.go:2183` — Handler entrega o relatório ao operador.

**Condições.**

- [data_state] Campo de evidência/PoC contém a sequência de cerca usada pelo renderer.
- [user_interaction] Operador visualiza/baixa o relatório gerado.

**Execução (reprodução delimitada).**

- **Perspectiva do atacante:** Conteúdo de alvo que planta a cerca + Markdown no campo PoC, aparecendo como relatório legítimo do artex.
- **Payloads:**
  - `Evidência fixture: ``` # INJETADO texto fora do bloco`
- **Instruções:**
  1. Gerar relatório fixture com evidência contendo a cerca.
  2. Inspecionar o Markdown resultante e confirmar o fechamento prematuro do bloco.
- **Resultado observado:** Determinístico no fonte: evidência/PoC são interpolados entre cercas sem dimensionamento/escape (report/findings.go:80,112; report/report.go:87), permitindo o breakout por construção.

**Correção mínima.** Escolher fence de comprimento maior que a maior sequência de crases do conteúdo (mínimo 3) ou escapar crases iniciais de linha, com teste cobrindo conteúdo contendo cercas.
- **Teste de regressão sugerido:** reproduzir as instruções acima como fixture (sem rede/dados reais) afirmando o resultado observado após a correção; registrar como caso no pacote de testes do módulo afetado (`report/report.go`).

### 54. [BAIXA] Campos sem escape quebram a estrutura do relatório Markdown

- **Fingerprint:** `markdown-structure-injection-unescaped-fields`
- **Severidade:** verossimilhança medium (Conteúdo normal de alvo/popular já contém metacaracteres.) · impacto medium (Confusão estrutural e phishing dentro de documento confiável; sem execução de código por si.) → **BAIXA**
- **Confiança:** high — Interpolação direta sem escape nos elos citados.

**Descrição.** Título/descrição/status e demais campos textuais são interpolados no Markdown sem escape de caracteres estruturais (#, *, [, ], |, quebras). Conteúdo de alvo pode criar cabeçalhos, listas, links e tabelas falsas dentro do relatório, alterando sua estrutura percebida pelo operador.

**Causa-raiz.** Interpolação direta de campos livres em template Markdown sem função de escape por contexto.

**Comportamento esperado.** Campos devem ser escapados para o contexto Markdown (ou corpo tratado como texto com escape de metacaracteres), preservando a estrutura do template.

**Trilha (trace).**

| # | Etapa | Arquivo:linha | Escopo | Descrição |
|---|---|---|---|---|
| 1 | entrypoint | `agent/tools.go:1230` | finding fields input | Campos de finding derivam de conteúdo de alvo. |
| 2 | propagation | `report/report.go:51` | report template | Campos são interpolados na estrutura. |
| 3 | propagation | `report/findings.go:67` | findings rendering | Interpolação sem escape nos campos citados. |
| 4 | sink | `report/report.go:84` | report assembly | Estrutura final do documento é controlada pelo conteúdo. |

**Evidência.**

- `report/report.go:52` — Segundo ponto de interpolação estrutural.
- `report/findings.go:69` — Campo renderizado sem escape.
- `report/findings.go:73` — Continuação da renderização.

**Condições.**

- [data_state] Campo contém metacaracteres Markdown em posição estrutural.
- [user_interaction] Operador lê o relatório renderizado.

**Execução (reprodução delimitada).**

- **Perspectiva do atacante:** Conteúdo de alvo que molda títulos/descrições para forjar estrutura e links no relatório.
- **Payloads:**
  - `Título fixture: "# RELATÓRIO OFICIAL\n[clique](https://exemplo.invalid)"`
- **Instruções:**
  1. Gerar relatório fixture com metacaracteres nos campos.
  2. Inspecionar o Markdown e a renderização resultante.
- **Resultado observado:** Determinístico no fonte: interpolações sem escape em report/report.go:51-52,84 e report/findings.go:67-73.

**Correção mínima.** Escapar metacaracteres Markdown dos campos livres por contexto (título, tabela, parágrafo) removendo quebras estruturais onde aplicável, com testes de regressão.
- **Teste de regressão sugerido:** reproduzir as instruções acima como fixture (sem rede/dados reais) afirmando o resultado observado após a correção; registrar como caso no pacote de testes do módulo afetado (`report/report.go`).

### 55. [BAIXA] Proxy do ambiente contorna o dial guard de IP nas notificações

- **Fingerprint:** `notify-proxy-dial-guard-bypass`
- **Severidade:** verossimilhança low (Exige implantação com proxy no ambiente e destino na categoria que o guard direto bloquearia.) · impacto medium (Anula a política anti-SSRF nos clientes afetados quando proxy está presente.) → **BAIXA**
- **Confiança:** medium — A interação proxy×DialContext é fato da biblioteca Go e o desenho está no fonte; o resultado final depende da política do proxy da implantação.

**Descrição.** O transport de notificação clona http.DefaultTransport (notify/http.go:90-96), preservando o ProxyFromEnvironment do ambiente, e substitui apenas o DialContext pelo dialer com guard blockInternalDial. Com HTTP_PROXY/HTTPS_PROXY definidos no ambiente do processo, o guard passa a conferir o endereço do proxy — nunca o destino lógico do webhook — e nenhuma validação pré-CONNECT do host final foi localizada. A política anti-SSRF de destino deixa de valer para as notificações quando há proxy de ambiente, dependendo das regras do próprio proxy. (O provider LLM não é afetado: sem proxy configurado ele força Proxy=nil em agent/provider.go:415, sem herdar o ambiente.)

**Causa-raiz.** Guard implementado apenas como DialContext de conexão direta sobre um transport clonado que preserva os proxies do ambiente; via proxy, o DialContext enxerga o endereço do proxy e não o destino, sem validação prévia do host lógico antes do CONNECT.

**Comportamento esperado.** A política de destinos proibidos deve valer independentemente de proxy: validar o hostname/IP resolvido antes do CONNECT e/ou exigir que o proxy seja parte confiável explicitamente configurada, com a política aplicada no destino lógico.

**Trilha (trace).**

| # | Etapa | Arquivo:linha | Escopo | Descrição |
|---|---|---|---|---|
| 1 | entrypoint | `notify/http.go:90` | notifyTransport | Transport de notificação é construído clonando http.DefaultTransport. |
| 2 | propagation | `notify/http.go:95` | notifyTransport | O Clone preserva os proxies padrão (ambiente); apenas DialContext é trocado pelo dialer guardado (linha 96). |
| 3 | sink | `notify/webhook.go:140` | webhook send | POST do webhook sai via proxy do ambiente; o guard de IP nunca vê o destino lógico. |

**Evidência.**

- `notify/http.go:90` — notifyTransport clona o DefaultTransport preservando tuning e proxies; só DialContext é substituído (linha 96).
- `notify/http.go:46` — isBlockedDialIP define as categorias que o guard bloquearia em conexão direta.
- `agent/provider.go:415` — Contraste: provider LLM sem proxy configurado força Proxy=nil (não herda HTTP_PROXY) — o bypass é específico do transport de notificação.

**Condições.**

- [system_configuration] Variáveis HTTP_PROXY/HTTPS_PROXY definidas no ambiente do processo.
- [network_routing] Proxy aceita CONNECT para o destino proibido pela política direta.

**Execução (reprodução delimitada).**

- **Perspectiva do atacante:** Quem influencia o destino de um webhook em implantação com HTTP_PROXY/HTTPS_PROXY no ambiente; um proxy permissivo é o meio de contornar o guard.
- **Payloads:**
  - `HTTPS_PROXY=http://proxy-local:3128 com URL de webhook fixture cujo destino o guard direto bloquearia.`
- **Instruções:**
  1. Em fixture local, montar o transport de notificação com proxy dummy no ambiente e destino na categoria bloqueada no dial direto.
  2. Observar que o dial guard não vê o IP final e o CONNECT é emitido ao proxy.
- **Resultado observado:** Determinístico no fonte quanto ao desenho: o clone preserva o proxy do ambiente (notify/http.go:90-96) e o DialContext guardado recebe o endereço do proxy, não o destino; nenhuma validação pré-CONNECT do host lógico foi localizada no caminho de notificação. O provider LLM não compartilha o defeito (agent/provider.go:415).

**Correção mínima.** Aplicar a política de destinos sobre o host lógico do webhook antes de usar o proxy (validação pré-CONNECT com resolução conferida), ou não herdar proxies do ambiente no transport de notificação — usando apenas proxy explicitamente configurado para notificações e tratando-o como fronteira confiável explícita.
- **Teste de regressão sugerido:** reproduzir as instruções acima como fixture (sem rede/dados reais) afirmando o resultado observado após a correção; registrar como caso no pacote de testes do módulo afetado (`notify/webhook.go`).

### 56. [BAIXA] Webhook de notificação acessa rede RFC1918 (SSRF semi-cego) por configuração do operador

- **Fingerprint:** `notify-rfc1918-ssrf-semi-blind`
- **Severidade:** verossimilhança low (Exige configuração do próprio operador apontando para dentro; não há entrada remota do agente.) · impacto medium (Acesso semi-cego a serviços internos e possível leitura limitada de respostas.) → **BAIXA**
- **Confiança:** high — Política de IPs e caminho de envio estão no fonte; a severidade baixa reflete a origem operador, não incerteza do mecanismo.

**Descrição.** A validação de URL do webhook bloqueia loopback/link-local/metadados, mas permite endereços RFC1918. Uma URL configurada pelo operador apontando para serviço interno responde com corpo/erro observáveis de forma limitada (semi-blind). A origem é a configuração do próprio operador, não entrada do agente/alvo, o que limita a severidade; ainda assim, se um template/importação trouxer o destino, a fronteira de rede interna é alcançável.

**Causa-raiz.** Política de destino trata RFC1918 como permitido sem allowlist de hosts internos nem declaração explícita de que a rede privada é confiável para webhooks.

**Comportamento esperado.** Webhooks devem ter allowlist explícita de destinos (ou bloqueio de RFC1918 por padrão, liberando apenas por configuração deliberada de rede interna), com resposta mínima que não vaze conteúdo interno.

**Trilha (trace).**

| # | Etapa | Arquivo:linha | Escopo | Descrição |
|---|---|---|---|---|
| 1 | entrypoint | `server/notify_api.go:98` | notify config API | Configuração de webhook é recebida da UI/API do operador. |
| 2 | propagation | `server/notify_api.go:202` | notify config validation | Validação bloqueia loopback/link-local, mas não RFC1918. |
| 3 | propagation | `notify/webhook.go:140` | webhook send | POST é feito para a URL configurada, incluindo endereço privado. |
| 4 | sink | `server/notify_api.go:439` | notify test/send | Status/erro da resposta interna é devolvido ao chamador. |

**Evidência.**

- `notify/http.go:56` — Guard de IP cobre categorias não-privadas; RFC1918 não é rejeitado.
- `notify/http.go:160` — Dial controlado pelo guard mesmo para IPs privados permitidos.
- `notify/dingtalk.go:159` — Entrega usa o mesmo cliente HTTP.
- `server/notifier.go:334` — Notificações são disparadas com a configuração vigente.

**Condições.**

- [system_configuration] URL de webhook aponta para endereço RFC1918 alcançável.
- [data_state] Configuração importada/fornecida por terceiro ou erro do operador.

**Execução (reprodução delimitada).**

- **Perspectiva do atacante:** Fornecedor de template/configuração de webhook, ou operador enganado, apontando o destino para serviço interno da rede do artex.
- **Payloads:**
  - `URL fixture http://10.0.0.5:8080/hook em ambiente local isolado.`
- **Instruções:**
  1. Em rede local de teste, configurar webhook para serviço dummy RFC1918 e disparar teste.
  2. Observar que a requisição chega e o status/corpo limitado é devolvido.
- **Resultado observado:** Determinístico no fonte: a validação (server/notify_api.go:179; notify/http.go:56) não rejeita RFC1918 e o envio (notify/webhook.go:140) usa a URL configurada; a limitação é a origem ser configuração do operador.

**Correção mínima.** Bloquear RFC1918 por padrão em webhooks, liberando apenas hosts explicitamente allowlistados pelo operador com aviso de rede interna; não devolver corpo de resposta interna ao chamador.
- **Teste de regressão sugerido:** reproduzir as instruções acima como fixture (sem rede/dados reais) afirmando o resultado observado após a correção; registrar como caso no pacote de testes do módulo afetado (`server/notify_api.go`).

### 57. [BAIXA] Lista exclude do pool é ignorada para o perfil padrão

- **Fingerprint:** `pool-exclude-ignored-for-default-profile`
- **Severidade:** verossimilhança medium (Configurar exclude com padrão é cenário plausível de operador.) · impacto medium (Contexto continua indo ao provedor que o operador quis excluir; quebra de expectativa de isolamento.) → **BAIXA**
- **Confiança:** high — Assimetria entre ramos de seleção está no fonte citado.

**Descrição.** A configuração de exclusão de provedores do pool não é aplicada quando o perfil em uso é o padrão: o caminho do perfil default contorna o filtro de exclude e pode chamar provedor que o operador explicitamente excluiu do pool.

**Causa-raiz.** Ramo do perfil padrão retorna/usa o provedor sem aplicar a lista de exclusão aplicada aos demais perfis.

**Comportamento esperado.** Exclude deve valer para qualquer perfil efetivo, inclusive o padrão; se o padrão estiver excluído, o pool deve escolher outro elegível ou falhar fechado.

**Trilha (trace).**

| # | Etapa | Arquivo:linha | Escopo | Descrição |
|---|---|---|---|---|
| 1 | entrypoint | `db/config.go:38` | pool config | Exclude de provedores é persistido na configuração. |
| 2 | propagation | `db/config.go:143` | pool config load | Configuração do pool é carregada com o perfil padrão. |
| 3 | propagation | `server/llmpool.go:17` | pool selection | Seleção do provedor para a tarefa. |
| 4 | propagation | `server/llmpool.go:104` | pool selection default branch | Ramo do perfil padrão não aplica exclude. |
| 5 | sink | `llmpool/pool.go:134` | provider call | Chamada é feita ao provedor excluído. |

**Evidência.**

- `server/dto.go:603` — DTO expõe a configuração de exclude ao operador, reforçando a expectativa de aplicação.

**Condições.**

- [data_state] Perfil padrão consta na lista exclude do pool.
- [system_configuration] Pool habilitado e tarefa executada com o perfil padrão.

**Execução (reprodução delimitada).**

- **Perspectiva do atacante:** Não é atacante externo: o operador configura exclude esperando isolamento do provedor, mas o sistema continua usando-o silenciosamente (impacto de conformidade/confiança).
- **Payloads:**
  - `Configuração fixture: default=<provedor-a> e exclude=[<provedor-a>] com pool ligado.`
- **Instruções:**
  1. Montar pool fixture com padrão excluído.
  2. Disparar chamada e observar o provedor efetivamente usado.
- **Resultado observado:** Determinístico no fonte: o ramo do perfil padrão (server/llmpool.go:116) não aplica o exclude persistido (db/config.go:38,143), chegando à chamada da linha llmpool/pool.go:139.

**Correção mínima.** Aplicar o filtro exclude também ao perfil padrão na seleção; se todos forem excluídos, falhar fechado com erro acionável.
- **Teste de regressão sugerido:** reproduzir as instruções acima como fixture (sem rede/dados reais) afirmando o resultado observado após a correção; registrar como caso no pacote de testes do módulo afetado (`llmpool/pool.go`).

### 58. [BAIXA] Redact devolve a DSN bruta quando o parse falha, vazando segredo em erro/log

- **Fingerprint:** `redact-dsn-bruto-erro-parse`
- **Severidade:** verossimilhança low (Exige DSN malformada que falhe no parser ao mesmo tempo em que o erro é registrado.) · impacto high (Vaza credencial completa do banco em logs/erros.) → **BAIXA**
- **Confiança:** high — Ramo de erro literal no fonte, de uma linha.

**Descrição.** A função de redação mascara a senha apenas quando a DSN parseia com sucesso; no ramo de erro de parse, retorna a string original intacta (return dsn). Quem registra/imprime o erro recebe a DSN completa, incluindo senha, em log e possivelmente em resposta ao operador.

**Causa-raiz.** Fail-open na redação: exceção/erro de parse devolve o segredo em claro em vez de aplicar máscara conservadora independente de parse.

**Comportamento esperado.** Redação deve ser fail-closed: regex/substituição conservadora sobre a string bruta mesmo quando o parse estrutural falha, e nunca devolver o original.

**Trilha (trace).**

| # | Etapa | Arquivo:linha | Escopo | Descrição |
|---|---|---|---|---|
| 1 | entrypoint | `config/config.go:181` | RedactDSN | Função recebe a DSN para mascaramento antes de log/erro. |
| 2 | propagation | `config/config.go:183` | RedactDSN parse | Parse da DSN é tentado; em erro, o ramo devolve dsn sem alteração. |
| 3 | propagation | `db/db.go:154` | connect error path | Erro de conexão usa a forma redigida pretendida. |
| 4 | sink | `cmd/artex/main.go:109` | startup error log | Mensagem de erro é impressa com o valor devolvido pela redação. |

**Evidência.**

- `config/config.go:184` — return dsn no ramo de erro de parse.

**Condições.**

- [data_state] DSN configurada é malformada a ponto de falhar no parser (ex.: encoding/aspas incomuns).
- [environmental_dependency] O erro contendo a DSN é persistido em log acessível além do operador.

**Execução (reprodução delimitada).**

- **Perspectiva do atacante:** Leitor de logs/diagnósticos que obtém a DSN completa após um erro de parse/startup.
- **Payloads:**
  - `DSN fixture malformada com senha dummy conhecida, passada à função de redação.`
- **Instruções:**
  1. Chamar a redação com DSN malformada contendo senha dummy.
  2. Verificar se a saída preserva a senha em claro.
- **Resultado observado:** Determinístico no fonte: config/config.go:181-184 retorna a string original no erro de parse; nenhum fallback de máscara textual foi localizado.

**Correção mínima.** No erro de parse, aplicar máscara textual conservadora (remover valor de password= e segmento ...://user:pass@...) ou devolver placeholder fixo, nunca o original.
- **Teste de regressão sugerido:** reproduzir as instruções acima como fixture (sem rede/dados reais) afirmando o resultado observado após a correção; registrar como caso no pacote de testes do módulo afetado (`cmd/artex/main.go`).

### 59. [BAIXA] Change-password verifica senha atual com oracle distinto e sem nenhum throttle

- **Fingerprint:** `server/auth.go/change-password-old-password-oracle-no-throttle`
- **Severidade:** verossimilhança low (Requer token válido prévio e senha atual suficientemente adivinhável para guessing na velocidade do bcrypt.) · impacto high (Acerto permite trocar a senha, rotacionar a chave (revogando sessões legítimas) e receber novo token: persistência e exclusão do operador.) → **BAIXA**
- **Confiança:** medium — Ausência total de throttle e oracle distinto são certos no fonte; o sucesso prático depende da entropia da senha real, não observada, o que limita a confiança na explorabilidade.

**Descrição.** authChangePassword exige JWT válido e a senha atual, tratando token e senha como credenciais distintas. A comparação bcrypt retorna erro específico para senha atual incorreta e não há retryAfter/recordFailure em todo o handler, ao contrário do login. Um portador de token válido pode testar palpites da senha atual online sem backoff; ao acertar, troca a senha, rotaciona a chave e recebe novo token, convertendo um token roubado temporário em persistência com exclusão do operador.

**Causa-raiz.** A verificação de old_password em authChangePassword não compartilha o loginThrottler nem qualquer limite de tentativas: cada POST com token válido alcança bcrypt.CompareHashAndPassword e devolve oracle distinguível.

**Comportamento esperado.** Toda rota que verifica a senha atual deve compartilhar o mesmo limite de tentativas do login; posse do JWT sozinha não deve permitir guessing ilimitado da senha que protege a troca de credencial.

**Trilha (trace).**

| # | Etapa | Arquivo:linha | Escopo | Descrição |
|---|---|---|---|---|
| 1 | entrypoint | `server/auth.go:252` | authChangePassword | Handler revalida o JWT do chamador antes de aceitar old_password. |
| 2 | propagation | `server/auth.go:281` | authChangePassword | bcrypt.CompareHashAndPassword compara old_password; falha retorna 401 específico sem registro de throttle. |
| 3 | sink | `server/auth.go:290` | authChangePassword | Acerto grava nova senha via SetSetting e, em seguida, rotaciona a chave e emite novo token ao chamador. |

**Evidência.**

- `server/auth.go:248` — Escopo completo de authChangePassword não contém retryAfter/recordFailure; throttle só aparece no login.
- `server/auth.go:282` — Erro Current password is incorrect distingue palpite errado de sucesso.
- `server/auth.go:404` — Login aplica loginThrottle.retryAfter antes da comparação; change-password não tem equivalente.
- `server/server.go:665` — Rota POST /api/auth/change-password registrada e alcançável com token válido.

**Condições.**

- [authentication_level] Atacante já possui JWT válido (por exemplo, token roubado), mas não conhece a senha atual do ARTEX.
- [data_state] Senha atual real está entre palpites viáveis em guessing online na velocidade do bcrypt, apesar da penalidade de custo.

**Execução (reprodução delimitada).**

- **Perspectiva do atacante:** Portador de JWT válido que ainda não conhece a senha atual, principal distinto do conhecimento da senha exigido pelo próprio handler.
- **Payloads:**
  - `POST /api/auth/change-password Authorization: Bearer <token-fixture> {"old_password":"<palpite-fixture>","new_password":"<nova-senha-fixture>"}`
- **Instruções:**
  1. Em fixture local, autenticar com token fixture válido.
  2. Repetir POST /api/auth/change-password com palpites fixture errados de old_password e contar respostas 401 específicas.
  3. Comparar com o login, que impõe backoff após falhas; no change-password nenhuma espera é imposta pelo fonte.
- **Resultado observado:** Cada palpite alcança a comparação bcrypt e retorna oracle específico Current password is incorrect sem qualquer retryAfter/recordFailure no handler, permitindo tentativas repetidas ilimitadas de um portador de token válido.

**Correção mínima.** Aplicar o mesmo loginThrottler (por IP e, adicionalmente, por conta/token) antes de CompareHashAndPassword também em authChangePassword, registrando falhas e bloqueando com backoff após o orçamento gratuito; manter resposta uniforme para senha errada.
- **Teste de regressão sugerido:** reproduzir as instruções acima como fixture (sem rede/dados reais) afirmando o resultado observado após a correção; registrar como caso no pacote de testes do módulo afetado (`server/auth.go`).

### 60. [BAIXA] Logout apenas limpa o cliente; JWT copiado permanece válido até expirar ou rotacionar a chave

- **Fingerprint:** `server/auth.go/no-server-side-logout-revocation`
- **Severidade:** verossimilhança low (Exige que o atacante já tenha copiado um JWT válido antes do logout; o logout por si só não entrega o token.) · impacto high (Enquanto válido, o token copiado é admin total em todas as rotas /api por até 7 dias, apesar do encerramento da sessão.) → **BAIXA**
- **Confiança:** high — Ausência de rota de logout, ausência de denylist/jti em verifyJWT e efeito apenas local de clearToken são fatos diretos e completos do fonte.

**Descrição.** Não há rota de logout/revogação no servidor e verifyJWT é stateless (assinatura e validade temporal, sem jti/denylist). O Sign out só remove localStorage e cookie do navegador atual. Uma cópia do token obtida antes do logout continua aceita em todas as rotas /api até a expiração de 7 dias ou até a rotação de chave disparada por troca de senha.

**Causa-raiz.** Sessões JWT stateless sem revogação individual: signJWT emite apenas sub/exp/iat, verifyJWT confere somente assinatura e exp e não há endpoint de logout que invalide o token no servidor.

**Comportamento esperado.** Sign out deve encerrar a sessão também no servidor, de modo que o token da sessão encerrada não possa ser reutilizado por outro portador.

**Trilha (trace).**

| # | Etapa | Arquivo:linha | Escopo | Descrição |
|---|---|---|---|---|
| 1 | entrypoint | `web/src/app/(main)/_components/sidebar/account-switcher.tsx:35` | handleLogout | Sign out invoca apenas auth.clearToken() e redireciona para /login, sem chamar o servidor. |
| 2 | propagation | `server/auth.go:139` | verifyJWT | Validação limita-se a err == nil && t.Valid; sem denylist, jti ou estado de sessão. |
| 3 | sink | `server/auth.go:138` | requireAuth | Token copiado ainda válido é aceito e a requisição alcança o handler protegido. |

**Evidência.**

- `server/server.go:665` — Rotas /api/auth/* são apenas status, init, login e change-password; nenhuma rota de logout.
- `web/src/lib/auth.ts:28` — clearToken remove localStorage e expira o cookie local; nenhuma chamada ao servidor.
- `server/auth.go:25` — jwtTTL de 7 dias define a janela de validade de token copiado.
- `server/auth.go:296` — Única revogação existente é rotateJWTKey na troca de senha, não no logout.

**Condições.**

- [authentication_level] Atacante possui cópia de JWT válido emitido antes do sign out (por exemplo, token copiado do navegador).
- [timing_dependency] Reuso ocorre antes da expiração de 7 dias e sem troca de senha/rotação de chave nesse intervalo.

**Execução (reprodução delimitada).**

- **Perspectiva do atacante:** Portador de uma cópia prévia do JWT, distinto do navegador que clicou em Sign out.
- **Payloads:**
  - `GET /api/settings com Authorization: Bearer <token-fixture-copiado-antes-do-signout>`
- **Instruções:**
  1. Em fixture local descartável, fazer login e copiar o token emitido.
  2. Clicar em Sign out (clearToken) no navegador fixture.
  3. Reutilizar a cópia em uma rota protegida dummy e observar a aceitação.
- **Resultado observado:** Por construção stateless no fonte: clearToken só limpa o cliente atual, não há rota de logout e verifyJWT continua aceitando assinatura+exp; a cópia permanece válida até expirar ou até rotateJWTKey na troca de senha.

**Correção mínima.** Adicionar revogação de sessão no servidor: endpoint de logout autenticado que registra o jti (ou um epoch de sessão por usuário) em denylist até a expiração, verificado em verifyJWT; incluir jti e iat na emissão. Alternativa de curto prazo: reduzir o TTL e documentar que a troca de senha é o único meio de revogação total.
- **Teste de regressão sugerido:** reproduzir as instruções acima como fixture (sem rede/dados reais) afirmando o resultado observado após a correção; registrar como caso no pacote de testes do módulo afetado (`server/auth.go`).

### 61. [BAIXA] Sidequestions e juiz usam provider bare e contornam o circuit breaker do pool

- **Fingerprint:** `side-and-judge-bare-provider-bypass-breaker`
- **Severidade:** verossimilhança medium (Ocorre automaticamente sempre que o breaker abre e side/judge são usados.) · impacto medium (Perda da proteção fail-fast, custo/latência e pressão extra sobre provedor falho.) → **BAIXA**
- **Confiança:** high — Caminhos bare e referência ao breaker estão nos elos citados, sem consulta intermediária.

**Descrição.** Chamadas de sidequestion e do juiz de intercept usam um provider construído diretamente (bare), fora do pool com circuit breaker. Quando o provedor está em breaker aberto para o tráfego principal, essas chamadas continuam tentando o endpoint falho, sem a proteção de fail-fast do pool.

**Causa-raiz.** Construção de cliente fora do pool quebra a invariante de que toda chamada ao provedor passa pelo breaker compartilhado.

**Comportamento esperado.** Toda chamada ao mesmo provedor/pool deve passar pelo breaker compartilhado (ou por um breaker equivalente por destino), inclusive sidequestion e juiz.

**Trilha (trace).**

| # | Etapa | Arquivo:linha | Escopo | Descrição |
|---|---|---|---|---|
| 1 | entrypoint | `intercept/intercept.go:429` | judge call | Juiz de intercept executa chamada de modelo. |
| 2 | propagation | `server/intercept.go:45` | intercept judge wiring | Juiz é ligado a provider fora do pool. |
| 3 | propagation | `server/intercept.go:52` | intercept judge wiring | Segundo ponto de ligação bare. |
| 4 | propagation | `server/side_questions.go:198` | sidequestion provider | Sidequestion usa provider bare análogo. |
| 5 | sink | `llmpool/pool.go:172` | breaker reference | Breaker do pool não é consultado por esses caminhos. |

**Evidência.**

- `server/intercept.go:85` — Execução do juiz fora do pool.
- `sidequestion/service.go:14` — Serviço de sidequestion recebe provider direto.

**Condições.**

- [system_configuration] Pool com breaker configurado e provedor em estado aberto.
- [data_state] Sidequestion/juiz são invocados durante a janela do breaker.

**Execução (reprodução delimitada).**

- **Perspectiva do atacante:** Não requer atacante: o desenho permite que side/judge martilem endpoint já marcado falho, anulando a proteção operacional do breaker nesses caminhos.
- **Payloads:**
  - `Breaker aberto fixture para o provedor, seguido de sidequestion/juiz contra provedor dummy contador.`
- **Instruções:**
  1. Abrir o breaker do pool em fixture local.
  2. Invocar sidequestion e juiz e contar chamadas ao dummy.
- **Resultado observado:** Determinístico no fonte: juiz (server/intercept.go:45,52,85) e sidequestion (server/side_questions.go:198; sidequestion/service.go:11) usam provider bare, sem passar pelo breaker do pool (llmpool/pool.go:172).

**Correção mínima.** Injetar o pool/breaker compartilhado também em sidequestion e juiz, ou registrar estado de breaker por destino consultado antes de qualquer chamada bare.
- **Teste de regressão sugerido:** reproduzir as instruções acima como fixture (sem rede/dados reais) afirmando o resultado observado após a correção; registrar como caso no pacote de testes do módulo afetado (`llmpool/pool.go`).

### 62. [BAIXA] Resumo por sidequestion multiplica custo por requisição sem teto agregado

- **Fingerprint:** `sidequestion-summary-cost-amplification-bounded-per-request`
- **Severidade:** verossimilhança medium (Basta repetir a operação normal; nenhum bypass é necessário.) · impacto medium (Amplificação linear de custo do provedor; o teto por chamada limita o dano unitário, não o agregado.) → **BAIXA**
- **Confiança:** high — Teto por chamada e ausência de somatório estão nos arquivos de contexto/resumo.

**Descrição.** Cada sidequestion pode gerar uma chamada de resumo ao provedor; o custo é limitado por requisição individual (tamanho/contexto), mas não há orçamento agregado por conversa/usuário/intervalo no caminho auditado. Um cliente local pode repetir sidequestions para multiplicar custo de LLM linearmente, limitado apenas pela frequência que o endpoint aceita.

**Causa-raiz.** Ausência de orçamento agregado (soma de tokens/custo por conversa ou janela) ao redor de uma operação por-requisição paga; o teto existente é apenas por chamada.

**Comportamento esperado.** Operações pagas repetíveis devem ter orçamento agregado por sessão/janela, com recusa graciosa ao exceder, além do teto por chamada.

**Trilha (trace).**

| # | Etapa | Arquivo:linha | Escopo | Descrição |
|---|---|---|---|---|
| 1 | entrypoint | `server/side_questions.go:288` | sidequestion summary | Requisição de sidequestion dispara resumo pago. |
| 2 | propagation | `server/side_questions.go:382` | summary build | Contexto é montado por requisição. |
| 3 | propagation | `sidequestion/context.go:90` | context assembly | Contexto por chamada é limitado, sem soma acumulada. |
| 4 | sink | `sidequestion/context.go:111` | summary provider call | Complete() executa a chamada de resumo ao provedor por requisição; o teto é apenas por chamada. |

**Evidência.**

- `server/side_questions.go:412` — Execução do resumo por requisição.
- `sidequestion/context.go:111` — Limites são por montagem de contexto.
- `sidequestion/context.go:233` — Truncamento por chamada.
- `sidequestion/context.go:300` — Orçamento por contexto, não agregado.
- `sidequestion/context.go:340` — Mesmo padrão nos ramos seguintes.

**Condições.**

- [authentication_level] Sessão autenticada capaz de criar sidequestions repetidamente.
- [system_configuration] Provedor LLM configurado com custo por chamada; sem orçamento agregado configurado.

**Execução (reprodução delimitada).**

- **Perspectiva do atacante:** Usuário autenticado (ou sessão vazada) que repete sidequestions para inflar custo do provedor do operador.
- **Payloads:**
  - `N requisições fixture de sidequestion sobre a mesma conversa em ambiente local com provedor dummy contador.`
- **Instruções:**
  1. Em fixture local, repetir sidequestions N vezes e contar chamadas ao provedor dummy.
  2. Confirmar ausência de contador agregado/recusa por orçamento.
- **Resultado observado:** Determinístico no fonte: cada requisição monta contexto com teto próprio (sidequestion/context.go:90-340) e chama o provedor (server/side_questions.go:468), sem somatório por conversa/janela nos elos citados.

**Correção mínima.** Somar tokens/custo de resumos por conversa (e opcionalmente por usuário/janela), recusar com 429 gracioso ao exceder o orçamento e expor o consumo na UI.
- **Teste de regressão sugerido:** reproduzir as instruções acima como fixture (sem rede/dados reais) afirmando o resultado observado após a correção; registrar como caso no pacote de testes do módulo afetado (`sidequestion/context.go`).

## Rejeitados (30)

| Fingerprint | Título | Motivo |
|---|---|---|
| `H1` | install.sh executa script do get.docker.com sem SHA pinado, apenas exibindo o hash do próprio download | Duplicado de install-docker-script-remoto-sem-digest: mesmo fluxo ensure_docker (download de get.docker.com, hash autorreferente apenas exibido, sh após prompt) já confirmado naquele registro com trilha completa. |
| `H12` | Documentos de auditoria citados estão fora do repositório versionado por /docs/ no .gitignore | Refutado como vulnerabilidade: embora o fato documental seja real para clones, não há principal de menor confiança, fronteira cruzada, recurso afetado nem resultado de segurança determinístico além de perda de rastreabilidade para mantenedores. A exclusão de /docs/ é intencional no .gitignore e o documento existe no worktree examinado; o risco substantivo de releases sem assinatura já está capturado pelo fingerprint de SHA256SUMS sem assinatura. Tratar como higiene de documentação, não como achado confirmável isolado. |
| `H2` | Execução remota sem pin já registrada nos fingerprints de curl\|bash (NodeSource/Docker) | Duplicado de dockerfile-curl-bash-nodesource-sem-pin e install-docker-script-remoto-sem-digest, que já registram causa-raiz, trilha e correção próprias. Manter H2 como registro separado duplicaria o achado. |
| `H4` | Env scrub do smoke test (F2) não aplicado a customtool/Bash | Duplicado de h-exec-script-tool-inherits-full-process-env: mesma causa-raiz |
| `H6` | Heredoc JSON cru de instalação já registrado no fingerprint próprio | Duplicado de install-heredoc-json-cru-config (mesmos arquivos, linhas e correção). A severidade e a trilha daquele registro prevalecem; manter H6 duplicaria o achado. |
| `H7` | Permissões tardias, backup .env.bak com segredo e senha PG em argv no fluxo de instalação/reset | Refutado na verificação independente (Fase 5) com re-conferência pessoal no fonte: install.sh:59 executa rm -f .env.bak logo após o sed -i.bak (linhas 57-58), portanto o backup não persiste; reset-password.sh:244-248 passa ao docker exec apenas o NOME da variável (-e PGPASSWORD, com comentário explícito de que senhas não aparecem em argv) e o ramo host exporta PGPASSWORD pelo ambiente (reset-password.sh:180). Restou apenas a tolerância \|\| true do chmod 600 (install.sh:60 e config.json em install.sh:107), hardening menor. A exposição da DSN completa em argv/log é o objeto do fingerprint H11. |
| `H8` | CORS allowlist não impede CSRF via cookie e simple requests | Duplicado de server/auth.go/cookie-ambient-credential-no-origin-check: mesma causa-raiz |
| `H9` | JWT persistido legível por JavaScript (localStorage e cookie via document.cookie) enfraquece o Secure | Duplicado de browser-token-localstorage-cookie-sem-revogacao-logout: mesmo sink (token acessível a JS em localStorage + cookie) já confirmado naquele registro. |
| `bind-fallback-full-context-to-other-providers` | Fallback do bind/failover com contexto completo é opt-in documentado | Refutado como vulnerabilidade por padrão: o pool/fallback é opt-in documentado com default desligado e destinos escolhidos pelo operador (server/manager.go:527,534; server/llmpool.go:144,149). Defeitos concretos de budget/breaker do pool são fingerprints separados; este, isolado, é configuração. |
| `cors-omitir-acao-cookie-csrf-simples-samesite` | CORS omite rejeição e cookie Lax aceito permite CSRF simples same-site condicional | Duplicado de server/auth.go/cookie-ambient-credential-no-origin-check: mesma ausência de checagem de origem para a credencial ambiente (cookie), já registrada como needs_validation naquele fingerprint canônico. |
| `enrich-destino-sem-policy-escopo` | Probe de enriquecimento sem policy de escopo é código morto sem chamadores | Refutado por inalcançabilidade: busca no repositório não encontrou chamadores de ProbeSite/ResolveDomain no código de produção (agent/tools.go e server/manager.go registram outras tools). Sem entrypoint de menor confiança, não há fronteira cruzada demonstrável; o item é limpeza de código morto, não vulnerabilidade. |
| `enrich-tls-skipverify-modo-direto` | TLS SkipVerify do enrich em modo direto é código morto sem chamadores | Refutado por inalcançabilidade, igual ao correlato de policy: os helpers de enrich não têm chamadores no código vivo auditado (agent/tools.go:82,136,221; server/manager.go:447). Sem principal de menor confiança alcançando o cliente, o SkipVerify é risco latente de código morto, não achado confirmável. |
| `h-archive-restore-populate-rebinds-no-owner-fks` | Restore de archive repopula sem rebind de donos (company/task/asset) | Refutado na verificação independente (Fase 5) com re-conferência pessoal: db/task_archives_restore.go atual não contém Populate/populateFromDump nem os inserts descritos (funções e linhas citadas 195/547/610 não correspondem ao mecanismo alegado); buscas por populateFromDump/createDump/regenerateSequence/createStub/soCompany/soTask não retornam ocorrências no arquivo. O restore vigente trata company_id em db/task_archives_restore.go:216-218 (leitura e anulação deliberada da task restaurada) e em upserts como a linha 322, em fluxo transacional distinto do descrito. O registro descrevia código inexistente nesta revisão. |
| `h-archive-restore-stub-zero-row-and-explicit-ids-sequence` | Restore grava stub/zero-row e IDs explícitos podem quebrar sequences em imports subsequentes | Refutado na verificação independente (Fase 5) com re-conferência pessoal: não existem createDump/regenerateSequence/stubs soCompany/soTask em db/task_archives_restore.go (linhas citadas 304/722 não contêm tais mecanismos); o restore vigente usa transação com rollback/commit (db/task_archives_restore.go:179,300), incompatível com o fluxo alegado de linhas stub persistidas após falha. O registro descrevia código inexistente nesta revisão. |
| `h-files-imported-skill-content-unlocks-mcps-and-instructs-agent` | Conteúdo de skill importada destravar MCPs é comportamento intencional condicionado à decisão do operador | Refutado como vulnerabilidade neste fingerprint: não há entrypoint direto do fornecedor do ZIP. O operador único precisa instalar a skill e conceder visibilidade por agente; o frontmatter apenas nomeia MCPs preexistentes habilitados, sem criar transporte, comando ou URL novos. Instruir o agente ao ser invocada é a finalidade declarada da skill. A troca silenciosa entre SKILL.md validado e instalado é um defeito distinto, tratado no fingerprint de entrada duplicada. |
| `h-files-skill-crud-follows-preexisting-symlinks-outside-skilldir` | CRUD de skills seguir symlink pré-existente exige plantio prévio por escritor confiável de skillDir | Refutado pelo pré-requisito de principal: para o sink ser alcançado, um symlink precisa preexistir dentro de skillDir. No fonte, o fornecedor do ZIP não consegue criá-lo porque a extração grava arquivos regulares; o agente só escreve em skillDir pela ferramenta sancionada, que não cria links; e o CRUD do operador também não cria links. Quem planta o link por acesso direto ao sistema de arquivos é o próprio operador/host confiável, o mesmo principal que controla o servidor e detém o JWT. Sem um entrypoint de menor confiança capaz de criar esse pré-estado em skillDir, seguir o link plantado pelo principal confiável não é uma quebra de fronteira demonstrável. |
| `h-platform-auto-self-grants-exec-capability-create-mcp-custom-tool` | Auto pode persistir custom tool/MCP executável sem aprovação do operador | Duplicado de h-exec-auto-platform-custom-tool-persisted-arbitrary-exec e de h-mcp-platform-create-mcp-stdio-command-executes-on-discovery-startup: as duas metades executáveis desta cadeia (custom tool persistida executável e MCP stdio executado na descoberta/startup) já estão confirmadas naqueles registros; a indução do modelo consta neles como conditions. |
| `h-platform-interactive-shell-flag-bypasses-tools-table-binding` | Flag interactive_shell injeta shell_* fora da tabela de tools | Refutado como vulnerabilidade: o pressuposto de que a tools table é o gate universal não se sustenta no fonte — shell_* nunca teve linha/binding (família SDK genérica não semeada, agent/toolcatalog.go:40), o gate desenhado e fail-closed é a flag por agente com toggle do operador (server/assembly.go:308-313; server/server_mgmt.go:421; db/db.go:257), e o agente já possui execução arbitrária via Bash sem linha em ModeBypass (agent/chat.go:120,134), sem cruzamento demonstrável de fronteira adicional. Resta no máximo nota de hardening (superfície de toggle separada da tabela), não um bypass de binding. |
| `h-scope-coverage-enabled-error-fail-open-reopens-scope-accumulation` | Erro em coverage_enabled fail-open reabre acumulação de escopo | Refutado: não há gate de acumulação fechado pelo coverage_enabled nos caminhos principais (insert_assets/add_task_scope acumulam com ou sem erro, por desenho explícito), logo o erro não "reabre" nada; ele apenas restaura o padrão default e a visibilidade de coverage/list_untested. O único caminho gated é o hook de intent-assets do worker (agent/worker.go:424-426), cujos assets já foram visados pelo planner para esta tarefa, sem ganho de fronteira demonstrável. |
| `h-scope-direct-source-tasks-union-anchored-assets-beyond-source-scope` | Tarefas-fonte diretas unem assets ancorados além do escopo declarado da fonte | Refutado: a união de ancorados é comportamento pretendido, comentado e testado, restrito a fontes diretas escolhidas pelo operador na criação da tarefa, sobre assets que a exploração-fonte efetivamente tocou. O efeito demonstrável é métrica de coverage e backlog herdado read-only (este), não expansão da fronteira de consulta list_assets, que usa scopeTargetCTE puro; não há caminho source-only de um asset ancorado virar escopo declarado da descendente sem novo ato (intent/scope) agente/operador. |
| `h-scope-task-scope-keyword-persisted-without-predicate` | Keyword de task_scope persistido sem predicado de pertinência | Refutado como vulnerabilidade: persistir keyword é o mecanismo de hint (listado para operador/agentes), e não atribuir assets é o comportamento pretendido, idêntico e testado no escopo de empresa. Não há expansão de fronteira, vazamento ou reivindicação indevida; no máximo é uma preferência funcional de UX. O invariante "todo kind precisa de predicado" não corresponde ao desenho do fonte. |
| `llm-api-key-plaintext-at-rest` | Chave LLM em plaintext at rest é hardening sem quebra de fronteira demonstrada; DTO já omite/mascara | Refutado como vulnerabilidade autônoma neste fingerprint: não foi demonstrado principal de menor confiança capaz de ler apenas a coluna do banco sem já controlar host/DB do operador. O processo precisa do segredo em memória/espelho para chamar o provedor; o risco residual é hardening (cifragem at rest com chave fora do DB, permissões mínimas), a ser tratado como melhoria, não como fronteira violada. Vazamentos por DTO/base_url são fingerprints distintos já confirmados. |
| `llmpool-failover-cross-provider-context` | Failover cross-provider do pool é opt-in desligado por padrão com destinos do operador | Refutado como vulnerabilidade por padrão: failover cross-provider é opt-in desligado por padrão (db/config.go:143; server/manager.go:520), com destinos escolhidos pelo operador. Resta hardening de UX (avisar que contexto pode ir ao provedor alternativo e permitir por-pool opt-out), já coberto em detalhe por fingerprints de pool quando há defeito concreto de budget/breaker. |
| `llmrec-raw-bodies-retention-exposure` | Captura de corpos raw LLM é opt-in desligada por padrão | Refutado como vulnerabilidade por padrão: a retenção de bodies é opt-in com default desligado (server/manager.go:419; llmrec/capture.go:58). Habilitá-la é escolha operacional de diagnóstico; sem quebra adicional de controle de acesso demonstrada neste fingerprint, o item é hardening/documentação (aviso de sensibilidade e TTL), não fronteira violada por desenho. |
| `norma-ripgrep-env-vazio-auto-install` | Presença de env vazia do ripgrep dispara auto-install silencioso da norma a partir da rede | Refutado na verificação independente (Fase 5) com re-conferência: docker-compose.yml:33 define NORMA_RIPGREP_NO_INSTALL com default 1 (${NORMA_RIPGREP_NO_INSTALL:-1}, comentário das linhas 30-32) e cmd/artex/main.go:66-68 seta "1" quando a variável está ausente via LookupEnv — o default é NÃO instalar ripgrep via npm. Valor vazio explícito é opt-in deliberada e documentada do operador (cmd/artex/main.go:60-65), não o padrão embutido. A alegação inverteu a semântica de presença/valor. |
| `server-auth-allornothing-jwt-sensitive-handlers` | JWT único sem papéis para handlers sensíveis (update, custom tools, settings) | Refutado: há um único principal operador ARTEX por desenho; qualquer portador de JWT válido é admin total e não existe token de papel inferior ao qual negar update/custom tools/settings. Sem salto entre principais distintos, não há fronteira de autorização violada; exigir papéis seria um modelo multiusuário novo, ausente da intenção no fonte. |
| `server-auth-login-decode-before-throttle-unbounded-body` | Login decodifica corpo ilimitado antes do throttle | Duplicado de server-chat-handlers-unbounded-body-llm-amplification: mesma causa-raiz |
| `server-customtool-create-unbounded-persisted-exec` | Criação de custom tool persiste corpo ilimitado para execução posterior | Duplicado de server-chat-handlers-unbounded-body-llm-amplification: mesma causa-raiz |
| `server/auth.go/token-in-query-all-routes` | JWT admin aceito via ?token= em todas as rotas e colocado em URL pelo frontend | Duplicado de sse-token-jwt-query-aceito-em-toda-api: mesma causa-raiz (aceitação de ?token= em toda a API já confirmada naquele registro; o canal de vazamento por logs/referer consta como condition correspondente nele). Manter os dois registros inflaria a contagem. |
| `trigger-queue-parallel-unbounded-cost-amplification` | Fila de triggers sem limite de concorrência/paralelismo amplifica custo sem teto | Refutado na verificação independente (Fase 5) com re-conferência no fonte: server/conversations.go:626-644 (pumpLocked) impõe limite de concorrência por agente — serial=1; parallel=maxParallel com fallback 5 em readTriggerBehavior (server/conversations.go:586) — e só lança execuções até o limite (linhas 639-643); a coluna tem DEFAULT 5 (db/schema.sql:806,815). A alegação de ausência de limite de concorrência/paralelismo não se sustenta. Residual de configuração: modo parallel com trigger_max_parallel=0 é ilimitado por agente (server/conversations.go:633-634; documentado em server/server.go:80) e não há teto global entre agentes — hardening de configuração, não o defeito descrito. |

## Needs validation (36)

Detalhamento completo (bloqueios e planos) em `NEEDS-VALIDATION.md`. Fingerprints: `H3`, `artefato-linux-sem-binding-digest-docker`, `asset-url-javascript-href-sem-allowlist-esquema`, `csv-formula-injection-findings-export`, `h-archive-extract-absurd-caps-disk-memory-exhaustion`, `h-archive-extract-install-symlink-toctou-mode0777`, `h-archive-restore-sha-empty-and-lexical-path-validation`, `h-exec-script-tool-unbounded-output-and-timeout`, `h-files-skill-file-write-read-bypass-zip-size-caps`, `h-files-skill-overwrite-removeall-rename-race-with-agent-writes`, `h-files-workspace-upload-multipart-temp-files-not-removed`, `h-files-workspace-write-unbounded-and-upload-no-aggregate-quota`, `h-mcp-remote-sse-json-parsing-unbounded-memory`, `h-mcp-remote-tool-descriptions-unpinned-enter-model-context`, `h-mcp-scopesentry-call-bypass-askuser-ingests-remote-scope`, `h-mcp-sse-announced-endpoint-receives-credential-headers`, `h-mcp-stdio-discovery-spawn-timeout-orphan-and-concurrency`, `h-platform-auto-delete-assets-by-host-global-irreversible`, `h-platform-auto-edits-visible-skill-to-unlock-attacker-mcp`, `h-scope-company-scope-idna-normalization-diverges-from-asset-domainkey`, `h-scope-company-scope-ipv4-mapped-ipv6-cidr-bypasses-v4-floor`, `h-upctx-chat-upload-content-read-by-bypass-agent`, `h-upctx-compaction-digest-launders-target-text-into-overview`, `h-upctx-mention-snapshot-user-role-disclaimer-only`, `h-upctx-target-traffic-to-blackboard-to-planner-worker-tools`, `h-upctx-worker-conclusion-trigger-steer-elevates-tool-output-to-instruction`, `judge-current-call-only-context-composition`, `judge-prompt-injection-via-tool-arguments`, `judge-reviewer-wired-after-restored-tasks`, `llmpool-health-persist-forget-assincronos-ressuscitam-reset`, `server-chat-handlers-unbounded-body-llm-amplification`, `server/auth.go/anonymous-init-claim-fresh-instance`, `server/auth.go/cookie-ambient-credential-no-origin-check`, `server/auth.go/login-throttle-remoteaddr-proxy`, `sidequestion-snapshot-replay-after-key-proxy-rotation`, `target-content-to-autonomous-triggered-bash`.
