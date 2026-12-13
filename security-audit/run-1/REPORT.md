# Relatório de auditoria de segurança — artex

- **Run:** artex-run-1 · **Workflow:** six-phase · **Perfil:** standard
- **Alvo:** `C:\Users\luizr\artex-work\artex`
- **Ref. de código:** `4970e9fb79c1068dd9c26d4e41d59d4329b8b04d` (worktree limpo no início da run)
- **Política de execução:** `sandboxed-source-and-local-only` — validação source-only, sem execução do alvo e sem rede externa
- **Validadores:** PASS — `validate-findings.cjs` (128 registros) · `validate-coverage-ledger.cjs` (34 unidades)
- **Acompanham este relatório:** `FINDINGS-DETAIL.md` (detalhe completo dos confirmados e rejeitados) · `NEEDS-VALIDATION.md` (36 itens pendentes de reprodução) · `findings.json` (base estruturada)

## Sumário executivo

O artex é uma aplicação de operador único (identidade `ARTEX`) para automação de pentest: agentes LLM em `ModeBypass` executáveis (planner/worker/chat), ferramentas de plataforma que persistem comandos/skills/MCPs, proxy MITM de tráfego, self-update de binário a partir do GitHub e frontend Next.js. A auditoria completa (six-phase) examinou o código próprio, dependências via OSV com análise de alcançabilidade, e registrou **62 achados confirmados** (8 altos, 30 médios, 24 baixos), **36 itens `needs_validation`** (sem reprodução possível nesta run, com bloqueio exato e plano) e **30 rejeitados** (incluindo duplicados entre verificadores e 5 registros convertidos na verificação independente da Fase 5, quando a re-leitura do fonte mostrou que os mecanismos descritos não existem nesta revisão).

O padrão dominante é **fail-open**: guard/juiz sem regra decidem permitir; erro de leitura da tabela de tools libera a lista sem filtro; passthrough do MITM vira permanente por erro induzível pelo alvo; o escopo da tarefa pode ser alargado pelo próprio agente (inclusive CIDR /0 no caminho do agente). Somam-se vazamentos de segredo por desenho — tráfego integral em texto claro acessível cross-task e ao provedor LLM, chave LLM reutilizável em `base_url` arbitrária, credenciais de proxy no DTO, DSN em argv/log de scripts — e uma cadeia de supply-chain **sem assinatura** (SHA256SUMS do mesmo canal, imagem `:latest` mutável, `curl|bash` em build/instalação). Nenhuma correção foi aplicada ao fonte nesta auditoria; cada confirmado traz o menor fix efetivo descrito.

## Postura de segurança (leitura geral)

- **Superfície do agente é o centro de risco:** `ModeBypass` + tools executáveis + conteúdo de alvo como contexto tornam cada guarda fail-open uma fronteira real, não hardening.
- **Autenticação é de sessão única e sem revogação granular:** JWT de 7 dias aceito por header, cookie e `?token=`; sem logout server-side; operações críticas de binário (update/rollback) sem step-up.
- **Confinamento majoritariamente lexical:** workspace e skills validam prefixo de caminho, mas seguem symlinks; ZIP de skill aceita entrada duplicada que sobrescreve o arquivo validado.
- **Supply-chain confia no canal:** update, imagem Docker e scripts de instalação verificam integridade do próprio canal, nunca autenticidade do publicador.
- **Segredos circulam em texto claro:** tráfego MITM integral, API keys e DSN em logs/argv/DTOs; retenção ampla aumenta o impacto de qualquer leitura cross-task.

## Achados confirmados por severidade

Tabela completa com causa-raiz, trilha, condições e correção mínima em `FINDINGS-DETAIL.md`. Abaixo, o índice por severidade com o sink principal de cada achado.

### ALTA (8)

| # | Finding | Fingerprint | Sink | Confiança |
|---|---|---|---|---|
| 1 | Guard fail-open: sem match de regra e com juiz desligado, a chamada atravessa sem decisão | `guard-failopen-on-missing-decision` | `guard/guard.go:97` | high |
| 2 | Agente Auto pode persistir custom tool com execução arbitrária no servidor | `h-exec-auto-platform-custom-tool-persisted-arbitrary-exec` | `server/customtool.go:413` | high |
| 3 | renderTemplate permite escape cross-parâmetro do shellQuote em tools command | `h-exec-command-template-cross-param-resubstitution-shellquote-escape` | `server/customtool.go:351` | medium |
| 4 | create_mcp do Auto persiste comando stdio executado na descoberta/startup | `h-mcp-platform-create-mcp-stdio-command-executes-on-discovery-startup` | `server/mcpdiscover.go:30` | medium |
| 5 | Agente adiciona CIDR de escopo de tarefa sem piso de largura (/0 aceito) | `h-scope-agent-task-scope-cidr-no-width-floor` | `db/task_scope.go:217` | high |
| 6 | Tools de tráfego são globais, em texto claro e expostas cross-task ao modelo | `h-trev-traffic-tools-global-plaintext-cross-task-model-disclosure` | `traffic/traffic.go:2076` | high |
| 7 | SHA256SUMS sem assinatura do mesmo canal da release permite RCE se o canal for comprometido | `h-update-unsigned-sha256sums-same-channel-release-compromise` | `selfupdate/bootstrap.go:245` | high |
| 8 | Chave armazenada pode ser enviada a base_url arbitrária configurável (exfiltração para endpoint do operador/agente) | `llm-stored-key-arbitrary-base-url` | `server/server.go:1439` | high |

### MÉDIA (30)

| # | Finding | Fingerprint | Sink | Confiança |
|---|---|---|---|---|
| 1 | Token em localStorage/cookie legível por JS e sem revogação no logout | `browser-token-localstorage-cookie-sem-revogacao-logout` | `server/auth.go:131` | high |
| 2 | Configuração descoberta a partir do CWD pode redirecionar skillDir e dados para outro diretório | `config-cwd-load-silencioso-skilldir` | `server/assembly.go:41` | high |
| 3 | Runs disparados enfileirados continuam executando após exclusão do agente | `deleted-agent-queued-triggered-runs-still-execute` | `server/conversations.go:806` | high |
| 4 | Dockerfile executa curl\|bash do NodeSource sem pin de versão/hash | `dockerfile-curl-bash-nodesource-sem-pin` | `Dockerfile:23` | high |
| 5 | DSN padrão sslmode=disable sem enforcement por destino | `dsn-sslmode-disable-default-sem-enforcement` | `cmd/artex/main.go:108` | high |
| 6 | Cobertura default desigual: tools de plataforma/MCP/custom fora das 8 habilitadas ignoram regras e juiz | `guard-uneven-default-tool-coverage` | `server/platform_tools.go:64` | high |
| 7 | Falha de DB após install externo deixa tráfego/evidência órfãos persistidos (workspace tem rollback) | `h-archive-restore-external-installs-persist-on-db-failure` | `traffic/archive.go:132` | high |
| 8 | Custom tool http sem dial guard permite SSRF a partir do processo do servidor | `h-exec-http-custom-tool-no-ssrf-dial-guard` | `server/customtool.go:453` | high |
| 9 | Custom tool script herda integralmente os.Environ() do processo do servidor | `h-exec-script-tool-inherits-full-process-env` | `server/customtool.go:413` | high |
| 10 | Entrada ZIP duplicada sobrescreve o SKILL.md validado antes da instalação | `h-files-skill-zip-duplicate-entry-overwrites-validated-skillmd` | `server/server_mgmt.go:1440` | high |
| 11 | wsResolve confina apenas lexicalmente e as operações do workspace seguem symlinks para fora da raiz | `h-files-workspace-wsresolve-lexical-follows-symlinks` | `server/workspace.go:159` | medium |
| 12 | insecure=true envia credenciais MCP por TLS sem verificação | `h-mcp-insecure-true-sends-credentials-over-unverified-tls` | `mcphttp/client.go:439` | high |
| 13 | Erro de ListTools no ToolResolve libera tools sem filtro de binding | `h-platform-toolresolve-listtools-error-failopen-unfiltered-tools` | `agent/chat.go:131` | high |
| 14 | Agente cria/reusa empresa por nome e dispara recompute global de atribuição | `h-scope-agent-company-scope-global-recompute-reattribution` | `db/companies.go:529` | high |
| 15 | Agente alarga o próprio escopo de tarefa sem confirmação do operador | `h-scope-agent-self-widens-task-scope-without-operator-confirmation` | `db/task_scope.go:217` | high |
| 16 | Worker transforma asserção em insert_assets root_domain em escopo da raiz inteira | `h-scope-worker-insert-assets-auto-scope-expands-to-root-domain` | `db/task_scope.go:114` | high |
| 17 | bind_finding_traffic copia tráfego de qualquer task por ID conhecido e persiste cópia durável | `h-trev-evidence-bind-any-traffic-id-cross-task-durable-copy` | `db/finding_traffic.go:218` | medium |
| 18 | Erro do alvo força passthrough permanente e cego por host | `h-trev-mitm-passthrough-target-triggered-permanent-unrecorded-traffic` | `traffic/traffic.go:416` | medium |
| 19 | MITM usa SslInsecure hardcoded e aceita impersonação do upstream | `h-trev-mitm-ssl-insecure-upstream-target-impersonation` | `traffic/traffic.go:220` | high |
| 20 | Contador de tentativas só roda após Bootstrap, deixando loops de crash pré-Bootstrap sem rollback | `h-update-bootstrap-attempt-counting-misses-prebootstrap-crashes` | `start.sh:77` | medium |
| 21 | Rollback manual aceita artex.old sem piso de versão, hash ou expiração | `h-update-manual-rollback-indefinite-downgrade-old-binary` | `selfupdate/bootstrap.go:294` | high |
| 22 | Apply e rollback de binário exigem apenas o JWT comum, sem step-up com senha | `h-update-single-jwt-no-stepup-apply-rollback` | `selfupdate/bootstrap.go:294` | high |
| 23 | Operadores instalam imagem por tag mutável :latest sem digest | `imagem-latest-tag-mutavel-sem-digest` | `install.sh:66` | high |
| 24 | install.sh baixa e executa get.docker.com exibindo apenas o hash do próprio download | `install-docker-script-remoto-sem-digest` | `install.sh:37` | high |
| 25 | Juiz LLM: FailAction default allow transforma erro/timeout/veredito inválido em liberação | `judge-failaction-default-allow-on-error` | `guard/guard.go:110` | high |
| 26 | Credenciais de proxy vazam no DTO de perfil LLM | `llm-proxy-credential-dto-leak` | `server/dto.go:632` | high |
| 27 | Workflow de release por tag tem contents:write global em todos os jobs | `release-actions-por-tag-permissao-global` | `.github/workflows/release.yml:93` | high |
| 28 | JWT aceito por ?token= em toda a API, não só em SSE | `sse-token-jwt-query-aceito-em-toda-api` | `server/auth.go:150` | high |
| 29 | Timeout do watermark por task_id pula itens de ID baixo na fila | `timeout-watermark-by-task-id-skips-low-id` | `db/triggers.go:192` | medium |
| 30 | Watermark da fila de triggers não é atômico: skip e replay entre crash/restart | `watermark-queue-nonatomic-skip-replay` | `server/server.go:85` | medium |

### BAIXA (24)

| # | Finding | Fingerprint | Sink | Confiança |
|---|---|---|---|---|
| 1 | writeBody evidencia copiando tudo para .staging antes de checar tamanho/hash, sob lock global | `H10` | `evidence/store.go:83` | high |
| 2 | DSN completa do PostgreSQL em argv/log no reset-password, contra a invariante do cabeçalho | `H11` | `reset-password.sh:184` | high |
| 3 | Binds 0.0.0.0 nos scripts/compose fora do serviço principal expõem portas além do desenho | `H5` | `docker-compose.bench.yml:24` | high |
| 4 | Boot restaura breaker de endpoint antigo mesmo após mudança de endpoint/perfil | `boot-restore-breaker-after-endpoint-change` | `llmpool/health.go:97` | high |
| 5 | Nome de banco dinâmico em CREATE DATABASE sem escape de interrogação dupla | `db-create-database-dbname-quote-injection` | `db/db.go:126` | high |
| 6 | marshalStringArray não escapa barra invertida no literal de array PostgreSQL | `db-marshalstringarray-backslash-array-literal` | `db/assets.go:749` | medium |
| 7 | UI/API Go sem headers globais anti-framing/sniffing | `go-ui-sem-headers-seguranca-clickjacking` | `server/webui_embed.go:43` | high |
| 8 | Pass-through por nome desconhecido permite confusão de identidade MCP | `h-platform-toolresolve-unknown-name-passthrough-mcp-identity-confusion` | `mcphttp/client.go:300` | medium |
| 9 | Sufixo público privado (ex.: github.io) aceito como domínio de empresa | `h-scope-company-scope-private-public-suffix-as-domain` | `db/companies.go:522` | medium |
| 10 | Apply e rollback concorrem sem exclusão mútua sobre renames de binários | `h-update-apply-rollback-concurrent-swap-race` | `selfupdate/bootstrap.go:298` | medium |
| 11 | Secrets de instalação são montados em heredoc JSON cru sem escape | `install-heredoc-json-cru-config` | `install.sh:95` | medium |
| 12 | Pending órfão pós-restart continua decidível: sem sweep de startup, Resolve aceita registro sem waiter | `intercept-pending-orfaos-pos-restart-ainda-decidiveis` | `db/intercept_detail.go:87` | high |
| 13 | Retries em camadas sem orçamento total amplificam custo/latência | `layered-retry-no-total-budget-amplification` | `server/engine.go:74` | high |
| 14 | Breaker chaveado só por profile_id: editar endpoint/chave do perfil não reseta estado (runtime) | `llmpool-breaker-identidade-so-profile-id-edicao-nao-reseta` | `llmpool/health.go:47` | high |
| 15 | PoC/evidência sem escape rompe cerca Markdown no relatório gerado | `markdown-fence-breakout-poc-evidence` | `report/report.go:87` | high |
| 16 | Campos sem escape quebram a estrutura do relatório Markdown | `markdown-structure-injection-unescaped-fields` | `report/report.go:84` | high |
| 17 | Proxy do ambiente contorna o dial guard de IP nas notificações | `notify-proxy-dial-guard-bypass` | `notify/webhook.go:140` | medium |
| 18 | Webhook de notificação acessa rede RFC1918 (SSRF semi-cego) por configuração do operador | `notify-rfc1918-ssrf-semi-blind` | `server/notify_api.go:439` | high |
| 19 | Lista exclude do pool é ignorada para o perfil padrão | `pool-exclude-ignored-for-default-profile` | `llmpool/pool.go:134` | high |
| 20 | Redact devolve a DSN bruta quando o parse falha, vazando segredo em erro/log | `redact-dsn-bruto-erro-parse` | `cmd/artex/main.go:109` | high |
| 21 | Change-password verifica senha atual com oracle distinto e sem nenhum throttle | `server/auth.go/change-password-old-password-oracle-no-throttle` | `server/auth.go:290` | medium |
| 22 | Logout apenas limpa o cliente; JWT copiado permanece válido até expirar ou rotacionar a chave | `server/auth.go/no-server-side-logout-revocation` | `server/auth.go:138` | high |
| 23 | Sidequestions e juiz usam provider bare e contornam o circuit breaker do pool | `side-and-judge-bare-provider-bypass-breaker` | `llmpool/pool.go:172` | high |
| 24 | Resumo por sidequestion multiplica custo por requisição sem teto agregado | `sidequestion-summary-cost-amplification-bounded-per-request` | `sidequestion/context.go:111` | high |

## Detalhe resumido por achado

### 1. [ALTA] Guard fail-open: sem match de regra e com juiz desligado, a chamada atravessa sem decisão

- **Fingerprint:** `guard-failopen-on-missing-decision` · **Sink:** `guard/guard.go:97` · **Severidade:** high×high → ALTA · **Confiança:** high
- **Causa-raiz:** guard.applyIntercept trata ausência de decisão como permissão: sem match, chama Judge e, se judged=false (juiz desabilitado ou reviewer nil), retorna hook.Result{} vazio (allow) em vez de bloquear ou pedir humano; o mesmo padrão vale para interceptor nil, erro/vazio em Match e Action desconhecida no fallthrough.
- **Correção mínima:** Fail-closed na ausência de decisão: se a tool é habilitada para interceptação e não há match de regra nem veredito do juiz (desligado, não ligado ou erro), bloquear ou converter em ask, em vez de retornar allow implícito. Manter allow apenas para veredito explícito de regra/juiz.

### 2. [ALTA] Agente Auto pode persistir custom tool com execução arbitrária no servidor

- **Fingerprint:** `h-exec-auto-platform-custom-tool-persisted-arbitrary-exec` · **Sink:** `server/customtool.go:413` · **Severidade:** medium×high → ALTA · **Confiança:** high
- **Causa-raiz:** create_custom_tool e update_custom_tool são expostas ao Auto sob permission.Allowed e ModeBypass, sem etapa de confirmação/indexação de risco no ponto de persistência: o Run valida apenas formato da chave e kind, aceita Exec arbitrário e chama CreateCustomTool/UpdateCustomTool, seguido de dispatch sem nova autorização por tipo de efeito.
- **Correção mínima:** Remover create_custom_tool/update_custom_tool do binding padrão do Auto ou classificá-las como intercept kind=ask com confirmação explícita do operador autenticado antes de persistir Exec; aplicar a confirmação no ponto de criação/atualização, não apenas na invocação, e registrar quem aprovou kind/exec/agents.

### 3. [ALTA] renderTemplate permite escape cross-parâmetro do shellQuote em tools command

- **Fingerprint:** `h-exec-command-template-cross-param-resubstitution-shellquote-escape` · **Sink:** `server/customtool.go:351` · **Severidade:** medium×high → ALTA · **Confiança:** medium
- **Causa-raiz:** renderTemplate usa ReplaceAll sequencial por parâmetro sobre o resultado acumulado; valores já inseridos são reprocessados como se fossem o template original, invalidando a invariante de que shellQuote confina cada valor ao seu próprio trecho entre aspas.
- **Correção mínima:** Substituir placeholders em passagem única, sem reprocessar valores inseridos (por exemplo, construir a partir do template com um scanner ou strings.NewReplacer configurado com todos os pares de uma só vez), preservando shellQuote apenas para o valor associado ao placeholder original.

### 4. [ALTA] create_mcp do Auto persiste comando stdio executado na descoberta/startup

- **Fingerprint:** `h-mcp-platform-create-mcp-stdio-command-executes-on-discovery-startup` · **Sink:** `server/mcpdiscover.go:30` · **Severidade:** medium×critical → ALTA · **Confiança:** medium
- **Causa-raiz:** Cadeia sem fronteira de aprovação entre criação pelo agente e execução: wrTool Allowed + seed para Auto + SaveMCP sem marca de origem/garantia + auto-discovery de startup apenas por Enabled e cache vazio.
- **Correção mínima:** Exigir aprovação explícita do operador para MCP stdio criado/atualizado por platform tool antes de qualquer spawn; marcar origem da linha, excluir linhas não aprovadas do auto-discovery de startup/refresh/assembly e, se necessário, allowlist de executáveis.

### 5. [ALTA] Agente adiciona CIDR de escopo de tarefa sem piso de largura (/0 aceito)

- **Fingerprint:** `h-scope-agent-task-scope-cidr-no-width-floor` · **Sink:** `db/task_scope.go:217` · **Severidade:** medium×high → ALTA · **Confiança:** high
- **Causa-raiz:** db/task_scope.go:193-207 valida apenas ParseCIDR(v) e grava ts.Net=v, sem o piso IPv4 >=/16 e IPv6 >=/32 aplicado em ParseScopeLine; todos os chamadores reais (tool do agente e handler manual) convergem para esse único ramo sem validação posterior.
- **Correção mínima:** Aplicar em AddAgentScope os mesmos pisos de ParseScopeLine (rejeitar IPv4 < /16 e IPv6 < /32 via Mask.Size) para qualquer source (agent/manual), antes do upsert.

### 6. [ALTA] Tools de tráfego são globais, em texto claro e expostas cross-task ao modelo

- **Fingerprint:** `h-trev-traffic-tools-global-plaintext-cross-task-model-disclosure` · **Sink:** `traffic/traffic.go:2076` · **Severidade:** high×high → ALTA · **Confiança:** high
- **Causa-raiz:** Traffic tools consultam o store global por ID/predicados sem escopo de task/empresa e o conteúdo é montado como texto ao modelo sem minimização/redação.
- **Correção mínima:** Escopar todas as traffic tools e endpoints por task/company da sessão/finding corrente, aplicar minimização/redação de segredos por padrão, registrar leitura cross-task como exceção aprovada e limitar retenção/exportação de plaintext.

### 7. [ALTA] SHA256SUMS sem assinatura do mesmo canal da release permite RCE se o canal for comprometido

- **Fingerprint:** `h-update-unsigned-sha256sums-same-channel-release-compromise` · **Sink:** `selfupdate/bootstrap.go:245` · **Severidade:** medium×critical → ALTA · **Confiança:** high
- **Causa-raiz:** fetchSums baixa SHA256SUMS da mesma Release cujo asset é baixado e Stage compara o hash obtido apenas com o valor desse manifesto, sem verificar assinatura detached nem chave pública pinada fora do canal; o próprio comentário em github.go admite integrity only, no signature.
- **Correção mínima:** Assinar o manifesto (ou cada zip) na CI com chave de release mantida fora do repositório GitHub comum, por exemplo assinatura detached tipo minisign/cosign, e pinar a chave pública do mantenedor no binário. Stage deve verificar a assinatura de SHA256SUMS antes de usá-lo para qualquer asset e falhar fechado se ausente/inválida; incluir plano de rotação/revogação da chave. Manter allowlist, caps e smoke test como defesa complementar, não como substituto da autenticidade.

### 8. [ALTA] Chave armazenada pode ser enviada a base_url arbitrária configurável (exfiltração para endpoint do operador/agente)

- **Fingerprint:** `llm-stored-key-arbitrary-base-url` · **Sink:** `server/server.go:1439` · **Severidade:** medium×critical → ALTA · **Confiança:** high
- **Causa-raiz:** Credencial e destino são configuráveis em conjunto e reutilizados sem vínculo entre chave e provedor/host permitido; nenhuma confirmação proporcional é exigida ao trocar apenas o destino mantendo a chave.
- **Correção mínima:** Exigir step-up/confirmação explícita ao alterar base_url de perfil com chave armazenada, preferir chave vazia ao trocar de provedor (forçar recadastro), e manter allowlist configurável de hosts por provedor para destinos com credencial.

### 9. [MÉDIA] Token em localStorage/cookie legível por JS e sem revogação no logout

- **Fingerprint:** `browser-token-localstorage-cookie-sem-revogacao-logout` · **Sink:** `server/auth.go:131` · **Severidade:** low×high → MÉDIA · **Confiança:** high
- **Causa-raiz:** Desenho de sessão client-side stateless sem revogação: token longo em armazenamento legível por JS + ausência de logout server-side/jti denylist; verifyJWT aceita qualquer HS256 não expirado emitido pela chave atual.
- **Correção mínima:** Parar de persistir JWT longo em localStorage/cookie JS: emitir cookie de sessão HttpOnly Secure SameSite pelo servidor (ou memória apenas), TTL curto, incluir jti e denylist server-side até exp invocada por POST /api/auth/logout autenticado; clearToken passa a chamar logout no servidor.

### 10. [MÉDIA] Configuração descoberta a partir do CWD pode redirecionar skillDir e dados para outro diretório

- **Fingerprint:** `config-cwd-load-silencioso-skilldir` · **Sink:** `server/assembly.go:41` · **Severidade:** medium×high → MÉDIA · **Confiança:** high
- **Causa-raiz:** Resolução de caminhos dependente do CWD com fallback para defaults relativos; embora o startup anuncie os caminhos efetivos em log, nada exige path absoluto configurado nem impede carregar config/skills de um CWD não previsto.
- **Correção mínima:** Resolver caminhos a partir de diretório de instalação configurado/absoluto, anunciar no log de startup os caminhos efetivos e sua origem, e falhar/avisar destacadamente quando config esperada não é encontrada fora de desenvolvimento.

### 11. [MÉDIA] Runs disparados enfileirados continuam executando após exclusão do agente

- **Fingerprint:** `deleted-agent-queued-triggered-runs-still-execute` · **Sink:** `server/conversations.go:806` · **Severidade:** medium×high → MÉDIA · **Confiança:** high
- **Causa-raiz:** Entrega de triggers não revalida a existência/estado atual do agente alvo; a exclusão apaga o agente, mas itens enfileirados conservam referência suficiente para executar.
- **Correção mínima:** Cancelar itens pendentes do agente na exclusão (transação única) e revalidar existência na entrega, registrando o descarte com motivo.

### 12. [MÉDIA] Dockerfile executa curl|bash do NodeSource sem pin de versão/hash

- **Fingerprint:** `dockerfile-curl-bash-nodesource-sem-pin` · **Sink:** `Dockerfile:23` · **Severidade:** low×high → MÉDIA · **Confiança:** high
- **Causa-raiz:** Execução de script remoto não pinado em build de imagem de produção, herdando a confiança do canal no ato do build.
- **Correção mínima:** Trocar o estágio Node por imagem oficial pinada por digest e copiar o toolchain, ou pinar URL+SHA256 do script de setup com verificação falhando fechado.

### 13. [MÉDIA] DSN padrão sslmode=disable sem enforcement por destino

- **Fingerprint:** `dsn-sslmode-disable-default-sem-enforcement` · **Sink:** `cmd/artex/main.go:108` · **Severidade:** medium×high → MÉDIA · **Confiança:** high
- **Causa-raiz:** Default inseguro na montagem da DSN (ssl vazio vira disable em config/config.go:160-163) sem nenhum enforcement: nenhum caminho recusa iniciar com sslmode=disable quando o destino não é loopback.
- **Correção mínima:** Se host não for loopback, exigir sslmode=require/verify-full e abortar com erro acionável caso esteja disable; manter disable apenas para loopback/desenvolvimento explícito.

### 14. [MÉDIA] Cobertura default desigual: tools de plataforma/MCP/custom fora das 8 habilitadas ignoram regras e juiz

- **Fingerprint:** `guard-uneven-default-tool-coverage` · **Sink:** `server/platform_tools.go:64` · **Severidade:** medium×high → MÉDIA · **Confiança:** high
- **Causa-raiz:** defaultEnabledTools cobre apenas Bash, WebFetch, web_search, shell_open, shell_send, Write, Edit, MultiEdit; guard.applyIntercept retorna allow imediato quando IsToolEnabled é false, sem avaliar regras nem juiz.
- **Correção mínima:** Inverter o default: submeter todas as tools à decisão, exceto uma denylist explícita de read-only; ou incluir por default as tools de plataforma/custom/MCP com escrita. Nunca liberar por ausência na lista — negar ou ask quando a classe da tool é desconhecida.

### 15. [MÉDIA] Falha de DB após install externo deixa tráfego/evidência órfãos persistidos (workspace tem rollback)

- **Fingerprint:** `h-archive-restore-external-installs-persist-on-db-failure` · **Sink:** `traffic/archive.go:132` · **Severidade:** medium×medium → MÉDIA · **Confiança:** high
- **Causa-raiz:** A atomicidade do restore cobre apenas RestoreWorkspace sob rollback; tráfego SQLite e blobs de evidence são instalados de forma não transacional antes da população no banco e não participam de cleanup em caso de erro de Populate.
- **Correção mínima:** Tornar tráfego, evidência e workspace participantes da mesma transação lógica: instalar em staging, promover somente após Populate obter sucesso e limpar staging/finais em qualquer erro posterior. Em falha, remover somente objetos criados por aquela tentativa e preservar o estado anterior.

### 16. [MÉDIA] Custom tool http sem dial guard permite SSRF a partir do processo do servidor

- **Fingerprint:** `h-exec-http-custom-tool-no-ssrf-dial-guard` · **Sink:** `server/customtool.go:453` · **Severidade:** medium×high → MÉDIA · **Confiança:** high
- **Causa-raiz:** runHTTPTool não aplica o dial guard já existente em notify nem valida o endereço já resolvido no momento da discagem; a ausência de CheckRedirect também permite que redirects mudem o destino sem nova avaliação.
- **Correção mínima:** Reutilizar ou extrair o dial guard de notify para as custom tools http: bloquear no DialContext, sobre o IP já resolvido, loopback/link-local/multicast/unspecified (com opt-in explícito apenas quando a tool autorizar destino local), tratar DNS rebinding no momento da conexão, restringir redirects entre hosts e, quando aplicável, permitir somente hosts coerentes com o template aprovado pelo operador.

### 17. [MÉDIA] Custom tool script herda integralmente os.Environ() do processo do servidor

- **Fingerprint:** `h-exec-script-tool-inherits-full-process-env` · **Sink:** `server/customtool.go:413` · **Severidade:** medium×high → MÉDIA · **Confiança:** high
- **Causa-raiz:** execPython monta c.Env com append(os.Environ(), sessionEnv...) em vez de uma allowlist mínima de variáveis necessárias ao interpretador e à sessão.
- **Correção mínima:** Trocar os.Environ() por uma allowlist mínima reutilizável (PATH, diretórios temporários/home quando necessários, locale/TZ e apenas o ambiente de sessão explicitamente destinado à tool), preservando TOOL_* e removendo segredos do processo; adicionar teste de regressão com variável sentinela no pai.

### 18. [MÉDIA] Entrada ZIP duplicada sobrescreve o SKILL.md validado antes da instalação

- **Fingerprint:** `h-files-skill-zip-duplicate-entry-overwrites-validated-skillmd` · **Sink:** `server/server_mgmt.go:1440` · **Severidade:** medium×high → MÉDIA · **Confiança:** high
- **Causa-raiz:** Ausência de rejeição de destinos duplicados na extração e de revalidação de que os bytes instalados em tmp/SKILL.md são os mesmos lidos e validados de skillMD.
- **Correção mínima:** Rastrear destinos limpos durante a extração e rejeitar duplicatas; adicionalmente, reler tmp/SKILL.md após a extração e exigir igualdade com o md validado e com o nome derivado antes do Rename.

### 19. [MÉDIA] wsResolve confina apenas lexicalmente e as operações do workspace seguem symlinks para fora da raiz

- **Fingerprint:** `h-files-workspace-wsresolve-lexical-follows-symlinks` · **Sink:** `server/workspace.go:159` · **Severidade:** medium×high → MÉDIA · **Confiança:** medium
- **Causa-raiz:** A fronteira de confinamento é verificada somente sobre a forma lexical de base+rel, mas o sistema de arquivos resolve symlinks depois dessa checagem, nas operações Stat/ReadFile/WriteFile/RemoveAll/ServeFile.
- **Correção mínima:** Resolver EvalSymlinks da base e do ancestral existente mais próximo do candidato, juntar o restante ainda inexistente e rejeitar qualquer resultado real fora da base real; complementar com Lstat/revalidação no momento da operação para reduzir também a troca posterior do link. Aplicar a mesma resolução em leitura, escrita, download, upload e remoção.

### 20. [MÉDIA] insecure=true envia credenciais MCP por TLS sem verificação

- **Fingerprint:** `h-mcp-insecure-true-sends-credentials-over-unverified-tls` · **Sink:** `mcphttp/client.go:439` · **Severidade:** low×high → MÉDIA · **Confiança:** high
- **Causa-raiz:** A flag insecure por servidor desliga a verificação de certificado no http.Transport compartilhado, sem separar estados com/sem credenciais, sem CA customizada/pinning e sem bloquear ou alertar o envio de headers quando insecure=true.
- **Correção mínima:** Por padrão manter verificação estrita; quando insecure=true, bloquear ou exigir confirmação explícita distinta para enviar headers de credencial, oferecer CA customizada ou pinning de certificado, e sinalizar na UI que confidencialidade/integridade ficam sem garantia.

### 21. [MÉDIA] Erro de ListTools no ToolResolve libera tools sem filtro de binding

- **Fingerprint:** `h-platform-toolresolve-listtools-error-failopen-unfiltered-tools` · **Sink:** `agent/chat.go:131` · **Severidade:** low×high → MÉDIA · **Confiança:** high
- **Causa-raiz:** Branch de erro fail-open em ToolResolve: rows,err:=pg.ListTools(); if err!=nil { log; return tools } (server/assembly.go:240-244), contornando o filtro enabled+bound das linhas 265-268.
- **Correção mínima:** Fail-closed no erro de leitura: retornar lista vazia (ou abortar a montagem/run) em vez de reutilizar a entrada; registrar o erro. Opcionalmente, manter apenas tools comprovadamente sem linha somente se essa for política explícita — nunca tools com linha possivelmente desabilitada.

### 22. [MÉDIA] Agente cria/reusa empresa por nome e dispara recompute global de atribuição

- **Fingerprint:** `h-scope-agent-company-scope-global-recompute-reattribution` · **Sink:** `db/companies.go:529` · **Severidade:** medium×medium → MÉDIA · **Confiança:** high
- **Causa-raiz:** Não há confirmação do operador nem vínculo com atribuição prévia: agent/tools_insert.go:413 cria/reusa por nkey do nome e :418 chama AddScope, que em db/companies.go:370-374 recomputa a base inteira sempre que uma regra não-keyword é inserida.
- **Correção mínima:** Exigir confirmação do operador para criar empresa via agente e para regras que casem assets já existentes; registrar a regra como sugestão pendente até aprovação, sem disparar recompute global antes disso.

### 23. [MÉDIA] Agente alarga o próprio escopo de tarefa sem confirmação do operador

- **Fingerprint:** `h-scope-agent-self-widens-task-scope-without-operator-confirmation` · **Sink:** `db/task_scope.go:217` · **Severidade:** medium×high → MÉDIA · **Confiança:** high
- **Causa-raiz:** add_task_scope só exige taskID>0 (agent/tools_insert.go:450-474) e chama AddAgentScope diretamente; insert_assets chama AddAutoScope por item inserido (agent/tools_insert.go:369). Nenhum dos caminhos exige aprovação do operador nem confere o valor contra o objetivo autorizado.
- **Correção mínima:** Exigir confirmação do operador (aprovação pendente) para qualquer ampliação além do escopo inicial derivado da descrição/objetivo aprovado, ou restringir kinds/valores aos explicitamente declarados pelo operador na criação da tarefa; manter insert_assets sem auto-scope de raiz sem essa aprovação.

### 24. [MÉDIA] Worker transforma asserção em insert_assets root_domain em escopo da raiz inteira

- **Fingerprint:** `h-scope-worker-insert-assets-auto-scope-expands-to-root-domain` · **Sink:** `db/task_scope.go:114` · **Severidade:** medium×medium → MÉDIA · **Confiança:** high
- **Causa-raiz:** A granularidade do auto-scope segue o tipo declarado do item (db/task_scope.go:112-115): root_domain vira scope da raiz inteira. O único filtro prévio é o asset gate block/allow, inativo por padrão quando não há allow rules habilitadas (db/asset_intercept_match.go:186-196).
- **Correção mínima:** Não derivar scope root_domain de asserção do worker: limitar auto-scope a host exato/subdomain ou exigir que a raiz já conste do escopo/objetivo autorizado (ou aprovação do planner/operador) antes de gravar kind=root_domain.

### 25. [MÉDIA] bind_finding_traffic copia tráfego de qualquer task por ID conhecido e persiste cópia durável

- **Fingerprint:** `h-trev-evidence-bind-any-traffic-id-cross-task-durable-copy` · **Sink:** `db/finding_traffic.go:218` · **Severidade:** medium×high → MÉDIA · **Confiança:** medium
- **Causa-raiz:** Ausência de autorização por origem (task/company) na lookup por ID e persistência de vínculo sem escopo, em um sistema onde tráfego é global.
- **Correção mínima:** Exigir que traffic.task/company corresponda ao finding/task corrente (ou revisão explícita do operador com trilha), derivar posse do tráfego no lookup e não persistir cópia durável sem escopo/expiração vinculada à origem.

### 26. [MÉDIA] Erro do alvo força passthrough permanente e cego por host

- **Fingerprint:** `h-trev-mitm-passthrough-target-triggered-permanent-unrecorded-traffic` · **Sink:** `traffic/traffic.go:416` · **Severidade:** medium×medium → MÉDIA · **Confiança:** medium
- **Causa-raiz:** Fallback fail-open por host aprendido a partir de erro remoto, persistido sem TTL/retry e sem telemetria obrigatória, em vez de falhar fechado ou retestar em janela curta.
- **Correção mínima:** Transformar passthrough em estado temporário com TTL/backoff e re-teste do MITM, emitir alerta/log estruturado por host, e exigir opt-in explícito do operador para passthrough persistente.

### 27. [MÉDIA] MITM usa SslInsecure hardcoded e aceita impersonação do upstream

- **Fingerprint:** `h-trev-mitm-ssl-insecure-upstream-target-impersonation` · **Sink:** `traffic/traffic.go:220` · **Severidade:** medium×high → MÉDIA · **Confiança:** high
- **Causa-raiz:** Configuração TLS do upstream trata verificação de certificado como desligável por desenho fixo, ignorando a cadeia de confiança do alvo.
- **Correção mínima:** Verificar o upstream por padrão contra o trust store do sistema/CA configurável, com pinning opcional por host; tornar modo inseguro opt-in explícito por alvo, sinalizado no tráfego gravado.

### 28. [MÉDIA] Contador de tentativas só roda após Bootstrap, deixando loops de crash pré-Bootstrap sem rollback

- **Fingerprint:** `h-update-bootstrap-attempt-counting-misses-prebootstrap-crashes` · **Sink:** `start.sh:77` · **Severidade:** low×high → MÉDIA · **Confiança:** medium
- **Causa-raiz:** Attempts é incrementado e persistido apenas em confirmOrRollback, alcançável somente se o processo novo executar até selfupdate.Bootstrap em main; não há contador no supervisor nem persistência anterior a flag.Parse/inits. Falhas em Bootstrap por ResolvePaths/marker ilegível também seguem sem contar.
- **Correção mínima:** Contar a tentativa no ponto mais cedo e confiável: persistir o incremento antes de flag.Parse/banner no início de run (respeitando o bypass de smoke), ou delegar a contagem ao supervisor start.sh/start.bat com contador persistido zerado somente após Settle. Tratar ResolvePaths falho e marker corrompido/ilegível como tentativa contada/falha de confirmação, acionando rollback após o limite em vez de Continue silencioso.

### 29. [MÉDIA] Rollback manual aceita artex.old sem piso de versão, hash ou expiração

- **Fingerprint:** `h-update-manual-rollback-indefinite-downgrade-old-binary` · **Sink:** `selfupdate/bootstrap.go:294` · **Severidade:** medium×high → MÉDIA · **Confiança:** high
- **Causa-raiz:** Caminho de rollback manual não carrega nem valida metadados de versão/hash/data do backup; a persistência de artex.old após settle é permanente até o próximo swap substituí-lo, sem qualquer janela ou piso.
- **Correção mínima:** Gravar junto ao backup versão, SHA256 e instante da instalação, verificados no rollback; recusar alvo abaixo de um piso de versão suportada/corrigida configurado no binário e expirar o backup após janela curta (por exemplo, dias) ou exigir step-up explícito com a versão/digest exibidos para exceções. Preferir reinstalar release assinada a ressuscitar binário antigo sem proveniência.

### 30. [MÉDIA] Apply e rollback de binário exigem apenas o JWT comum, sem step-up com senha

- **Fingerprint:** `h-update-single-jwt-no-stepup-apply-rollback` · **Sink:** `selfupdate/bootstrap.go:294` · **Severidade:** medium×high → MÉDIA · **Confiança:** high
- **Causa-raiz:** Rotas registradas como endpoints comuns sob o middleware JWT genérico e handlers sem nenhuma reautenticação/step-up, embora troquem o executável em disco e forcenejem restart; contrasta com authChangePassword, que exige a senha atual.
- **Correção mínima:** Exigir step-up nos dois handlers: aceitar apenas um token de step-up curto e escopado para update, emitido após reautenticar com a senha atual (padrão bcrypt já usado em authChangePassword), ou validar a senha no próprio POST. Exibir e exigir confirmação da versão/digest alvo antes de apply/rollback. Manter requireAuth como primeira camada.

### 31. [MÉDIA] Operadores instalam imagem por tag mutável :latest sem digest

- **Fingerprint:** `imagem-latest-tag-mutavel-sem-digest` · **Sink:** `install.sh:66` · **Severidade:** low×high → MÉDIA · **Confiança:** high
- **Causa-raiz:** Referência mutável por tag em vez de digest imutável nas fontes de instalação versionadas no repositório.
- **Correção mínima:** Pinar digest por release nos arquivos versionados (compose/.env) atualizados pela CI, ou verificar assinatura/digest da imagem baixada antes do primeiro start.

### 32. [MÉDIA] install.sh baixa e executa get.docker.com exibindo apenas o hash do próprio download

- **Fingerprint:** `install-docker-script-remoto-sem-digest` · **Sink:** `install.sh:37` · **Severidade:** low×high → MÉDIA · **Confiança:** high
- **Causa-raiz:** Verificação autorreferente (hash do próprio download exibido, sem valor esperado pinado) antes de executar script remoto privilegiado.
- **Correção mínima:** Remover curl|sh: instalar Docker via repositório oficial assinado; alternativa mínima é baixar versão pinada e conferir SHA256 esperado versionado, falhando fechado.

### 33. [MÉDIA] Juiz LLM: FailAction default allow transforma erro/timeout/veredito inválido em liberação

- **Fingerprint:** `judge-failaction-default-allow-on-error` · **Sink:** `guard/guard.go:110` · **Severidade:** medium×high → MÉDIA · **Confiança:** high
- **Causa-raiz:** defaultJudgeFailAction = "allow"; Judge mapeia err != nil e Action inválida para cfg.FailAction sem distinguishing falha de infraestrutura de um veredito allow do modelo.
- **Correção mínima:** Mudar defaultJudgeFailAction para "deny" (ou "ask") e exigir escolha explícita allow na UI; distinguir erro de infraestrutura de veredito allow, registrando a falha sem liberar a chamada.

### 34. [MÉDIA] Credenciais de proxy vazam no DTO de perfil LLM

- **Fingerprint:** `llm-proxy-credential-dto-leak` · **Sink:** `server/dto.go:632` · **Severidade:** medium×high → MÉDIA · **Confiança:** high
- **Causa-raiz:** DTO de leitura expõe campos de credencial de proxy sem omissão/mascaração equivalente à aplicada à api_key.
- **Correção mínima:** Omitir credenciais de proxy do DTO (devolver apenas host/porta e um indicador de senha configurada), aceitando segredo apenas na escrita.

### 35. [MÉDIA] Workflow de release por tag tem contents:write global em todos os jobs

- **Fingerprint:** `release-actions-por-tag-permissao-global` · **Sink:** `.github/workflows/release.yml:93` · **Severidade:** low×high → MÉDIA · **Confiança:** high
- **Causa-raiz:** Permissão excessiva no topo do workflow em vez de mínimo privilégio por job.
- **Correção mínima:** Mover contents:write exclusivamente para o job de publicação de release; declarar contents:read (ou {}) no topo e por job nos demais.

### 36. [MÉDIA] JWT aceito por ?token= em toda a API, não só em SSE

- **Fingerprint:** `sse-token-jwt-query-aceito-em-toda-api` · **Sink:** `server/auth.go:150` · **Severidade:** medium×high → MÉDIA · **Confiança:** high
- **Causa-raiz:** extractToken retorna r.URL.Query().Get("token") como fallback final sem distinguir método ou rota; requireAuth usa extractToken genericamente para todo o mux sob /api/, embora o comentário declare o query param apenas para conexões SSE.
- **Correção mínima:** Remover o fallback genérico por query: aceitar ?token= somente em GETs de stream SSE explicitamente listados (paths /stream e /events) e, preferencialmente, emitir token SSE curto e de uso único ou reutilizar cookie HttpOnly same-origin no EventSource; nunca aceitar query em rotas mutantes.

### 37. [MÉDIA] Timeout do watermark por task_id pula itens de ID baixo na fila

- **Fingerprint:** `timeout-watermark-by-task-id-skips-low-id` · **Sink:** `db/triggers.go:192` · **Severidade:** low×high → MÉDIA · **Confiança:** medium
- **Causa-raiz:** Uso do ID como proxy de tempo na fronteira de timeout do watermark, em vez do timestamp de enfileiramento/vencimento do próprio item.
- **Correção mínima:** Decidir expiração por due_at/enqueued_at de cada item, usando task_id apenas como desempate de ordenação; adicionar teste com IDs fora de ordem temporal.

### 38. [MÉDIA] Watermark da fila de triggers não é atômico: skip e replay entre crash/restart

- **Fingerprint:** `watermark-queue-nonatomic-skip-replay` · **Sink:** `server/server.go:85` · **Severidade:** low×high → MÉDIA · **Confiança:** medium
- **Causa-raiz:** Separação entre persistência do watermark e o efeito colateral (execução do agente) sem claim/commit conjunto nem idempotência da entrega.
- **Correção mínima:** Adotar claim atômico por item (status pendente→reivindicado com lease) e chave de idempotência na criação do turno, avançando o watermark somente após confirmação durável; reconciliar itens reivindicados expirados no restart.

### 39. [BAIXA] writeBody evidencia copiando tudo para .staging antes de checar tamanho/hash, sob lock global

- **Fingerprint:** `H10` · **Sink:** `evidence/store.go:83` · **Severidade:** medium×medium → BAIXA · **Confiança:** high
- **Causa-raiz:** Validação tardia combinada a serialização global: o código materializa o payload em disco antes de limitar leitura ou comparar tamanho/hash, e mantém o lock durante toda a cópia.
- **Correção mínima:** Ler com io.LimitReader(r, expectedLength+1), abortar e remover o staging no byte excedente, validar hash incrementalmente durante a cópia e reduzir o escopo do lock global (por exemplo, lock por hash/destino com escrita concorrente segura).

### 40. [BAIXA] DSN completa do PostgreSQL em argv/log no reset-password, contra a invariante do cabeçalho

- **Fingerprint:** `H11` · **Sink:** `reset-password.sh:184` · **Severidade:** medium×high → BAIXA · **Confiança:** high
- **Causa-raiz:** Passagem da DSN como argumento de linha de comando (e eco em diagnóstico) em vez de variável de ambiente segura, apesar da invariante escrita no cabeçalho do script.
- **Correção mínima:** Usar PGPASSWORD/PGPASSFILE (0600) ou libpq service file, remover eco da DSN e adicionar teste/grep de regressão proibindo DSN em argv/log no CI de scripts.

### 41. [BAIXA] Binds 0.0.0.0 nos scripts/compose fora do serviço principal expõem portas além do desenho

- **Fingerprint:** `H5` · **Sink:** `docker-compose.bench.yml:24` · **Severidade:** medium×medium → BAIXA · **Confiança:** high
- **Causa-raiz:** Defaults de bind em scripts auxiliares e no binário privilegiam alcance de rede em vez de loopback, sem aviso proporcional no fluxo de instalação.
- **Correção mínima:** Trocar defaults auxiliares para 127.0.0.1, exigindo opt-in explícito (flag/variável) para bind externo, com aviso no log de startup.

### 42. [BAIXA] Boot restaura breaker de endpoint antigo mesmo após mudança de endpoint/perfil

- **Fingerprint:** `boot-restore-breaker-after-endpoint-change` · **Sink:** `llmpool/health.go:97` · **Severidade:** low×medium → BAIXA · **Confiança:** high
- **Causa-raiz:** Chave de identidade do breaker é apenas profile_id, sem hash de endpoint/configuração relevante; restauração não invalida em mudança de destino.
- **Correção mínima:** Incluir hash do destino efetivo (base_url/provedor) na chave persistida ou invalidar o estado restaurado quando o destino difere do gravado.

### 43. [BAIXA] Nome de banco dinâmico em CREATE DATABASE sem escape de interrogação dupla

- **Fingerprint:** `db-create-database-dbname-quote-injection` · **Sink:** `db/db.go:126` · **Severidade:** low×medium → BAIXA · **Confiança:** high
- **Causa-raiz:** Interpolação textual do nome do banco em DDL de identificador, sem quoting de identificador (strings.ReplaceAll(name, "\"", "\"\"") ou pgx.Identifier), no único ponto que não pode usar bind parameter.
- **Correção mínima:** Citar o identificador com escape de aspas duplas (dobrar ") ou validar com allowlist [A-Za-z0-9_] antes de montar o DDL; preferir helper de identificador do driver quando disponível.

### 44. [BAIXA] marshalStringArray não escapa barra invertida no literal de array PostgreSQL

- **Fingerprint:** `db-marshalstringarray-backslash-array-literal` · **Sink:** `db/assets.go:749` · **Severidade:** medium×medium → BAIXA · **Confiança:** medium
- **Causa-raiz:** Serialização manual de array sem tratar backslash como caractere de escape do literal; aspas são dobradas, barras não.
- **Correção mínima:** Substituir o literal manual por bind de []string do driver; se o literal for inevitável, escapar backslash primeiro (\→\\) e depois aspas, com teste cobrindo backslash+aspas/espaços.

### 45. [BAIXA] UI/API Go sem headers globais anti-framing/sniffing

- **Fingerprint:** `go-ui-sem-headers-seguranca-clickjacking` · **Sink:** `server/webui_embed.go:43` · **Severidade:** low×medium → BAIXA · **Confiança:** high
- **Causa-raiz:** Handler() monta root mux sem middleware de security headers; webuiHandler serve arquivos com ServeFileFS sem setar headers; cors() só trata ACAO/methods/headers; writeJSON só seta Content-Type. Busca em server/ e web/src não encontra X-Frame-Options, frame-ancestors ou CSP.
- **Correção mínima:** Aplicar middleware global de security headers sobre UI e API: X-Frame-Options: DENY (ou SAMEORIGIN se framing próprio for necessário), Content-Security-Policy: frame-ancestors 'none', X-Content-Type-Options: nosniff em todas as respostas; validar assets do export estático.

### 46. [BAIXA] Pass-through por nome desconhecido permite confusão de identidade MCP

- **Fingerprint:** `h-platform-toolresolve-unknown-name-passthrough-mcp-identity-confusion` · **Sink:** `mcphttp/client.go:300` · **Severidade:** low×medium → BAIXA · **Confiança:** medium
- **Causa-raiz:** Identidade de tool é só o nome flat concatenado sem escape/length-prefix, usado como chave em ToolResolve (byKey[t.Name()]), serverTools e UnlockSet; nome desconhecido passa intocado sem qualquer verificação de proveniência.
- **Correção mínima:** Tornar a identidade injetiva: codificar servidor+tool com escape ou length-prefix (mesmo esquema nos transportes http/sse do repo e stdio do SDK ao atualizar), rejeitar nomes completos duplicados na montagem (fail-closed: descartar o gated duplicado) e carregar proveniência (serverID) ao lado do nome em serverTools/UnlockSet e no ToolResolve.

### 47. [BAIXA] Sufixo público privado (ex.: github.io) aceito como domínio de empresa

- **Fingerprint:** `h-scope-company-scope-private-public-suffix-as-domain` · **Sink:** `db/companies.go:522` · **Severidade:** medium×low → BAIXA · **Confiança:** medium
- **Causa-raiz:** db/company_scope.go:268 usa `icann && suf == d` como condição de rejeição; sufixos não-ICANN (privados) nunca satisfazem o primeiro operando e escapam, sendo gravados como domínio registrável (linha 271).
- **Correção mínima:** Rejeitar sempre que PublicSuffix(d) == d, independentemente da seção (remover o operando icann), alinhando o código ao comentário e à guardrail anunciada.

### 48. [BAIXA] Apply e rollback concorrem sem exclusão mútua sobre renames de binários

- **Fingerprint:** `h-update-apply-rollback-concurrent-swap-race` · **Sink:** `selfupdate/bootstrap.go:298` · **Severidade:** low×medium → BAIXA · **Confiança:** medium
- **Causa-raiz:** Ausência de exclusão mútua comum a apply, rollback manual e dos renames de swap: rollback não chama begin(), Rollback() usa nome temporário fixo Current.swap com Remove prévio, e não existe lockfile no diretório do executável.
- **Correção mínima:** Fazer rollback adquirir o mesmo slot de update (begin/finish) antes de snapshot/Rollback e devolver 409 se ocupado, cobrindo também o intervalo até o restart. Adicionar lock de arquivo no diretório do executável compartilhado por Stage, swap e Rollback para instâncias separadas e usar arquivo temporário único por tentativa em vez de Current.swap fixo, com renames tolerantes a falha.

### 49. [BAIXA] Secrets de instalação são montados em heredoc JSON cru sem escape

- **Fingerprint:** `install-heredoc-json-cru-config` · **Sink:** `install.sh:95` · **Severidade:** low×medium → BAIXA · **Confiança:** medium
- **Causa-raiz:** Interpolação textual de valores em JSON sem escape na escrita da configuração (heredoc), de modo que aspas/barras/quebras de linha do próprio segredo alteram a gramática do documento.
- **Correção mínima:** Gerar o JSON com ferramenta adequada (jq/python) a partir de variáveis, ou escapar aspas/barras/controles antes da interpolação, validando o resultado com parser antes de gravar.

### 50. [BAIXA] Pending órfão pós-restart continua decidível: sem sweep de startup, Resolve aceita registro sem waiter

- **Fingerprint:** `intercept-pending-orfaos-pos-restart-ainda-decidiveis` · **Sink:** `db/intercept_detail.go:87` · **Severidade:** low×low → BAIXA · **Confiança:** high
- **Causa-raiz:** Ausência de reconciliação lifecycle entre o estado em memória (pendingManager/channel) e o estado persistido: nenhum sweep marca pendings pré-restart como denied/interrupted, e ResolveIntercept valida apenas status='pending' no DB, sem verificar se ainda existe waiter vivo no processo.
- **Correção mínima:** Sweep de startup análogo a InterruptSideRequests: UPDATE intercept_pending SET status='denied'/interrupted WHERE status='pending' antes de restaurar tarefas; adicionalmente, Decide deve rejeitar ids sem waiter registrado no processo.

### 51. [BAIXA] Retries em camadas sem orçamento total amplificam custo/latência

- **Fingerprint:** `layered-retry-no-total-budget-amplification` · **Sink:** `server/engine.go:74` · **Severidade:** medium×medium → BAIXA · **Confiança:** high
- **Causa-raiz:** Cada camada retenta com seu próprio contador/política, sem propagação de um orçamento total (deadline/tentativas) pela cadeia.
- **Correção mínima:** Propagar deadline e orçamento de tentativas pela cadeia (contexto com contador compartilhado), documentando o teto efetivo e expondo contagem na telemetria.

### 52. [BAIXA] Breaker chaveado só por profile_id: editar endpoint/chave do perfil não reseta estado (runtime)

- **Fingerprint:** `llmpool-breaker-identidade-so-profile-id-edicao-nao-reseta` · **Sink:** `llmpool/health.go:47` · **Severidade:** low×medium → BAIXA · **Confiança:** high
- **Causa-raiz:** Identidade do breaker não inclui nenhum componente da configuração efetiva do destino; nenhum caminho de edição de perfil invalida o estado.
- **Correção mínima:** Invalidar o breaker do perfil em qualquer edição material (endpoint/chave/provedor/modelo) ou incluir hash da configuração efetiva na chave do estado.

### 53. [BAIXA] PoC/evidência sem escape rompe cerca Markdown no relatório gerado

- **Fingerprint:** `markdown-fence-breakout-poc-evidence` · **Sink:** `report/report.go:87` · **Severidade:** medium×medium → BAIXA · **Confiança:** high
- **Causa-raiz:** Abertura de fence com comprimento fixo sem escolher comprimento maior que qualquer sequência do conteúdo nem escapar sua ocorrência.
- **Correção mínima:** Escolher fence de comprimento maior que a maior sequência de crases do conteúdo (mínimo 3) ou escapar crases iniciais de linha, com teste cobrindo conteúdo contendo cercas.

### 54. [BAIXA] Campos sem escape quebram a estrutura do relatório Markdown

- **Fingerprint:** `markdown-structure-injection-unescaped-fields` · **Sink:** `report/report.go:84` · **Severidade:** medium×medium → BAIXA · **Confiança:** high
- **Causa-raiz:** Interpolação direta de campos livres em template Markdown sem função de escape por contexto.
- **Correção mínima:** Escapar metacaracteres Markdown dos campos livres por contexto (título, tabela, parágrafo) removendo quebras estruturais onde aplicável, com testes de regressão.

### 55. [BAIXA] Proxy do ambiente contorna o dial guard de IP nas notificações

- **Fingerprint:** `notify-proxy-dial-guard-bypass` · **Sink:** `notify/webhook.go:140` · **Severidade:** low×medium → BAIXA · **Confiança:** medium
- **Causa-raiz:** Guard implementado apenas como DialContext de conexão direta sobre um transport clonado que preserva os proxies do ambiente; via proxy, o DialContext enxerga o endereço do proxy e não o destino, sem validação prévia do host lógico antes do CONNECT.
- **Correção mínima:** Aplicar a política de destinos sobre o host lógico do webhook antes de usar o proxy (validação pré-CONNECT com resolução conferida), ou não herdar proxies do ambiente no transport de notificação — usando apenas proxy explicitamente configurado para notificações e tratando-o como fronteira confiável explícita.

### 56. [BAIXA] Webhook de notificação acessa rede RFC1918 (SSRF semi-cego) por configuração do operador

- **Fingerprint:** `notify-rfc1918-ssrf-semi-blind` · **Sink:** `server/notify_api.go:439` · **Severidade:** low×medium → BAIXA · **Confiança:** high
- **Causa-raiz:** Política de destino trata RFC1918 como permitido sem allowlist de hosts internos nem declaração explícita de que a rede privada é confiável para webhooks.
- **Correção mínima:** Bloquear RFC1918 por padrão em webhooks, liberando apenas hosts explicitamente allowlistados pelo operador com aviso de rede interna; não devolver corpo de resposta interna ao chamador.

### 57. [BAIXA] Lista exclude do pool é ignorada para o perfil padrão

- **Fingerprint:** `pool-exclude-ignored-for-default-profile` · **Sink:** `llmpool/pool.go:134` · **Severidade:** medium×medium → BAIXA · **Confiança:** high
- **Causa-raiz:** Ramo do perfil padrão retorna/usa o provedor sem aplicar a lista de exclusão aplicada aos demais perfis.
- **Correção mínima:** Aplicar o filtro exclude também ao perfil padrão na seleção; se todos forem excluídos, falhar fechado com erro acionável.

### 58. [BAIXA] Redact devolve a DSN bruta quando o parse falha, vazando segredo em erro/log

- **Fingerprint:** `redact-dsn-bruto-erro-parse` · **Sink:** `cmd/artex/main.go:109` · **Severidade:** low×high → BAIXA · **Confiança:** high
- **Causa-raiz:** Fail-open na redação: exceção/erro de parse devolve o segredo em claro em vez de aplicar máscara conservadora independente de parse.
- **Correção mínima:** No erro de parse, aplicar máscara textual conservadora (remover valor de password= e segmento ...://user:pass@...) ou devolver placeholder fixo, nunca o original.

### 59. [BAIXA] Change-password verifica senha atual com oracle distinto e sem nenhum throttle

- **Fingerprint:** `server/auth.go/change-password-old-password-oracle-no-throttle` · **Sink:** `server/auth.go:290` · **Severidade:** low×high → BAIXA · **Confiança:** medium
- **Causa-raiz:** A verificação de old_password em authChangePassword não compartilha o loginThrottler nem qualquer limite de tentativas: cada POST com token válido alcança bcrypt.CompareHashAndPassword e devolve oracle distinguível.
- **Correção mínima:** Aplicar o mesmo loginThrottler (por IP e, adicionalmente, por conta/token) antes de CompareHashAndPassword também em authChangePassword, registrando falhas e bloqueando com backoff após o orçamento gratuito; manter resposta uniforme para senha errada.

### 60. [BAIXA] Logout apenas limpa o cliente; JWT copiado permanece válido até expirar ou rotacionar a chave

- **Fingerprint:** `server/auth.go/no-server-side-logout-revocation` · **Sink:** `server/auth.go:138` · **Severidade:** low×high → BAIXA · **Confiança:** high
- **Causa-raiz:** Sessões JWT stateless sem revogação individual: signJWT emite apenas sub/exp/iat, verifyJWT confere somente assinatura e exp e não há endpoint de logout que invalide o token no servidor.
- **Correção mínima:** Adicionar revogação de sessão no servidor: endpoint de logout autenticado que registra o jti (ou um epoch de sessão por usuário) em denylist até a expiração, verificado em verifyJWT; incluir jti e iat na emissão. Alternativa de curto prazo: reduzir o TTL e documentar que a troca de senha é o único meio de revogação total.

### 61. [BAIXA] Sidequestions e juiz usam provider bare e contornam o circuit breaker do pool

- **Fingerprint:** `side-and-judge-bare-provider-bypass-breaker` · **Sink:** `llmpool/pool.go:172` · **Severidade:** medium×medium → BAIXA · **Confiança:** high
- **Causa-raiz:** Construção de cliente fora do pool quebra a invariante de que toda chamada ao provedor passa pelo breaker compartilhado.
- **Correção mínima:** Injetar o pool/breaker compartilhado também em sidequestion e juiz, ou registrar estado de breaker por destino consultado antes de qualquer chamada bare.

### 62. [BAIXA] Resumo por sidequestion multiplica custo por requisição sem teto agregado

- **Fingerprint:** `sidequestion-summary-cost-amplification-bounded-per-request` · **Sink:** `sidequestion/context.go:111` · **Severidade:** medium×medium → BAIXA · **Confiança:** high
- **Causa-raiz:** Ausência de orçamento agregado (soma de tokens/custo por conversa ou janela) ao redor de uma operação por-requisição paga; o teto existente é apenas por chamada.
- **Correção mínima:** Somar tokens/custo de resumos por conversa (e opcionalmente por usuário/janela), recusar com 429 gracioso ao exceder o orçamento e expor o consumo na UI.

## Itens que exigem validação (36)

Sem reprodução nesta run (sem sandbox de SO no host Windows e/ou dependência de modelo, SDK externo ou fato de implantação). Nenhum carrega severidade. Detalhamento, bloqueios e planos de validação em `NEEDS-VALIDATION.md`.

| Categoria do bloqueio | Qtd. | Fingerprints |
|---|---|---|
| Requer sandbox de SO para reprodução | 16 | `H3`, `csv-formula-injection-findings-export`, `h-archive-extract-absurd-caps-disk-memory-exhaustion`, `h-archive-extract-install-symlink-toctou-mode0777`, `h-archive-restore-sha-empty-and-lexical-path-validation`, `h-exec-script-tool-unbounded-output-and-timeout`, `h-files-skill-file-write-read-bypass-zip-size-caps`, `h-files-skill-overwrite-removeall-rename-race-with-agent-writes`, `h-files-workspace-upload-multipart-temp-files-not-removed`, `h-files-workspace-write-unbounded-and-upload-no-aggregate-quota`, `h-mcp-remote-sse-json-parsing-unbounded-memory`, `h-mcp-scopesentry-call-bypass-askuser-ingests-remote-scope`, `h-mcp-sse-announced-endpoint-receives-credential-headers`, `h-mcp-stdio-discovery-spawn-timeout-orphan-and-concurrency`, `llmpool-health-persist-forget-assincronos-ressuscitam-reset`, `sidequestion-snapshot-replay-after-key-proxy-rotation` |
| Outros | 2 | `artefato-linux-sem-binding-digest-docker`, `h-scope-company-scope-idna-normalization-diverges-from-asset-domainkey` |
| Comportamento de modelo/provedor | 13 | `asset-url-javascript-href-sem-allowlist-esquema`, `h-mcp-remote-tool-descriptions-unpinned-enter-model-context`, `h-platform-auto-delete-assets-by-host-global-irreversible`, `h-platform-auto-edits-visible-skill-to-unlock-attacker-mcp`, `h-upctx-chat-upload-content-read-by-bypass-agent`, `h-upctx-compaction-digest-launders-target-text-into-overview`, `h-upctx-mention-snapshot-user-role-disclaimer-only`, `h-upctx-target-traffic-to-blackboard-to-planner-worker-tools`, `h-upctx-worker-conclusion-trigger-steer-elevates-tool-output-to-instruction`, `judge-prompt-injection-via-tool-arguments`, `judge-reviewer-wired-after-restored-tasks`, `server-chat-handlers-unbounded-body-llm-amplification`, `target-content-to-autonomous-triggered-bash` |
| Depende do SDK norma (externo ao repositório) | 1 | `h-scope-company-scope-ipv4-mapped-ipv6-cidr-bypasses-v4-floor` |
| Fato de implantação/configuração | 4 | `judge-current-call-only-context-composition`, `server/auth.go/anonymous-init-claim-fresh-instance`, `server/auth.go/cookie-ambient-credential-no-origin-check`, `server/auth.go/login-throttle-remoteaddr-proxy` |

## Dependências (OSV)

Varredura OSV sobre `go.mod`/`go.sum` e `web/package-lock.json`: **828 pacotes (742 públicos), 1 advisory** — **GO-2026-6888** (CVE-2026-111497) em `github.com/andybalholm/brotli v1.2.1` (transitiva via `klauspost/compress`; correção na 1.2.7): alocação excessiva de memória ao descompactar brotli. **Alcancabilidade: inalcançável** — nenhum call site próprio descompacta brotli (apenas `zstd` de klauspost/compress e `bzip2` da stdlib; transports `net/http` stdlib com gzip). Ação: **monitorar** e atualizar oportunisticamente; nenhum achado criado em `findings.json`. Como nenhum advisory alcançável justificou leitura de fontes de dependências, nenhum pacote teve o código lido nesta run. Registro de lacuna: a extração local do zip-fonte do brotli falhou (`spawnSync unzip ENOENT`); a decisão de inalcançabilidade baseou-se nos call sites do repositório, não na fonte do pacote.

## Cobertura e limitações declaradas

- **128 candidatos** triados e decididos (confirmados/needs_validation/rejeitados); **34 unidades** no coverage ledger (30 do recon + 4 do coverage critic), validador verde.
- **Honestidade de cobertura:** a estimativa da skill (~164 agentes) não foi executada integralmente; os hunters foram agrupados (16 hunters por unidade/classe + passes lifecycle/history/entry-point/chain), adaptação registrada no Passo 0. Subagentes desta sessão têm shell/escrita e foram restritos **por prompt** a leitura/busca (sem shell, rede ou escrita no alvo) — limitação de isolamento declarada.
- **Sem sandbox de SO no Windows** (AppContainer/Job Object/limites indisponíveis): nenhuma execução do alvo foi feita. `confirmed` exigiu comportamento totalmente determinístico pelo fonte com principal, fronteira e recurso concretos; todo o restante virou `needs_validation` com bloqueio exato e plano de reprodução.
- **Fase 5 independente:** cada `confirmed` foi re-verificado contra o fonte por agente fresco; 5 registros foram convertidos a `rejected` (mecanismos inexistentes/descritos incorretamente, com motivo registrado) e dezenas de linhas foram corrigidas.
- **Deferred:** reprodução runtime dos 36 `needs_validation`; leitura de fontes de dependências (desnecessária após OSV+alcancabilidade); comportamento interno do SDK `norma` (externo, não vendorizado) além das bordas visíveis no fonte; configurações concretas da implantação (regras de guard/intercept, bindings, modelo/provedor).
- Não há `THREAT-MODEL.md` no repositório; o modelo de confiança assumido (operador único `ARTEX`, sem multi-tenancy) está em `architecture.md`.

## Hardening (além dos confirmados)

- Cifrar `api_key` em repouso (chave fora do banco) ou delegar a cofre externo; mascarar senhas em DTOs como já feito para a chave.
- `chmod 600` fail-closed na criação de `.env`/`config.json` (eliminar `|| true`) e rotação de `chmod` antes de gravar o segredo (umask 077).
- `MaxBytesReader` global no servidor HTTP e teto agregado de uploads/skills/workspace.
- `MultipartForm.RemoveAll()` após uploads multipart.
- Allowlist configurável de hosts para provedores LLM e webhooks; bloqueio de RFC1918 por padrão em destinos com credencial.
- Expiração/TTL e re-teste para passthrough do MITM; alerta estruturado por host.
- Limpeza de código morto do pacote `enrich` (helpers sem chamadores com SkipVerify).
- Pinning por digest das imagens referenciadas nos fluxos de instalação/atualização.
- Budget agregado de custo (tokens/chamadas) por conversa/janela para sidequestions, summaries e retries em camadas.

## Próximos passos

1. Aprovar, em etapa separada, a aplicação das correções mínimas (esta auditoria não alterou o fonte).
2. Reproduzir os 36 `needs_validation` em sandbox de SO segundo os planos de `NEEDS-VALIDATION.md` e promovê-los com evidência observada.
3. Atualizar `brotli` para a versão corrigida quando conveniente (monitoramento OSV).
4. Publicar os artefatos desta run (`REPORT.md`, `FINDINGS-DETAIL.md`, `NEEDS-VALIDATION.md`, `findings.json`, `coverage-ledger.json`, `architecture.md`) fora do repositório auditado.
