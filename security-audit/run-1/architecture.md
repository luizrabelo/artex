# Arquitetura — artex (run-1, six-phase, standard)

## 1. Produto, principais e recursos protegidos
Plataforma autônoma de pentest com LLM: backend Go monolítico, frontend Next.js embutível e PostgreSQL (`cmd/artex/main.go:1-3`).
Não há threat model no repo; atacante/implantação assumidos por esta auditoria: operador único confiável por desenho no caminho feliz, mas qualquer portador de JWT válido é admin total; conteúdo de alvos, respostas de ferramentas/MCP e saída de modelo são de menor confiança.
Principais: anônimo de rede; operador `ARTEX` (JWT HS256 7 dias, sem papéis); agentes LLM em `ModeBypass`; juiz LLM de interceptação; servidores MCP remotos/stdio; provedor LLM; processo local/GitHub (self-update). Recursos: credenciais (chave JWT, chaves LLM, segredos de MCP/notify), banco, workspace/skills, grafo de assets/findings, binário em execução.

## 2. Baseline comparável
Nenhuma baseline comparável com trade-offs de segurança descritos no fonte (apenas citações nominais em README/docs). Não usar como justificativa.

## 3. Stack e implantação visível
Go 1.26.3 (`go.mod:1-3`), pgx/PostgreSQL, SQLite (tráfego), SDK `norma`; React 19/Next.js 16 em `web/`. Build `go build -tags embedui`; Docker copia binário pré-compilado (`Dockerfile:39-45`), compose com portas só loopback e volumes `./data`/`./skills` (`docker-compose.yml:36-53`). Sem `vendor/`; builds offline dependem de cache local. Execução do alvo: nenhuma sandbox de SO disponível no host Windows (recon 1d) — somente leitura de fonte; sem rede externa aos artefatos.

## 4. Superfícies de entrada e caminhos fonte→sink
- HTTP `/api/*` sob `cors(requireAuth(mux))`, UI pública na raiz (`server/server.go:943-951`); ~258 rotas. Auth isenta só `/api/auth/*` e `/api/health` (`server/server.go:661-668`).
- Agentes/LLM: contexto de tarefa/grafo, menções expandidas, triggers, outputs de tools (alvo/MCP/arquivos) entram no modelo; tools executam no processo.
- Arquivos: workspace CRUD/upload, skills CRUD + ZIP, chat upload, task archives tar.zst, evidence/traffic blobs.
- MCP: HTTP/SSE remoto e stdio filho; ScopeSentry via MCP.
- Saída: proxy MITM de tráfego, enrich DNS/HTTP, notify webhooks/SMTP, provedores LLM, GitHub self-update.

## 5. Fronteiras de confiança e controle mais forte visível
- JWT gate global em `/api/*` (`server/auth.go:153-172`); senha bcrypt + throttle por `RemoteAddr` (`server/auth.go:310-388`); CORS allowlist exata (`server/server.go:3912-3953`).
- Escopo de tarefa/empresa-alvo limita consultas do agente (`db/task_scope.go:103-220`, `db/company_scope.go:216-272`), mas o próprio agente pode alargar o escopo da tarefa (`agent/tools_insert.go:432-486`).
- Guard/intercept no `PreToolUse` é política configurável e fail-open por desenho quando sem regra/juiz (`guard/guard.go:58-104`); não é fronteira inviolável.
- Self-update: repo fixo, allowlist HTTPS, SHA256SUMS obrigatório, caps 512MiB — integridade sem assinatura (`selfupdate/github.go:12-94`, `selfupdate/stage.go:50-130`).
- Notify: dial guard anti-SSRF (`notify/http.go:19-60`); custom tool http não tem guarda equivalente.

## 6. Caminhos iniciais no repo
`server/` (API/auth/customtool/workspace/skills/update/intercept), `agent/`, `db/`, `traffic/`, `evidence/`, `mcphttp/`, `selfupdate/`, `notify/`, `config/`, `cmd/artex/`, `web/src/`, scripts e `.github/workflows/release.yml`.

## 7. Cobertura prévia
Nenhuma auditoria anterior compatível localizada. `prior_status: none` em todas as unidades.

## 8. Threat model do repositório
Ausente. Nenhuma entrada Wanted/Not wanted/Validation; invariantes declarados em docs são verificados pela lente de histórico da skill na passada cross-unit (advise: 22 invariantes declarados, 2 commits de correção).

## 9. Companheiros selecionados (por fronteira visível)
WEB-PROTOCOL-AND-AUTH (JWT/CORS/SSE), DATA-ISOLATION-AND-LIFECYCLE (escopo, sessões, restore), AI-AND-LLM (agentes, tools, juiz, MCP), SUPPLY-CHAIN-AND-RELEASE (update/CI/docker), CLIENT-SIDE (token no browser), RESOURCE-EXHAUSTION-AND-AVAILABILITY (limites de corpo/arquivos), PROTOCOLS-RPC-AND-MESSAGING (MCP). Exclusões por unidade ficam no ledger com motivo no fonte.

## 10. Contexto fora do repo
Nenhum diretório de repositório emissor de tokens foi autorizado/nomeado — o JWT é emitido pelo próprio artex. Dependências: consulta OSV aprovada pelo dono; fontes de pacotes críticos somente após recomendação do merge (máx. 5) e aprovação.
