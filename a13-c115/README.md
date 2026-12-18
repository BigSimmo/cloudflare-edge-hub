# A13 (`L2-23`) & C115 (`L2-24`) — Read-Only Remote MCP Workers & Portal

- **Status:** PR `#3` ready for review (`L2-23` live read-only Edge Hub `GET` bindings + `L2-24` fail-closed per-client scoping).
- **Standard:** Stateless `createMcpHandler` (`agents/mcp` + `@modelcontextprotocol/sdk`), zero deprecated `McpAgent`.
- **Tooling baseline** — From this directory run `npm ci --ignore-scripts --no-audit --no-fund` once, then `npm run typecheck --workspaces`. The three Workers share this lockfile and use the root project’s pinned tool versions.

## Hard Lines Enforced

1. **Read-only by default (`D13` / `L1.15`):** Every registered MCP tool across `mcp-control`, `mcp-comms`, and `mcp-broker` is strictly read-only (`readOnlyHint: true`, `destructiveHint: false`). `edge-client.ts` enforces strict HTTP `GET`-only requests against an explicit allowlist of `josh-edge-hub` routes.
2. **Cloudflare Access & Client Scoping Fail-Closed:** Every Worker rejects missing/invalid `Cf-Access-Jwt-Assertion` headers (`401`/`403`), verifies the RS256 signature and the Worker’s application audience, resolves service-token profiles from signed `claims.common_name` via non-secret `SERVICE_TOKEN_CLIENT_MAP`, rejects token/header conflicts (`403`), fails closed on unresolved/unmapped `.access` tokens (`403 unknown_client_profile`), filters `tools/list` per resolved client, and enforces `tools/call` + `ALWAYS_DENIED_TOOLS` (`edge_pc_cmd_enqueue`, `patient_lookup`).
3. **Zero PHI / Zero Secrets / Zero WA Health Mail / Zero B3:** `edge-client.ts` scrubs secrets and S1a-calibrated PHI patterns from upstream Edge Hub payloads and fails closed (`502`) on split/co-occurring PHI.
4. **PC-Dependent Tools Stay on PC:** Outlook Draft-Only (`:8742`), local Clinical RAG (`:8748` / `:8746`), and Zotero (`:8744`) remain on the PC.

Set each Worker’s `ACCESS_AUD` to its Cloudflare Access application audience before deployment. Access identity must be present in the signed assertion. The unauthenticated `GET /health` response stays limited to service status.

## Layout

- `workers/shared/guard.ts` — Fail-closed Access JWT validation, `SERVICE_TOKEN_CLIENT_MAP` client resolution, `tools/call` guardrails, and per-client allow-lists.
- `workers/shared/edge-client.ts` — Strict `GET`-only Edge Hub client (Service Binding `EDGE_HUB` and/or `EDGE_HUB_CF_CLIENT_ID` / `EDGE_HUB_CF_CLIENT_SECRET`), secret/PHI scrubbing, and structured `502`/`503` fail-closed errors.
- `workers/mcp-control/` — Read-only estate health, ESTOP v2, monitor, dead-man, and prod-window status (`josh-mcp-control`).
- `workers/mcp-comms/` — Read-only operational webhooks, guideline watchers, and non-PHI comms status (`josh-mcp-comms`).
- `workers/mcp-broker/` — Read-only agent routing, Q75 manifest, queue backlog, and workflow effect-status inspection (`josh-mcp-broker`).
- `c115-portal/` — Declarative C115 MCP Server Portal config (`portal-config.json`), policy helpers (`policy.ts`), and deploy checklist (`deploy-checklist.md`).
- `q75-manifest-entry.json` — Q75 manifest registration entries for the 3 A13 servers.
