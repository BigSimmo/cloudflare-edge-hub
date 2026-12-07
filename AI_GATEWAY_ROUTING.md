# AI Gateway Routing (`josh-ai-gateway`)

**Scope Hard Line:** `josh-ai-gateway` is strictly for **non-clinical apps, tooling, and scripts**. WA Health background mail triage remains on Hermes's existing Codex route and must **never** be routed through AI Gateway or external cloud providers.

## Gateway Configuration

- **Account ID:** `3595a7fd319d3f70688957006273406a`
- **Gateway ID:** `josh-ai-gateway` (`internal_id`: `463dd46a-ab20-4970-81af-34da6392221d`)
- **Base URL:** `https://gateway.ai.cloudflare.com/v1/3595a7fd319d3f70688957006273406a/josh-ai-gateway`
- **Compat Endpoint (OpenAI-compatible):** `.../compat/chat/completions`
- **Authentication:** `authentication: true` — clients must pass `cf-aig-authorization: Bearer <CF_AIG_TOKEN>` (plus provider auth if calling a direct provider endpoint).
- **Caching:** `cache_ttl: 300` seconds (`cache_invalidate_on_update: true`), observable via the `cf-aig-cache-status` response header (`MISS` -> `HIT`).
- **Rate Limiting:** `60` requests per `60` seconds (`sliding` window).
- **Retries (gateway-level):**
  - `retry_max_attempts`: `3`
  - `retry_delay`: `500` ms
  - `retry_backoff`: `exponential`

## Dynamic Routes

Clients invoke Dynamic Routes via `/compat/chat/completions` with `"model": "dynamic/<route-name>"`.

### 1. `dynamic/non-clinical-default` (ID: `bff1c0e1-c5ca-4ce5-b393-ade11bf00ed0`)
Primary non-clinical text generation route with automatic fallback across Workers AI models (no external paid provider spend by default):

1. **Primary:** `workers-ai` / `@cf/ibm-granite/granite-4.0-h-micro` (`timeout: 15000ms`, `retries: 2`)
2. **Fallback 1:** `workers-ai` / `@cf/meta/llama-3.3-70b-instruct-fp8-fast` (`timeout: 25000ms`, `retries: 2`)
3. **Fallback 2:** `workers-ai` / `@cf/zai-org/glm-4.7-flash` (`timeout: 25000ms`, `retries: 1`)

### 2. `dynamic/non-clinical-fallback-probe` (ID: `464437ea-3c40-4ea5-912f-848428ea25cd`)
Verification route whose primary node intentionally targets deprecated `@cf/meta/llama-3.1-8b-instruct` (`HTTP 410`) and automatically falls back to `workers-ai` / `@cf/ibm-granite/granite-4.0-h-micro`.

### Multi-Provider BYOK / Universal Fallback Extension
To extend `non-clinical-default` across external providers (OpenAI / Anthropic / OpenRouter), bind the provider key in Secrets Store (`josh-shared-secrets`) via:

```powershell
cf ai-gateway gateways providers create josh-ai-gateway --provider-slug openai --alias default --default-config true --secret-id <SECRET_ID>
```

and insert a `type: "model"` node with `"provider": "openai"` (or `"openrouter"`) ahead of the `workers-ai` fallback nodes, or POST an ordered array to the AI Gateway Universal Endpoint (`/v1/<account_id>/josh-ai-gateway`).

## Verification

Run the live smoke test (cache `MISS -> HIT` + live fallback probe):

```powershell
pwsh -NoProfile -ExecutionPolicy Bypass -File C:\Users\joshs\Tools\cloudflare-edge-hub\scripts\test-ai-gateway.ps1
```
