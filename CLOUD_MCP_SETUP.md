# Cloud MCP Setup — `josh-edge-hub`

This guide wires `https://edge.joshsimpson.me/mcp` into **Hermes Cloud** and **OpenClaw Cloud** using `${EDGE_HUB_TOKEN}` without storing any plaintext secrets in config files.

## Pre-flight Status (Hermes Cloud Read-Only Check)

Checked on Hermes Cloud (`dispatch-cloud.ps1 -Session cloud-ops`, read-only):
- `EDGE_HUB_TOKEN` is **not** currently present in the Hermes Cloud shell, gateway environment, or `/opt/data/.env`.
- `/opt/data/config.yaml` already uses `mcp_servers.<name>` entries with `url`, `headers`, `enabled`, `timeout`, `connect_timeout`, and `tools`.
- OpenClaw Cloud runs on a separate host (not present on the Hermes Cloud host).

---

## 1. Hermes Cloud (`/opt/data/.env` + `/opt/data/config.yaml`)

1. Set `EDGE_HUB_TOKEN` in `/opt/data/.env` on Hermes Cloud (value from Windows Credential Manager `HermesSecrets/CLOUDFLARE_EDGE_HUB_TOKEN` or 1Password; never paste tokens into prompts or git).
2. Add the following entry under `mcp_servers:` in `/opt/data/config.yaml` via Hermes Cloud's `self-heal-begin` guard:

```yaml
mcp_servers:
  edge_hub:
    url: "https://edge.joshsimpson.me/mcp"
    enabled: true
    lazy: true
    timeout: 30
    connect_timeout: 15
    headers:
      Authorization: "Bearer ${EDGE_HUB_TOKEN}"
```

> **No `workers.dev` fallback:** `cloudflare.config.ts` sets `workersDev: false`, so the old `josh-edge-hub.joshsimpson.workers.dev` URL no longer serves the hub. Always use `https://edge.joshsimpson.me/mcp` (the config also binds `hub.joshsimpson.me`).

---

## 2. OpenClaw Cloud (`openclaw.json`)

1. Ensure `EDGE_HUB_TOKEN` is exported in the OpenClaw gateway environment / `.env`.
2. Add the `edge_hub` MCP server entry in `openclaw.json`:

```json
{
  "mcp": {
    "servers": {
      "edge_hub": {
        "transport": "streamable-http",
        "url": "https://edge.joshsimpson.me/mcp",
        "headers": {
          "Authorization": "Bearer ${EDGE_HUB_TOKEN}"
        }
      }
    }
  }
}
```

---

## 3. Local Windows Clients (Already Wired)

- **Antigravity:** `C:\Users\joshs\.gemini\config\mcp_config.json` -> `edge-hub` via `C:\Users\joshs\.gemini\config\launch-edge-hub-mcp.mjs` (reads `HermesSecrets/CLOUDFLARE_EDGE_HUB_TOKEN` from Windows Credential Manager at runtime).
- **Codex:** `C:\Users\joshs\.codex\config.toml` -> `[mcp_servers.edge_hub]` via the same zero-secret launcher.
- **Override endpoint for testing:** pass `--url <mcp-url>` or set `EDGE_HUB_MCP_URL` (the default is `https://edge.joshsimpson.me/mcp`; `workers.dev` is disabled).
