# Recovered Cloudflare Worker sources (disaster-recovery copy)

Copied on 12 Dec 2026 from the live Cloudflare account (read-only "get worker code"), because these Workers were deployed from folders on the PC that are in no git repository. If the PC or the Cloudflare account is lost, this is the copy to rebuild from.

| Worker | What it does | What is here |
|---|---|---|
| paperclip-hub | Proxy in front of the Paperclip board (paperclip-mcp host); queues new-task POSTs to the edge hub when the board is unreachable | bundle + original `src/index.js` from the source map |
| josh-mcp-gateway | Cloud MCP gateway (mail, RAG, Zotero, PC door) for cloud agents | bundle + original `src/*.ts` from the source map |
| openclaw-crosswalk-relay | OpenClaw to Crosswalk relay | bundle only (no source map deployed) |
| josh-tail-monitor | Tail consumer for Worker crash reports | original `src/index.ts` from the source map |
| josh-mcp-broker / -comms / -control | Split MCP servers | own `src/` and `shared/` from the source maps (third-party `node_modules` left out) |

Notes
- Not byte-exact for paperclip-hub, openclaw-crosswalk-relay and josh-tail-monitor: their code came back inline and was transcribed. Treat them as a reference to rebuild from, and diff against the next deploy.
- No wrangler config, bindings or secrets are included. Secret scan found no credential literals (secrets are read from Worker bindings). The only patient-data-like strings are the redaction regexes in `shared/edge-client.ts`.
- `ward-flow-private-phone-review` is deliberately not copied here (app assets, belongs with Ward Flow).
- Nothing here is built or deployed by CI. The source of truth stays the deployed Worker until each one gets its own proper project folder.
- Refresh: re-run "get worker code" for each Worker after any deploy, or better, move each Worker's real project folder into this repo.
