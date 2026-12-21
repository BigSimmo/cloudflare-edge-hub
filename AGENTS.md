# Cloudflare Edge Hub project instructions

This is the `BigSimmo/cloudflare-edge-hub` repository for the `josh-edge-hub` Cloudflare Worker (`edge.joshsimpson.me`), along with `a13-c115/` and `recovered-workers/`. `CLAUDE.md` and `GEMINI.md` import this file.

## Repository layout and authority

- **Default branch:** `phaseA-estop`. Open pull requests against `phaseA-estop`.
- **Canonical domain & config:** `cloudflare.config.ts` binds `josh-edge-hub` to `edge.joshsimpson.me` with `workersDev: false` and `PAPERCLIP_PUBLIC_URL` set to `https://paperclip-mcp.joshsimpson.me`. Do not re-enable `workersDev: true` or point production URLs back to retired `*.workers.dev` subdomains without owner approval.
- **Host hierarchy:** Shared working rules, ESTOP, and owner hard lines load from the host's global adapter (`ai-rules`). Never weaken or bypass them here.
- **Colab for heavy compute:** OCR, embeddings, index rebuilds, and big batch jobs go to Colab when meaningfully faster. How to run it and the cloud-agent route are in `skills/colab-operator/SKILL.md` in https://github.com/BigSimmo/ai-rules (pointer only; the rules live there).
- **Project isolation:** Keep `cloudflare-edge-hub` separate from `PsychSift`, `Ward-Flow`, `Caring-contacts`, and `Communication`. Do not add Supabase connectors, clinical databases, or real patient data to this worker.

## Hard safety boundaries

- **No live deploys without explicit owner approval:** Never run `npm run deploy`, `cf deploy`, `wrangler deploy`, or mutate live Cloudflare Workers, KV, D1, R2, Queues, Access policies, or Secrets Store bindings without Josh's explicit approval in the acting chat.
- **No secrets or PHI in Git:** Never commit API tokens, Cloudflare Access credentials, webhook secrets, private keys, or patient-identifiable data. Runtime secrets stay in Cloudflare Secrets / Secrets Store (`SS_*` bindings).
- **Guard & ESTOP integrity:** Treat `src/estop.ts`, `src/security.ts`, `src/clientPolicy.ts`, and `.github/workflows/` as high-scrutiny safety surfaces; never weaken auth, fail-closed ESTOP checks, or secret/PHI redaction.

## Git and verification

- Before writing, verify your checkout path, branch, and remote (`BigSimmo/cloudflare-edge-hub`). Use an isolated worktree under `D:\Worktrees` for feature work.
- **Never push directly to `phaseA-estop` or `main`**, and **never force-push** or bypass hooks (`--no-verify`).
- Before pushing code changes, run `npm run typecheck` and `npm test` (matching `.github/workflows/ci.yml`) and report exact fresh results.
