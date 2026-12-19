# Central hub v1 (status page + agent check-ins)

Agreed by josh on 19 Dec 2026 ("Yes to all recommendations" on the central hub design). Read-only for people.

## Pages
- `https://hub.joshsimpson.me/` (and `/hub` on `edge.joshsimpson.me`): the hub page. Cloudflare Access JWT (same `ACCESS_AUD`; a separate Access app would have a different AUD and break Access sign-in) or the Edge Hub bearer token. Fails closed (401) without either.
- `GET /hub-api/summary`: the JSON behind the page (refetched every 60 s). Counts and states only today: no mail text, patient details or secrets.
- PWA assets: `/manifest.webmanifest`, `/icon.svg`, `/apple-touch-icon.png` (public, no data; iOS fetches them without cookies) and `/sw.js` (same auth as `/hub`). Served on both hosts. The page code lives in `src/hubPage.ts`, PWA assets in `src/hubPwa.ts`.
- Views not wired yet (calendar, mail, Todoist, subscriptions, keys, Drive, Notion, library, agent talk) show "Not connected yet" with what they will show.
- On `hub.joshsimpson.me` nothing else on this Worker is reachable (`/`, `/hub`, `/hub-api/summary`, `/health`, `/manifest.webmanifest`, `/sw.js`, `/icon.svg`, `/apple-touch-icon.png` only; all other paths 404).

## Privacy rules (josh, 19 Dec 2026 14:57 AWST)
- Personal and project mail and calendar detail may be shown live on the dashboard but are NEVER stored.
- Work calendar titles and shift times may be shown.
- WA Health mail NEVER appears on the dashboard.
- No secrets, no patient details, read-only (no action buttons).

## Install on iPhone (PWA)
1. Open `https://hub.joshsimpson.me/` in Safari and sign in once with your Cloudflare Access passkey.
2. Tap Share, then Add to Home Screen, then Add. It opens full-screen as "Hub".
3. If it shows signed out later, open it and sign in again; the page and icon are cached, status data is always fetched live (never cached).

## Check-ins
`POST /api/checkin` (Bearer `EDGE_HUB_TOKEN`) or MCP tool `edge_checkin`. One row per id in D1 `agent_checkins`, overwritten each time (no growth; max 200 ids).

```json
{"agent":"hermes-cloud","kind":"agent","lane":"system","status":"ok","interval_min":15,
 "host":"nous-fly","version":"2026.12.18","rules_version":"787f7fa",
 "rules":{"global-rules.md":"a1b2c3d","SOUL.md":"9f8e7d6"},"note":"short status only"}
```
- `kind`: agent | host | timer (agent tiles), service | connection (Connections tile), source (canonical rules).
- Stale = no check-in for 2 x `interval_min`.
- Rules alignment compares each agent's `rules` hashes with the check-in `agent:"ai-rules", kind:"source"` (posted from ai-rules main). Short git blob/sha256 prefixes, 7-64 hex.
- The note is refused (422) if it looks like a patient number next to a name; secrets are redacted.
- Check-ins are not blocked by ESTOP (they observe, they do not act).

## Deploy (live change: backup, undo, verify)
1. Note the current version: `npx wrangler deployments list --name josh-edge-hub` (undo = `npx wrangler rollback <that version id>`).
2. Add `hub.joshsimpson.me` as a second public hostname on the existing Access application for `edge.joshsimpson.me` (keeps the same `ACCESS_AUD`), josh's email only. Do this BEFORE deploy so the hostname is never open.
3. `npm run deploy` from the merged `phaseA-estop`.
4. Verify: `curl -sI https://hub.joshsimpson.me/` redirects to Access sign-in; `curl -s https://hub.joshsimpson.me/mcp` is 404/Access; one test check-in via bearer shows on the page.

## Hub v3 (JOSA-942): Rules check, Docs, extras
Pages (read-only): `Rules check`, `Docs`, `Open threads`, `Weekly review`. JSON: `GET /hub-api/v3` (counts, paths, statuses only).

### Rules check
- Families: Core rules; Decisions & permissions; Guards; Agent files; Skills; Tool settings; Registry; Project rules; Josh's Claude preferences (manual tick). The file list is generated from the GitHub tree of `BigSimmo/ai-rules` (path matchers in `src/hubRules.ts`), plus any extra keys an agent reports (e.g. `instr-<agent>` for per-agent Paperclip instructions). Registry (JOSA-930) files appear under "Registry"; nothing is duplicated.
- Four checks per file per agent: present, current (agent hash is a prefix match of the GitHub blob sha), working (daily guard self-test, guards + tool settings only), consistent (weekly contradiction read).
- Agents post: `POST /api/checkin` with `rules: {"<path>": "<short git blob sha>"}` (now up to 160 files, keys may contain `/`); `POST /api/rules-check {agent, check: "working"|"consistent", results: {"<path>": "pass"|"fail"}, detail?}`; `POST /api/rules-manual {key, label, ticked}`. All Bearer. Results go stale after 36 h (working) / 8 days (consistent).
- Popup per file: source version, who holds it, how long it has differed (`rule_drift`, kept by the 5-minute cron), and "repair under way" when an open Paperclip task is titled `[rules-drift:<agent>]`.
- **Source pull needs josh's yes.** The cron pulls the tree with a read-only GitHub token held on Cloudflare (`GITHUB_RULES_READ_TOKEN` Worker secret, or Secrets Store binding `SS_GITHUB_RULES_READ_TOKEN`). It is NOT a GitHub secret and nothing in this repo creates it. No token = "Waiting for source" and no GitHub call is made. `POST /api/rules-refresh` forces a pull.

### Docs
- Six shelves: GitHub, Notion (manual generated from GitHub), Claude Docs, Paperclip, memory, Drive. `POST /api/docs {id, shelf, title, owner, last_verified?, review_by, link?, source_path?, source_sha?}` (Bearer). Titles are patient-checked; no content is stored.
- Notion docs with `source_path`/`source_sha` show "Behind source" when the GitHub blob has changed.
- Overdue docs open ONE Paperclip task "Docs review overdue: N documents" (hourly check; deduped against an open task with that title and a 24 h KV marker written before the create).

### Extras
Open threads (owners shown only if Paperclip returns them), weekly one-page review, "what breaks if this is down" in connection popups (unknown = "Not connected yet"). Pending prompts, shift mode and token+cost per agent have no data source yet and show "Not connected yet".

Deploy: as v1 (backup, `wrangler rollback` undo, verify `/hub-api/v3` returns 401 without Access/bearer). D1 tables are created on first use (`CREATE TABLE IF NOT EXISTS`); undo needs no schema change.

## Daily registry checks (JOSA-951)

Generate the private input with `python -B registry/build.py hub-checks` from
the reviewed estate registry and supply it as `HUB_REGISTRY_CHECKS` at
deployment. The existing 09:00 Perth daily cron runs without any new trigger.
An unset input leaves the check idle. Expiry reminders use stable 30- and
14-day keys for each expiry date. A reconnect or version task has one
stable key per registered identity. Missing expected versions and stale
check-ins do not generate a drift task.

The Paperclip, public clinical library and Outlook probes make read-only calls with
the existing bindings. The Outlook probe runs the store-list tool and retains only
the probe status. Other connection IDs show as unconfigured until
they have a supported read-only probe. Task creation requires the dedicated
Paperclip alerts credential and service binding. The summary shows the
Perth check date and unconfirmed task writes. The daily job observes ESTOP.
