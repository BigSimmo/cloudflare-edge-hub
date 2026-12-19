# Central hub v1 (status page + agent check-ins)

Agreed by josh on 19 Dec 2026 ("Yes to all recommendations" on the central hub design). Read-only for people.

## Pages
- `https://hub.joshsimpson.me/` (and `/hub` on `edge.joshsimpson.me`): the hub page. Cloudflare Access JWT (same `ACCESS_AUD`; a separate Access app would have a different AUD and break Access sign-in) or the Edge Hub bearer token. Fails closed (401) without either.
- `GET /hub-api/summary`: the JSON behind the page (refetched every 60 s). Counts and states only today: no mail text, patient details or secrets.
- PWA assets: `/manifest.webmanifest`, `/icon.svg`, `/apple-touch-icon.png` (public, no data; iOS fetches them without cookies) and `/sw.js` (same auth as `/hub`). Served on both hosts. The page code lives in `src/hubPage.ts`, PWA assets in `src/hubPwa.ts`.
- Views not wired yet (calendar, mail, Todoist, subscriptions, keys, Drive, Notion, library, agent talk) show "Not connected yet" with what they will show.
- On `hub.joshsimpson.me` nothing else on this Worker is reachable (`/`, `/hub`, `/hub-api/summary`, `/health`, `/manifest.webmanifest`, `/sw.js`, `/icon.svg`, `/apple-touch-icon.png` only; all other paths 404).

## Estate inventory

Structure shows the generated estate inventory inside the existing authenticated summary.
Agent records join check-ins by ID; entries without a check-in show that explicitly.

The snapshot in `src/estate-registry.generated.json` was built from agent-estate
revision `b6472240fec9f9b1fd7a78bd8a9f24650cdf0552`. To refresh it, use a clean
checkout of the reviewed registry revision and run:

```sh
python /path/to/agent-estate/registry/build.py dashboard --output src/estate-registry.generated.json
```

Record the new revision here and include the generated change in the same PR.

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
