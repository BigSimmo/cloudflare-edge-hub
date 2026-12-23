# Telegram bots relay

One private Telegram bot each for the cloud Grok Bot, Dot, and Claude on a second account. Its own Worker (`josh-telegram-bots`), separate from the hub.

- Only the owner's Telegram account, in a private chat, gets a response.
- Grok: webhook routine. Claude: routine API trigger (each message starts a new session, with the last 12 messages included). Dot: MCP Events subscription.
- Answers return through `/reply` (two-hour, single-message token) or the `telegram_reply` tool at `/<bot>/mcp`. Connector sign-in is confirmed by a code sent to the owner's own bot chat.
- Checks the hub's public overall stop on every message and answer, and counts "can't tell" as stopped. It can't see stops set for one assistant only.
- Every ten minutes it links any bot that has a code and no webhook. It never replaces a webhook another service set.
- Typed messages, plus the caption of a photo, file or voice note (the attachment itself isn't passed on).
- 👀 when an assistant takes a message, "typing…" while it works, 👍 once the final answer is in.
- Progress notes (`final: false`) edit one message in place; the final answer deletes it.
- Answers can use `format: "markdown"` (sent as Telegram HTML, falling back to plain text if Telegram refuses it).
- A final answer can carry up to 6 quick-reply `buttons`. A tap goes back to the assistant as Josh's next message, through the same stop check and patient filter. Typing still works; buttons are never required.
- A failed hand-off offers a Try again button.
- Menu: `/status`, `/waiting`, `/new`, `/help`. The cron adds button taps (`callback_query`) to a bot this relay already owns and refreshes the menu once per `MENU_VERSION`; it still never touches a bot another service owns.

Secrets (Cloudflare only): `RELAY_SECRET`, `GROK_BOT_TOKEN`, `DOT_BOT_TOKEN`, `CLAUDE_BOT_TOKEN`, `GROK_WAKE_URL`, `GROK_WAKE_KEY`, `CLAUDE_FIRE_URL`, `CLAUDE_FIRE_TOKEN`.

Check: `npx tsc --noEmit -p telegram-bots` and `node --import ./test/mock-cf-workers.mjs --test telegram-bots/test/*.test.ts`.

Undo: delete the Worker. To unlink a bot first, call Telegram's `deleteWebhook` for it.
