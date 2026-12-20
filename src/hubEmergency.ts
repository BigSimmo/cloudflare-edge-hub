/**
 * Offline emergency card text. Static, no secrets, no codes, no personal details.
 * One source: the page popup (hubPage.ts) and the service worker's offline fallback (hubPwa.ts) both render it.
 */
export const EMERGENCY_TITLE = "If things are down";
export const EMERGENCY_STEPS: ReadonlyArray<readonly [string, string]> = [
  ["Sign in to 1Password", "Use the 1Password app or website. If a device is lost or locked out, use the printed Emergency Kit to get back in."],
  ["Lost-phone recovery", "On a trusted device, follow the lost-phone recovery steps in 1Password. Report that your phone is lost so the agents can rotate every agent key."],
  ["Check the hub's own status", "Open https://hub.joshsimpson.me/health. A reply means the hub is up; no reply means the hub or your connection is down."],
  ["Stop agents if unsure", "If an agent is misbehaving, turn ESTOP on from the Edge Hub. Do not deploy anything while things are down."],
  ["Nothing here changes anything", "This hub is read-only. Fixes happen in Paperclip, GitHub or Cloudflare after you sign in."],
];
export const EMERGENCY_FOOT = "No passwords, keys or codes are shown on this page, ever.";
