/**
 * Offline emergency card text. Static, no secrets, no codes, no personal details.
 * One source: the page popup (hubPage.ts) and the service worker's offline fallback (hubPwa.ts) both render it.
 */
export const EMERGENCY_TITLE = "If things are down";
export const EMERGENCY_STEPS: ReadonlyArray<readonly [string, string]> = [
  ["An agent misbehaving? Stop them", "On the hub, press Stop everything, then Yes, stop everything. Hub page broken? Open https://edge.joshsimpson.me/dashboard/estop, sign in, and press STOP all agents. If something keeps running, close it or get help."],
  ["Starting again", "Only you can lift a stop: send /go in the hub's Telegram stop chat. If it stays stopped, get help."],
  ["Lost or stolen phone", "From a device you trust, lock the phone first. Then say in your AI System project that your phone is lost."],
  ["Sign in to 1Password", "Use the 1Password app or website. Locked out? Your printed Emergency Kit can help, if you have it. You may also need your password and a sign-in code."],
  ["Is the hub working?", "Open https://hub.joshsimpson.me/health. A reply saying \"ok\": true means the hub is up. No reply means the hub or your connection is down."],
  ["Leave the rest", "Do not install or change anything else while things are down."],
];
export const EMERGENCY_FOOT = "No passwords, keys or codes are shown on this page, ever.";
