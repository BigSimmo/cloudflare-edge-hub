/**
 * Quick links shown on the hub's Today view. Every link is a josh-owned site behind the same
 * Cloudflare Access team sign-in as the hub, so one sign-in opens them all with no second login.
 * Static https URLs only: no tokens, no query strings, no machine (MCP) endpoints.
 */
export const QUICK_LINKS: ReadonlyArray<readonly [label: string, note: string, url: string]> = [
  ["Alert settings", "Silence alerts and choose how they reach you", "https://hub.joshsimpson.me/alerts"],
  ["ESTOP backup switch", "Stop-only page for when the hub is broken", "https://edge.joshsimpson.me/dashboard/estop"],
  ["Paperclip", "Agent tasks and approvals", "https://paperclip.joshsimpson.me/"],
  ["Windows desktop", "Your PC in the browser", "https://desktop.joshsimpson.me/"],
  ["Phone browser", "Codex phone browser", "https://browser.joshsimpson.me/"],
  ["All my apps", "Cloudflare app launcher", "https://young-star-3948.cloudflareaccess.com/"],
];
export const QUICK_LINKS_NOTE = "Same sign-in as this hub: no second login.";
