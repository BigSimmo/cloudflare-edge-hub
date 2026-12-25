/**
 * "If this is down" lines (B8 F12). Static, plain English, no user data. Keyed by monitor target name or
 * connection / service check-in id. Unknown ids get IMPACT_FALLBACK, never a guess.
 */
export const IMPACT_FALLBACK = "Impact not recorded yet";

export const IMPACTS: Readonly<Record<string, string>> = Object.freeze({
  // Edge monitor targets (src/monitor.ts)
  "paperclip-hub": "Agents can't pick up or report tasks",
  "openclaw-cloud": "OpenClaw cloud agent runs stop",
  "mail-mcp": "Agents can't read or draft mail",
  "mail-mcp-tools": "Agents can't list or use mail tools",
  "clinical-rag": "Clinical library answers stop for cloud agents",
  "clinical-rag-tools": "Clinical library tools can't be listed or used by cloud agents",
  "zotero-mcp": "Citation and PDF search stops",
  "zotero-mcp-tools": "Citation and PDF search tools can't be listed or used",
  "psychiatry-tools": "Psychiatry calculators and helper tools are unreachable",
  bedchart: "The bed chart site is unreachable",
  "ward-flow-backend": "Ward Flow's shared board can't load or save",
  "ward-flow": "The Ward Flow site is unreachable",
  communication: "The Communication site is unreachable",
  "hermes-agent": "Hermes cloud coordination and phone messaging stop",
  // Check-in connections and services
  paperclip: "Agents can't pick up or report tasks",
  telegram: "Alerts and approvals in Telegram stop",
  hermes: "Hermes cloud coordination and phone messaging stop",
  "hermes-cloud": "Hermes cloud coordination and phone messaging stop",
  "edge-hub": "This hub, check-ins and ESTOP stop being recorded",
  cloudflare: "Edge hub changes and deploy checks can't be seen",
  "outlook-local": "Agents can't read or draft Outlook mail",
  notion: "Notion pages and docs can't be read or updated by agents",
  "github-mcp-server": "Agents can't read or open pull requests on GitHub",
  "pc-monitor": "PC health and connector restarts can't be seen",
  "search-everywhere": "Cross-source search stops",
  supabase: "Agents can't reach Supabase projects",
  railway: "Agents can't check or restart Railway services",
  sentry: "Error reports can't be read by agents",
  onepassword: "Agents can't fetch stored credentials",
  "openclaw-tray": "OpenClaw's PC link stops",
  // PC faults (src/pcAlerts.ts)
  "drive-d": "Agent work folders on D: can't be used, and jobs that need them fail",
  "health-reports": "A full disk, a missing drive or an overloaded PC won't be noticed",
});

export function impactFor(id: string): string {
  return Object.prototype.hasOwnProperty.call(IMPACTS, id) ? IMPACTS[id] : IMPACT_FALLBACK;
}

/** Impact for an incident key such as `monitor:<target>` or `checkin:<id>`. */
export function incidentKeyImpact(key: string): string {
  const i = key.indexOf(":");
  return i < 0 ? IMPACT_FALLBACK : impactFor(key.slice(i + 1));
}
