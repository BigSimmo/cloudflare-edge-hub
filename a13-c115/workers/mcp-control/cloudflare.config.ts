import { defineConfig, bindings } from "cf/config";
import * as entrypoint from "./src/index.ts" with { type: "cf-worker" };

export default defineConfig({
  accountId: "3595a7fd319d3f70688957006273406a",
  worker: {
    name: "josh-mcp-control",
    compatibilityDate: "2026-12-01",
    entrypoint,
    workersDev: false,
    domains: ["mcp-control.joshsimpson.me"],
    observability: { enabled: true, redactQueryString: true, logs: { enabled: true } },
    env: {
      EDGE_HUB: bindings.worker({ worker: "josh-edge-hub" }),
      EDGE_HUB_URL: bindings.text("https://edge.joshsimpson.me"),
      ACCESS_TEAM_DOMAIN: bindings.text("young-star-3948.cloudflareaccess.com"),
      ACCESS_AUD: bindings.secret(), // Set to the Access application audience before deployment.
      READ_ONLY_MODE: bindings.text("true"),
      SERVICE_TOKEN_CLIENT_MAP: bindings.secret(),
      EDGE_HUB_CF_CLIENT_ID: bindings.secret(),
      EDGE_HUB_CF_CLIENT_SECRET: bindings.secret(),
      EDGE_HUB_TOKEN: bindings.secret(),
    },
  },
});
