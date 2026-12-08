import {
  ALWAYS_DENIED_TOOLS,
  isAlwaysDeniedTool,
  isToolAllowedForClient,
} from "../workers/shared/guard.ts";

export interface PortalConfig {
  portalId: string;
  standard: string;
  status: string;
  accountId: string;
  accessTeamDomain: string;
  plannedPortalUrl: string;
  costTier: string;
  authPolicy: {
    requireCloudflareAccess: boolean;
    allowUnauthenticated: boolean;
    unauthenticatedStatus: number;
    serviceTokenPerClient: boolean;
    mfaEnforcedForInteractive: boolean;
  };
  guardrails: {
    readOnlyByDefault: boolean;
    phiAllowed: boolean;
    waHealthMailAllowed: boolean;
    b3DocsAllowed: boolean;
    deniedTools?: string[];
    blockedHosts: string[];
  };
  upstreams: Array<{
    id: string;
    worker: string;
    url: string;
    mode: string;
  }>;
  clientAllowlists: Record<string, string[]>;
}

export interface Q75Manifest {
  manifestVersion: string;
  deprecatedMcpAgentUsed: boolean;
  servers: Array<{
    id: string;
    workerName: string;
    plannedRoute: string;
    accessRequired: boolean;
    readOnlyDefault: boolean;
    phiAllowed: boolean;
    tools: string[];
  }>;
  excludedPcOnlyServers: string[];
  excludedDeferredTargets: string[];
}

export function collectRegisteredReadOnlyTools(manifest: Q75Manifest): string[] {
  return manifest.servers.flatMap((server) => server.tools);
}

export function isHostBlocked(hostnameOrUrl: string, config: PortalConfig): boolean {
  let host = hostnameOrUrl.trim().toLowerCase();
  if (!host) {
    return true;
  }
  if (host.includes("://")) {
    try {
      host = new URL(host).hostname.toLowerCase();
    } catch {
      return true;
    }
  } else {
    host = host.split("/")[0].split(":")[0];
  }
  return config.guardrails.blockedHosts.some((blocked) => {
    const normalized = blocked.trim().toLowerCase();
    return host === normalized || host.endsWith(`.${normalized}`);
  });
}

export function evaluatePortalToolAccess(
  clientId: string,
  toolName: string,
  config: PortalConfig,
  manifest: Q75Manifest,
): { allowed: true } | { allowed: false; status: 403; reason: string } {
  const tool = toolName.trim();
  const client = clientId.trim().toLowerCase();

  const configDenied = new Set(
    (config.guardrails.deniedTools ?? []).map((entry) => entry.trim().toLowerCase()),
  );
  if (
    isAlwaysDeniedTool(tool) ||
    ALWAYS_DENIED_TOOLS.has(tool.toLowerCase()) ||
    configDenied.has(tool.toLowerCase())
  ) {
    return { allowed: false, status: 403, reason: "tool_explicitly_denied" };
  }

  if (!config.authPolicy.requireCloudflareAccess || config.authPolicy.allowUnauthenticated) {
    return { allowed: false, status: 403, reason: "portal_auth_policy_not_fail_closed" };
  }

  const registeredTools = collectRegisteredReadOnlyTools(manifest);
  if (!registeredTools.includes(tool)) {
    return { allowed: false, status: 403, reason: "tool_not_in_q75_manifest" };
  }

  if (!isToolAllowedForClient(client, tool, registeredTools, config.clientAllowlists)) {
    return { allowed: false, status: 403, reason: "client_allowlist_denied" };
  }

  return { allowed: true };
}

export function filterToolsForPortalClient(
  clientId: string,
  tools: readonly string[],
  config: PortalConfig,
  manifest: Q75Manifest,
): string[] {
  return tools.filter(
    (tool) => evaluatePortalToolAccess(clientId, tool, config, manifest).allowed,
  );
}
