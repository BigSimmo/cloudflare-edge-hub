import { registerHooks } from "node:module";
import { existsSync } from "node:fs";
import path from "node:path";
import { pathToFileURL } from "node:url";

const agentsMcpStub = `
export function createMcpHandler(server) {
  return async (request, _env, _ctx) => {
    if (request.method !== "POST") {
      return Response.json({ ok: true, server: server.info?.name ?? "mcp" }, { status: 200 });
    }
    let body = {};
    try {
      body = await request.json();
    } catch {
      return Response.json({ jsonrpc: "2.0", error: { code: -32700, message: "Parse error" } }, { status: 400 });
    }
    const id = body.id ?? 1;
    if (body.method === "tools/list") {
      return Response.json({
        jsonrpc: "2.0",
        id,
        result: {
          tools: server.tools.map((t) => ({
            name: t.name,
            description: t.description,
            annotations: t.annotations,
          })),
        },
      });
    }
    if (body.method === "tools/call") {
      const name = body.params?.name;
      const tool = server.tools.find((t) => t.name === name);
      if (!tool) {
        return Response.json(
          { jsonrpc: "2.0", id, error: { code: -32601, message: "Tool not found" } },
          { status: 404 },
        );
      }
      const args = body.params?.arguments ?? {};
      const result = await tool.handler(args);
      return Response.json({ jsonrpc: "2.0", id, result });
    }
    return Response.json({ jsonrpc: "2.0", id, result: { ok: true } });
  };
}
`;

const mcpServerStub = `
export class McpServer {
  constructor(info) {
    this.info = info;
    this.tools = [];
  }
  tool(name, description, schemaOrAnnotations, annotationsOrHandler, maybeHandler) {
    let annotations = {};
    let handler = maybeHandler;
    if (typeof annotationsOrHandler === "function") {
      handler = annotationsOrHandler;
    } else {
      annotations = annotationsOrHandler ?? {};
    }
    this.tools.push({ name, description, annotations, handler });
  }
}
`;

const zodStub = `
function makeSchema(defaultVal) {
  const schema = {
    optional() { return makeSchema(defaultVal); },
    default(val) { return makeSchema(val); },
    int() { return makeSchema(defaultVal); },
    min() { return makeSchema(defaultVal); },
    max() { return makeSchema(defaultVal); },
    regex() { return makeSchema(defaultVal); },
  };
  return schema;
}
export const z = {
  boolean: () => makeSchema(false),
  number: () => makeSchema(0),
  string: () => makeSchema(""),
};
`;

const stubs = new Map([
  ["agents/mcp", `data:text/javascript,${encodeURIComponent(agentsMcpStub)}`],
  [
    "@modelcontextprotocol/sdk/server/mcp.js",
    `data:text/javascript,${encodeURIComponent(mcpServerStub)}`,
  ],
  ["zod", `data:text/javascript,${encodeURIComponent(zodStub)}`],
]);

registerHooks({
  resolve(specifier, context, nextResolve) {
    if (stubs.has(specifier)) {
      return { shortCircuit: true, url: stubs.get(specifier) };
    }
    if (specifier === "typescript") {
      const globalTs = path.join(
        process.env.APPDATA || "",
        "npm",
        "node_modules",
        "typescript",
        "lib",
        "typescript.js",
      );
      if (existsSync(globalTs)) {
        return { shortCircuit: true, url: pathToFileURL(globalTs).href };
      }
    }
    return nextResolve(specifier, context);
  },
});
