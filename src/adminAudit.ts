import { jsonResponse } from "./security";
import type { Env } from "./types";
import { ensureOpsSchema } from "./opsDb";

const FIELDS = new Set(["kind", "ts", "host", "agent", "command", "tier", "requester", "approver", "outcome", "args_sha256"]);
const IDENTIFIER = /^[A-Za-z0-9][A-Za-z0-9_.@-]{0,127}$/;
const COMMAND_NAME = /^[A-Za-z0-9][A-Za-z0-9_.-]{0,79}$/;
const UTC_TIMESTAMP = /^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(?:\.\d{3})?Z$/;

function isIdentifier(value: unknown): value is string {
  return typeof value === "string" && IDENTIFIER.test(value);
}

export async function handleAdminAuditCheckin(body: Record<string, unknown>, env: Env): Promise<Response> {
  const { ts, host, agent, command, tier, requester, approver, outcome, args_sha256 } = body;
  const invalid = () => jsonResponse({ error: "invalid_admin_audit" }, 400);
  if (
    Object.keys(body).some((field) => !FIELDS.has(field)) ||
    typeof ts !== "string" || !UTC_TIMESTAMP.test(ts) ||
    !isIdentifier(host) || !isIdentifier(agent) ||
    typeof command !== "string" || !COMMAND_NAME.test(command) ||
    (tier !== "routine" && tier !== "risky") ||
    !isIdentifier(requester) || (approver !== null && !isIdentifier(approver)) ||
    !isIdentifier(outcome) ||
    typeof args_sha256 !== "string" || !/^[a-f0-9]{64}$/i.test(args_sha256)
  ) return invalid();

  const canonicalTs = ts.length === 20 ? ts.slice(0, -1) + ".000Z" : ts;
  const timestamp = new Date(ts);
  if (!Number.isFinite(timestamp.getTime()) || timestamp.toISOString() !== canonicalTs) return invalid();

  try {
    const result = await (await ensureOpsSchema(env))?.prepare(
      `INSERT INTO admin_audit (ts, host, agent, command, tier, requester, approver, outcome, args_sha256)
       VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)`,
    ).bind(canonicalTs, host, agent, command, tier, requester, approver, outcome, args_sha256.toLowerCase()).run();
    if (result?.success) return jsonResponse({ ok: true });
  } catch {
    // Keep database and record details out of the response.
  }
  return jsonResponse({ error: "ops_db_unavailable" }, 503);
}

export async function handleAdminAuditGet(url: URL, env: Env): Promise<Response> {
  const rawLimit = url.searchParams.get("limit");
  const limit = rawLimit === null ? 50 : Number(rawLimit);
  if (!Number.isSafeInteger(limit) || limit < 1 || (rawLimit !== null && !/^\d+$/.test(rawLimit))) {
    return jsonResponse({ error: "invalid_limit" }, 400);
  }

  try {
    const result = await (await ensureOpsSchema(env))?.prepare(
      `SELECT ts, host, agent, command, tier, requester, approver, outcome, args_sha256
       FROM admin_audit ORDER BY ts DESC, rowid DESC LIMIT ?`,
    ).bind(Math.min(limit, 100)).all();
    if (result?.success) return jsonResponse(result.results);
  } catch {
    // Keep database and record details out of the response.
  }
  return jsonResponse({ error: "ops_db_unavailable" }, 503);
}
