import registry from "./estate-registry.generated.json" with { type: "json" };

export { registry };
export const parkedWorkerIds = new Set(registry.agents.filter((agent) => agent.status === "parked").map(({ id }) => id));
