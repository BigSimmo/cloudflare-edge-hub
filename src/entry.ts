import hub from "./index";
import { checkSwitchboardHeartbeat } from "./switchboardMonitor";
import type { Env } from "./types";
export * from "./index";
export { SwitchboardStops } from "./switchboardStops";
export { SwitchboardObserver } from "./switchboardObserver";

export default {
  ...hub,
  async scheduled(controller: ScheduledController, env: Env, ctx: ExecutionContext): Promise<void> {
    if (controller.cron === "*/5 * * * *") {
      ctx.waitUntil(checkSwitchboardHeartbeat(env, controller.scheduledTime).then(() => undefined));
    }
    return hub.scheduled(controller, env, ctx);
  },
};
