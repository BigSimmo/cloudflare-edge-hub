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
      // Panel-only by design: a failed check must not reach the external crash reporter.
      ctx.waitUntil(checkSwitchboardHeartbeat(env, controller.scheduledTime).then(() => undefined, () => {
        console.log("switchboard_watchdog_check_failed");
      }));
    }
    return hub.scheduled(controller, env, ctx);
  },
};
