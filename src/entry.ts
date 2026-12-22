import hub from "./index";
import { reportWorkerCrash } from "./security";
import { checkSwitchboardHeartbeat } from "./switchboardMonitor";
import type { Env } from "./types";
export * from "./index";
export { SwitchboardStops } from "./switchboardStops";
export { SwitchboardObserver } from "./switchboardObserver";

export default {
  ...hub,
  async scheduled(controller: ScheduledController, env: Env, ctx: ExecutionContext): Promise<void> {
    if (controller.cron === "*/5 * * * *") {
      ctx.waitUntil(checkSwitchboardHeartbeat(env, controller.scheduledTime).then(() => undefined, async (err) => {
        await reportWorkerCrash(env, "josh-edge-hub", err, {
          path: "scheduled:switchboard_watchdog",
          status: 500,
          outcome: "exception",
        });
        throw err;
      }));
    }
    return hub.scheduled(controller, env, ctx);
  },
};
