# Private Paperclip uptime signal

The existing VM watchdog runs every five minutes. After both private HTTP checks return 200, the script overwrites one three-byte object outside daily backups. The external Edge Hub reads only object metadata. A missing, malformed, unreadable or over-15-minute-old signal enters the existing Paperclip health incident queue. A failure of the board itself can delay delivery until recovery. An outage can also mean R2 delivery failed. No public health route or Telegram notification is added.

## Activation

Back up the current VM unit and Worker version, verify the root rclone destination matches the existing backup bucket and check ESTOP. Install the LF script owned by root with mode 0750 in /opt/paperclip/scripts. Add a drop-in to paperclip-watchdog.service with the following contents. The leading minus preserves the original watchdog's exit status if the pulse upload fails.

```ini
[Service]
ExecStartPost=-/opt/paperclip/scripts/paperclip-runtime-pulse.sh
```

Reload systemd. Verify two successive R2 uploads with size 3 and increasing server timestamps before enabling PAPERCLIP_RUNTIME_PULSE=enabled on the Worker with ALERTS_TO_PAPERCLIP=health-only. Preserve the existing bindings and schedules. Check the private monitor and scheduled alert evaluation. Keep failure simulations isolated.

Roll back the Worker to the saved version first. Then restore the prior watchdog drop-in and reload systemd. Leave the harmless object in place.
