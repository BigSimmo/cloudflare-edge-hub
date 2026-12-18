#!/bin/bash
# Run after the existing five-minute watchdog. No output from private services leaves the host.
set -euo pipefail
[[ ! -e /var/lib/paperclip-control/ESTOP ]] || exit 0
for endpoint in 3101/api/health 3102/healthz; do
  code="$(curl --noproxy '*' --silent --output /dev/null --max-time 5 --write-out '%{http_code}' "http://127.0.0.1:$endpoint")"
  [[ "$code" == 200 ]] || exit 1
done
# Force replacement even when the fixed content is identical.
printf 'ok\n' | timeout 25s rclone rcat --ignore-times --retries 1 "${R2_REMOTE:-r2}:${R2_BUCKET:-paperclip-backups}/health/paperclip-runtime-v1"
