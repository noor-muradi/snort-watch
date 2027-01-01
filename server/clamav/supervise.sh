#!/usr/bin/bash
set -Eeuo pipefail

CLAMAV_SUPERVISOR_PID=$$ /usr/local/bin/node /opt/snort-watch/server/malware-scan-worker.mjs &
worker_pid=$!
clamav_pid=
restart_requested=0

stop_clamav_group() {
  local pid=$clamav_pid
  local attempt
  if [[ -z "$pid" ]]; then return 0; fi

  kill -TERM -- "-$pid" 2>/dev/null || true
  wait "$pid" 2>/dev/null || true
  for ((attempt = 0; attempt < 50; attempt += 1)); do
    if ! kill -0 -- "-$pid" 2>/dev/null; then break; fi
    sleep 0.1
  done
  if kill -0 -- "-$pid" 2>/dev/null; then
    echo "ClamAV did not stop after SIGTERM; terminating its process group." >&2
    kill -KILL -- "-$pid" 2>/dev/null || true
    for ((attempt = 0; attempt < 50; attempt += 1)); do
      if ! kill -0 -- "-$pid" 2>/dev/null; then break; fi
      sleep 0.1
    done
  fi
  if kill -0 -- "-$pid" 2>/dev/null; then
    echo "ClamAV process group $pid did not stop." >&2
    return 1
  fi

  rm -f /tmp/clamd.sock
  kill -USR2 "$worker_pid" 2>/dev/null || true
  clamav_pid=
}

stop_services() {
  trap - TERM INT USR1
  kill -TERM "$worker_pid" 2>/dev/null || true
  stop_clamav_group || true
  wait "$worker_pid" 2>/dev/null || true
}

restart_clamav() {
  restart_requested=1
  if [[ -n "$clamav_pid" ]]; then
    kill -TERM -- "-$clamav_pid" 2>/dev/null || true
  fi
}

trap 'stop_services; exit 0' TERM INT
trap restart_clamav USR1

while true; do
  restart_requested=0
  /usr/bin/setsid /init-unprivileged &
  clamav_pid=$!

  set +e
  wait -n "$worker_pid" "$clamav_pid"
  status=$?
  set -e

  if ((restart_requested)); then
    if ! stop_clamav_group; then
      stop_services
      exit 1
    fi
    continue
  fi
  if ! kill -0 "$worker_pid" 2>/dev/null; then
    stop_services
    if ((status == 0)); then status=1; fi
    exit "$status"
  fi

  if ! stop_clamav_group; then
    stop_services
    exit 1
  fi
  sleep 1
done
