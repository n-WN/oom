#!/usr/bin/env bash
set -euo pipefail

ROOT_DIR="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")/.." && pwd)"
PYTHON_BIN="$(command -v python3)"
TAG="oom-z3-kill-test"
STRESS_LOG="/tmp/oom_z3_stress_test.log"
GUARD_LOG="/tmp/oom_guard_kill_test.log"

STRESS_PID=""
GUARD_PID=""
cleanup() {
  if [[ -n "${GUARD_PID}" ]] && kill -0 "${GUARD_PID}" 2>/dev/null; then
    kill -TERM "${GUARD_PID}" 2>/dev/null || true
  fi
  if [[ -n "${STRESS_PID}" ]] && kill -0 "${STRESS_PID}" 2>/dev/null; then
    kill -TERM "${STRESS_PID}" 2>/dev/null || true
  fi
}
trap cleanup EXIT

echo "[test] start z3 stress"
"${PYTHON_BIN}" "${ROOT_DIR}/scripts/z3_multicore_stress.py" \
  --tag "${TAG}" \
  --threads "$(sysctl -n hw.logicalcpu)" \
  --memory-mb "${STRESS_MEMORY_MB:-1024}" \
  --vars "${STRESS_VARS:-2200}" \
  --clauses "${STRESS_CLAUSES:-9200}" \
  --check-timeout-ms "${STRESS_TIMEOUT_MS:-400}" \
  >"${STRESS_LOG}" 2>&1 &
STRESS_PID=$!

echo "[test] stress pid=${STRESS_PID}"
sleep 4
if ! kill -0 "${STRESS_PID}" 2>/dev/null; then
  echo "[test] stress process exited unexpectedly"
  tail -n 80 "${STRESS_LOG}" || true
  exit 1
fi

ps -p "${STRESS_PID}" -o pid=,ni=,%cpu=,rss=,etime=,command=

echo "[test] start temporary guard with aggressive trigger"
OOM_GUARD_LOG="${GUARD_LOG}" \
OOM_CLEANUP_TARGET_REGEX="${TAG}" \
OOM_CLEANUP_KILL_QQ_WECHAT=0 \
OOM_RAM_FULL_THRESHOLD=0.01 \
OOM_RAM_FULL_DURATION_SECONDS=1 \
OOM_DECISION_TIMEOUT_SECONDS=1 \
OOM_TRIGGER_COOLDOWN_SECONDS=1 \
OOM_IGNORE_DURATION_SECONDS=1 \
OOM_POLL_INTERVAL_SECONDS=0.5 \
OOM_CPU_CHECK_INTERVAL_SECONDS=0.5 \
OOM_MEMORY_CHECK_INTERVAL_SECONDS=0.5 \
OOM_DISK_CHECK_INTERVAL_SECONDS=0.5 \
OOM_NETWORK_CHECK_INTERVAL_SECONDS=0.5 \
"${PYTHON_BIN}" "${ROOT_DIR}/oom_guard.py" >/tmp/oom_guard_kill_test_stdout.log 2>&1 &
GUARD_PID=$!

echo "[test] guard pid=${GUARD_PID}"

killed=0
for _ in $(seq 1 60); do
  sleep 0.5
  if ! kill -0 "${STRESS_PID}" 2>/dev/null; then
    killed=1
    break
  fi
done

if [[ "${killed}" -ne 1 ]]; then
  echo "[test] FAIL: stress process still alive"
  tail -n 120 "${GUARD_LOG}" || true
  tail -n 120 "/tmp/oom_guard_kill_test_stdout.log" || true
  tail -n 120 "${STRESS_LOG}" || true
  exit 1
fi

echo "[test] PASS: stress process was killed by guard"
tail -n 80 "${GUARD_LOG}" || true
tail -n 80 "${STRESS_LOG}" || true
