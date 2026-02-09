#!/usr/bin/env bash
set -euo pipefail

LABEL="com.oom.guard"
SCRIPT_DIR="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd)"
SCRIPT_PATH="${SCRIPT_DIR}/oom_guard.py"
PLIST_PATH="${HOME}/Library/LaunchAgents/${LABEL}.plist"
PYTHON_BIN="$(command -v python3)"
PROFILE_SECONDS="${OOM_PROFILE_SECONDS:-8}"
PROCESS_TYPE="${OOM_PROCESS_TYPE:-Interactive}"
LAUNCHD_NICE="${OOM_LAUNCHD_NICE:-0}"

if [[ ! -x "${PYTHON_BIN}" ]]; then
  echo "python3 not found" >&2
  exit 1
fi

mkdir -p "$(dirname -- "${PLIST_PATH}")"

RECOMMENDED_ENV="$("${PYTHON_BIN}" "${SCRIPT_PATH}" --print-recommended-env --seconds "${PROFILE_SECONDS}" 2>/dev/null || true)"
ENV_XML=""
if [[ -n "${RECOMMENDED_ENV}" ]]; then
  while IFS='=' read -r key value; do
    [[ -z "${key}" || -z "${value}" ]] && continue
    ENV_XML="${ENV_XML}      <key>${key}</key>
      <string>${value}</string>
"
  done <<< "${RECOMMENDED_ENV}"
fi

write_plist() {
cat > "${PLIST_PATH}" <<PLIST
<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0">
  <dict>
    <key>Label</key>
    <string>${LABEL}</string>

    <key>ProgramArguments</key>
    <array>
      <string>${PYTHON_BIN}</string>
      <string>${SCRIPT_PATH}</string>
    </array>

    <key>WorkingDirectory</key>
    <string>${SCRIPT_DIR}</string>

    <key>RunAtLoad</key>
    <true/>

    <key>KeepAlive</key>
    <true/>

    <key>ProcessType</key>
    <string>${PROCESS_TYPE}</string>

    <key>Nice</key>
    <integer>${LAUNCHD_NICE}</integer>

    <key>EnvironmentVariables</key>
    <dict>
${ENV_XML}    </dict>

    <key>StandardOutPath</key>
    <string>${HOME}/Library/Logs/oom-guard.stdout.log</string>

    <key>StandardErrorPath</key>
    <string>${HOME}/Library/Logs/oom-guard.stderr.log</string>
  </dict>
</plist>
PLIST
}

write_plist

launchctl bootout "gui/$(id -u)/${LABEL}" >/dev/null 2>&1 || true

bootstrap_with_retry() {
  local ok=1
  local attempt
  for attempt in 1 2 3; do
    if launchctl bootstrap "gui/$(id -u)" "${PLIST_PATH}"; then
      ok=0
      break
    fi
    sleep 1
  done
  return "${ok}"
}

if ! bootstrap_with_retry; then
  if [[ "${LAUNCHD_NICE}" != "0" ]]; then
    echo "bootstrap failed with OOM_LAUNCHD_NICE=${LAUNCHD_NICE}, fallback to 0"
    LAUNCHD_NICE="0"
    write_plist
    if ! bootstrap_with_retry; then
      exit 1
    fi
  else
    exit 1
  fi
fi
launchctl enable "gui/$(id -u)/${LABEL}" || true
launchctl kickstart -k "gui/$(id -u)/${LABEL}"

echo "Installed and started: ${LABEL}"
echo "plist: ${PLIST_PATH}"
if [[ -n "${RECOMMENDED_ENV}" ]]; then
  echo "Applied tuned env:"
  echo "${RECOMMENDED_ENV}"
fi
