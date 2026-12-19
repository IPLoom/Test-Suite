#!/usr/bin/env bash
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
SUITE="${1:-smoke}"
TARGET_ARG="${2:-}"

# Load Test-Suite/.env without overriding env vars passed on the command line
ENV_FILE="${ENV_FILE:-${SCRIPT_DIR}/../.env}"
if [[ -f "$ENV_FILE" ]]; then
  while IFS='=' read -r key val || [[ -n "$key" ]]; do
    key="${key%$'\r'}"
    [[ -z "$key" || "$key" =~ ^[[:space:]]*# ]] && continue
    key="${key//[[:space:]]/}"
    val="${val%$'\r'}"
    val="${val#\"}" ; val="${val%\"}"
    val="${val#\'}" ; val="${val%\'}"
    if [[ -z "${!key+x}" ]]; then
      export "${key}=${val}"
    fi
  done < "$ENV_FILE"
fi

if [[ -n "$TARGET_ARG" ]]; then
  export BASE_URL="$TARGET_ARG"
fi

K6_BIN="${K6_BIN:-}"
if [[ -z "$K6_BIN" ]]; then
  if command -v k6 >/dev/null 2>&1; then
    K6_BIN="$(command -v k6)"
  elif [[ -x "/c/Program Files/k6/k6.exe" ]]; then
    K6_BIN="/c/Program Files/k6/k6.exe"
  elif [[ -x "/c/Program Files (x86)/k6/k6.exe" ]]; then
    K6_BIN="/c/Program Files (x86)/k6/k6.exe"
  fi
fi

if [[ -z "$K6_BIN" ]]; then
  echo "Error: k6 is not installed or not on PATH." >&2
  echo "Install k6: https://grafana.com/docs/k6/latest/set-up/install-k6/" >&2
  echo "  Windows (winget): winget install k6 --source winget" >&2
  echo "  macOS (brew):     brew install k6" >&2
  exit 1
fi

run_script() {
  local name="$1"
  echo "==> Running k6 ${name} test against ${BASE_URL:-http://localhost:8000}"
  "$K6_BIN" run "${SCRIPT_DIR}/${name}.js"
}

case "$SUITE" in
  smoke|load|stress|exhaustive)
    run_script "$SUITE"
    ;;
  all)
    run_script smoke
    run_script load
    run_script stress
    run_script exhaustive
    ;;
  *)
    echo "Usage: $0 [smoke|load|stress|exhaustive|all] [target_base_url]" >&2
    exit 2
    ;;
esac
