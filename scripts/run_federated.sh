#!/usr/bin/env bash
set -euo pipefail

HOST="127.0.0.1"
PORT=8080
ROUNDS=10
SEED=42
DATA_MODE="iid"
STRATEGY="fedavg"
OUTPUT_PREFIX="e2_iid_unencrypted"
LOCAL_EPOCHS=1
NUM_CLIENTS=4
POISON_CLIENT=1
POISON_RATE="0.0"
TLS_FLAG=""

while [[ $# -gt 0 ]]; do
  case "$1" in
    --host) HOST="$2"; shift 2 ;;
    --port) PORT="$2"; shift 2 ;;
    --rounds) ROUNDS="$2"; shift 2 ;;
    --seed) SEED="$2"; shift 2 ;;
    --data-mode) DATA_MODE="$2"; shift 2 ;;
    --strategy) STRATEGY="$2"; shift 2 ;;
    --output-prefix) OUTPUT_PREFIX="$2"; shift 2 ;;
    --local-epochs) LOCAL_EPOCHS="$2"; shift 2 ;;
    --num-clients) NUM_CLIENTS="$2"; shift 2 ;;
    --poison-client) POISON_CLIENT="$2"; shift 2 ;;
    --poison-rate) POISON_RATE="$2"; shift 2 ;;
    --tls) TLS_FLAG="--tls"; shift 1 ;;
    *) echo "Unknown argument: $1" >&2; exit 1 ;;
  esac
done

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
PROJECT_ROOT="$(cd "${SCRIPT_DIR}/.." && pwd)"

if [[ -x "${PROJECT_ROOT}/venv/bin/python" ]]; then
  PYTHON_EXE="${PROJECT_ROOT}/venv/bin/python"
elif [[ -x "${PROJECT_ROOT}/venv/Scripts/python.exe" ]]; then
  PYTHON_EXE="${PROJECT_ROOT}/venv/Scripts/python.exe"
else
  PYTHON_EXE="python3"
fi

RESULTS_DIR="${PROJECT_ROOT}/results"
LOGS_DIR="${PROJECT_ROOT}/evidence/logs"
mkdir -p "${RESULTS_DIR}" "${LOGS_DIR}"

SERVER_LOG="${RESULTS_DIR}/${OUTPUT_PREFIX}_server.log"
SERVER_ERR="${LOGS_DIR}/${OUTPUT_PREFIX}_server.err.log"
SERVER_ADDR="${HOST}:${PORT}"

PIDS=()
cleanup() {
  for pid in "${PIDS[@]:-}"; do
    if kill -0 "${pid}" 2>/dev/null; then
      kill "${pid}" 2>/dev/null || true
    fi
  done
}
trap cleanup EXIT INT TERM

echo "=== Launching Flower FL Experiment: ${OUTPUT_PREFIX} ==="
echo "Python  : ${PYTHON_EXE}"
echo "Server  : ${SERVER_ADDR} (rounds=${ROUNDS}, seed=${SEED}, strategy=${STRATEGY}, tls=${TLS_FLAG:-off})"
echo "Clients : ${NUM_CLIENTS} (data_mode=${DATA_MODE}, local_epochs=${LOCAL_EPOCHS}, poison_client=${POISON_CLIENT}, poison_rate=${POISON_RATE})"

cd "${PROJECT_ROOT}"

# 1. Start coordinator server
"${PYTHON_EXE}" -u src/fl_server.py \
  --host "${HOST}" \
  --port "${PORT}" \
  --rounds "${ROUNDS}" \
  --seed "${SEED}" \
  --strategy "${STRATEGY}" \
  --output-prefix "${OUTPUT_PREFIX}" \
  --num-clients "${NUM_CLIENTS}" \
  ${TLS_FLAG} > "${SERVER_LOG}" 2> "${SERVER_ERR}" &
SERVER_PID=$!
PIDS+=("${SERVER_PID}")
echo "[Launcher] Started Server PID=${SERVER_PID}"

# Wait until server port is accepting connections
READY=0
for _ in $(seq 1 60); do
  if ! kill -0 "${SERVER_PID}" 2>/dev/null; then
    echo "[Launcher] Server exited prematurely. Check ${SERVER_ERR}" >&2
    cat "${SERVER_ERR}" >&2 || true
    exit 1
  fi
  if "${PYTHON_EXE}" -c "import socket; s=socket.create_connection(('${HOST}', ${PORT}), timeout=0.3); s.close()" 2>/dev/null; then
    READY=1
    break
  fi
  sleep 0.5
done

if [[ "${READY}" -ne 1 ]]; then
  echo "[Launcher] Timed out waiting for server at ${SERVER_ADDR}" >&2
  exit 1
fi

# 2. Start independent client processes
CLIENT_PIDS=()
for cid in $(seq 1 "${NUM_CLIENTS}"); do
  C_POISON="0.0"
  if [[ "${cid}" -eq "${POISON_CLIENT}" ]]; then
    C_POISON="${POISON_RATE}"
  fi
  CLIENT_LOG="${LOGS_DIR}/${OUTPUT_PREFIX}_client${cid}.log"
  CLIENT_ERR="${LOGS_DIR}/${OUTPUT_PREFIX}_client${cid}.err.log"

  "${PYTHON_EXE}" -u src/fl_client.py \
    --client-id "${cid}" \
    --data-mode "${DATA_MODE}" \
    --seed "${SEED}" \
    --server-address "${SERVER_ADDR}" \
    --local-epochs "${LOCAL_EPOCHS}" \
    --poison-rate "${C_POISON}" \
    ${TLS_FLAG} > "${CLIENT_LOG}" 2> "${CLIENT_ERR}" &
  CPID=$!
  PIDS+=("${CPID}")
  CLIENT_PIDS+=("${CPID}")
  echo "[Launcher] Started Client ${cid} PID=${CPID} (poison_rate=${C_POISON})"
done

# 3. Wait for all processes
FAILED=0
if ! wait "${SERVER_PID}"; then
  echo "[Launcher] Server failed!" >&2
  FAILED=1
fi
for idx in "${!CLIENT_PIDS[@]}"; do
  cid=$((idx + 1))
  if ! wait "${CLIENT_PIDS[$idx]}"; then
    echo "[Launcher] Client ${cid} failed!" >&2
    FAILED=1
  fi
done

cp -f "${SERVER_LOG}" "${LOGS_DIR}/${OUTPUT_PREFIX}_server.log"

echo ""
echo "=== Server Log (${SERVER_LOG}) ==="
cat "${SERVER_LOG}"

if [[ "${FAILED}" -ne 0 ]]; then
  echo "=== Server Stderr (${SERVER_ERR}) ===" >&2
  cat "${SERVER_ERR}" >&2 || true
  exit 1
fi

echo "[Launcher] Experiment ${OUTPUT_PREFIX} completed successfully."
