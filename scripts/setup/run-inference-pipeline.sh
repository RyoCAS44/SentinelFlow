#!/usr/bin/env bash

set -euo pipefail


DEFAULT_NETWORK="192.168.50.0/24"
DEFAULT_WINDOW_MINUTES="5"

START=""
END=""
HOST=""
MODEL_DIR=""
OUTPUT_DIR=""
NETWORK="${DEFAULT_NETWORK}"
WINDOW_MINUTES="${DEFAULT_WINDOW_MINUTES}"

EXCLUDED_IPS=()


usage() {
    cat <<'EOF'
Usage:
  run-inference-pipeline.sh \
    --start <ISO8601> \
    --end <ISO8601> \
    --host <IP> \
    --model-dir <directory> \
    [options]

Required arguments:
  --start <timestamp>
      Inference interval start in ISO 8601 format.

  --end <timestamp>
      Inference interval end in ISO 8601 format.

  --host <IP>
      Host to score.

  --model-dir <directory>
      Directory containing the trained host model.

Options:
  --network <CIDR>
      Monitored network.
      Default: 192.168.50.0/24

  --window-minutes <minutes>
      Feature window size.
      Default: 5

  --exclude-ip <IP>
      IP to exclude from feature generation.
      May be specified multiple times.

  --output-dir <directory>
      Base directory for generated inference data.
      Default: <repository>/sample-data

  -h, --help
      Show this help message.

Environment:
  SENTINELFLOW_ES_USERNAME
      Elasticsearch username.

  SENTINELFLOW_ES_PASSWORD
      Elasticsearch password.

Example:
  ./scripts/setup/run-inference-pipeline.sh \
    --start 2026-10-24T13:30:00Z \
    --end 2026-10-24T14:25:00Z \
    --host 192.168.50.11 \
    --model-dir ml/models/192.168.50.11 \
    --exclude-ip 192.168.50.200
EOF
}


die() {
    echo "Error: $*" >&2
    exit 1
}


while [[ $# -gt 0 ]]; do
    case "$1" in
        --start)
            [[ $# -ge 2 ]] || die "--start requires a value"
            START="$2"
            shift 2
            ;;

        --end)
            [[ $# -ge 2 ]] || die "--end requires a value"
            END="$2"
            shift 2
            ;;

        --host)
            [[ $# -ge 2 ]] || die "--host requires a value"
            HOST="$2"
            shift 2
            ;;

        --model-dir)
            [[ $# -ge 2 ]] || die "--model-dir requires a value"
            MODEL_DIR="$2"
            shift 2
            ;;

        --network)
            [[ $# -ge 2 ]] || die "--network requires a value"
            NETWORK="$2"
            shift 2
            ;;

        --window-minutes)
            [[ $# -ge 2 ]] || die "--window-minutes requires a value"
            WINDOW_MINUTES="$2"
            shift 2
            ;;

        --exclude-ip)
            [[ $# -ge 2 ]] || die "--exclude-ip requires a value"
            EXCLUDED_IPS+=("$2")
            shift 2
            ;;

        --output-dir)
            [[ $# -ge 2 ]] || die "--output-dir requires a value"
            OUTPUT_DIR="$2"
            shift 2
            ;;

        -h|--help)
            usage
            exit 0
            ;;

        *)
            die "Unknown argument: $1"
            ;;
    esac
done


[[ -n "${START}" ]] || die "--start is required"
[[ -n "${END}" ]] || die "--end is required"
[[ -n "${HOST}" ]] || die "--host is required"
[[ -n "${MODEL_DIR}" ]] || die "--model-dir is required"

[[ -n "${SENTINELFLOW_ES_USERNAME:-}" ]] || \
    die "SENTINELFLOW_ES_USERNAME is not configured"

[[ -n "${SENTINELFLOW_ES_PASSWORD:-}" ]] || \
    die "SENTINELFLOW_ES_PASSWORD is not configured"


SCRIPT_DIR="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd)"
REPO_ROOT="$(cd -- "${SCRIPT_DIR}/../.." && pwd)"

EXTRACT_SCRIPT="${REPO_ROOT}/ml/src/extract.py"
FEATURE_SCRIPT="${REPO_ROOT}/ml/src/features.py"
BASELINE_SCRIPT="${REPO_ROOT}/ml/src/baseline.py"
PREPARE_SCRIPT="${REPO_ROOT}/ml/src/prepare.py"
SCORE_SCRIPT="${REPO_ROOT}/ml/src/score.py"


[[ -f "${EXTRACT_SCRIPT}" ]] || die "Missing ${EXTRACT_SCRIPT}"
[[ -f "${FEATURE_SCRIPT}" ]] || die "Missing ${FEATURE_SCRIPT}"
[[ -f "${BASELINE_SCRIPT}" ]] || die "Missing ${BASELINE_SCRIPT}"
[[ -f "${PREPARE_SCRIPT}" ]] || die "Missing ${PREPARE_SCRIPT}"
[[ -f "${SCORE_SCRIPT}" ]] || die "Missing ${SCORE_SCRIPT}"


if [[ "${MODEL_DIR}" != /* ]]; then
    MODEL_DIR="${REPO_ROOT}/${MODEL_DIR}"
fi

[[ -d "${MODEL_DIR}" ]] || \
    die "Model directory does not exist: ${MODEL_DIR}"


if [[ -z "${OUTPUT_DIR}" ]]; then
    OUTPUT_DIR="${REPO_ROOT}/sample-data"
fi


RAW_DIR="${OUTPUT_DIR}/raw"
PROCESSED_DIR="${OUTPUT_DIR}/processed"
PREPARED_DIR="${OUTPUT_DIR}/prepared"
SCORES_DIR="${OUTPUT_DIR}/scores"

mkdir -p \
    "${RAW_DIR}" \
    "${PROCESSED_DIR}" \
    "${PREPARED_DIR}" \
    "${SCORES_DIR}"


SAFE_START="$(
    printf '%s' "${START}" |
    tr ':+' '__' |
    tr -cd '[:alnum:]_.-'
)"

SAFE_END="$(
    printf '%s' "${END}" |
    tr ':+' '__' |
    tr -cd '[:alnum:]_.-'
)"

SAFE_HOST="$(
    printf '%s' "${HOST}" |
    tr ':.' '__'
)"

RUN_ID="${SAFE_HOST}-${SAFE_START}--${SAFE_END}"

RAW_FILE="${RAW_DIR}/inference-${RUN_ID}.ndjson"
FEATURE_FILE="${PROCESSED_DIR}/inference-features-${RUN_ID}.csv"
ELIGIBLE_FILE="${PROCESSED_DIR}/inference-eligible-${RUN_ID}.csv"
PREPARED_FILE="${PREPARED_DIR}/inference-${RUN_ID}.csv"
SCORE_FILE="${SCORES_DIR}/inference-${RUN_ID}.csv"


FEATURE_ARGS=(
    --input "${RAW_FILE}"
    --output "${FEATURE_FILE}"
    --start "${START}"
    --end "${END}"
    --network "${NETWORK}"
    --window-minutes "${WINDOW_MINUTES}"
    --host "${HOST}"
)

for ip in "${EXCLUDED_IPS[@]}"; do
    FEATURE_ARGS+=(
        --exclude-ip "${ip}"
    )
done


echo
echo "SentinelFlow inference pipeline"
echo "==============================="
echo
echo "Start:       ${START}"
echo "End:         ${END}"
echo "Host:        ${HOST}"
echo "Network:     ${NETWORK}"
echo "Window:      ${WINDOW_MINUTES} minutes"
echo "Model dir:   ${MODEL_DIR}"
echo "Output dir:  ${OUTPUT_DIR}"

if [[ ${#EXCLUDED_IPS[@]} -gt 0 ]]; then
    echo "Excluded IPs: ${EXCLUDED_IPS[*]}"
fi

echo


echo "[1/5] Extracting telemetry..."

python3 "${EXTRACT_SCRIPT}" \
    --start "${START}" \
    --end "${END}" \
    --output "${RAW_FILE}"


echo
echo "[2/5] Generating host-window features..."

python3 "${FEATURE_SCRIPT}" \
    "${FEATURE_ARGS[@]}"


echo
echo "[3/5] Filtering observed windows..."

python3 "${BASELINE_SCRIPT}" \
    --input "${FEATURE_FILE}" \
    --output "${ELIGIBLE_FILE}" \
    --host "${HOST}"


echo
echo "[4/5] Preparing model features..."

python3 "${PREPARE_SCRIPT}" \
    --input "${ELIGIBLE_FILE}" \
    --output "${PREPARED_FILE}" \
    --host "${HOST}"


echo
echo "[5/5] Scoring anomalies..."

python3 "${SCORE_SCRIPT}" \
    --input "${PREPARED_FILE}" \
    --model-dir "${MODEL_DIR}" \
    --output "${SCORE_FILE}" \
    --host "${HOST}"


echo
echo "Inference completed"
echo "==================="
echo
echo "Raw telemetry:"
echo "  ${RAW_FILE}"
echo
echo "Feature dataset:"
echo "  ${FEATURE_FILE}"
echo
echo "Eligible windows:"
echo "  ${ELIGIBLE_FILE}"
echo
echo "Prepared dataset:"
echo "  ${PREPARED_FILE}"
echo
echo "Anomaly scores:"
echo "  ${SCORE_FILE}"
echo
