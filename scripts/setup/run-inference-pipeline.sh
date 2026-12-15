#!/usr/bin/env bash

set -euo pipefail


DEFAULT_WINDOW_MINUTES="5"
DEFAULT_TOP_K="5"
DEFAULT_DATA_STREAM="sentinelflow-alerts"

START=""
END=""
HOST=""
MODEL_DIR=""
BASELINE_FILE=""
OUTPUT_DIR=""

NETWORK=""
WINDOW_MINUTES="${DEFAULT_WINDOW_MINUTES}"
TOP_K="${DEFAULT_TOP_K}"
DATA_STREAM="${DEFAULT_DATA_STREAM}"

EXCLUDED_IPS=()


usage() {
    cat <<'EOF'
Usage:
  run-inference-pipeline.sh \
    --start <ISO8601> \
    --end <ISO8601> \
    --network <CIDR> \
    --host <IP> \
    --model-dir <directory> \
    --baseline <prepared-baseline.csv> \
    [options]

Required arguments:
  --start <timestamp>
      Inference interval start in ISO 8601 format.

  --end <timestamp>
      Inference interval end in ISO 8601 format.

  --network <CIDR>
     Monitored network, for example 192.168.50.0/24.

  --host <IP>
      Host to score.

  --model-dir <directory>
      Directory containing the trained host model.

  --baseline <file>
      Prepared baseline CSV used to explain
      anomalous feature deviations.

Options:
  --window-minutes <minutes>
      Feature window size.
      Default: 5

  --exclude-ip <IP>
      IP to exclude from feature generation.
      May be specified multiple times.

  --top-k <number>
      Number of contributing features included
      in each anomaly explanation.
      Default: 5

  --data-stream <name>
      Prefix for monthly Elasticsearch indices.
      Default: sentinelflow-alerts

  --output-dir <directory>
      Base directory for generated inference data.
      Default: <repository>/sample-data

  -h, --help
      Show this help message.

Environment:
  SENTINELFLOW_ES_USERNAME
      Elasticsearch runtime username.

  SENTINELFLOW_ES_PASSWORD
      Elasticsearch runtime password.

  SENTINELFLOW_ES_URL
      Optional Elasticsearch URL (default: https://localhost:9200).

  SENTINELFLOW_ES_CA
      Optional CA certificate path for extraction and indexing.

Example:
  ./scripts/setup/run-inference-pipeline.sh \
    --start 2026-10-24T13:30:00Z \
    --end 2026-10-24T14:25:00Z \
    --network 192.168.50.0/24 \
    --host 192.168.50.11 \
    --model-dir ml/models/192.168.50.11 \
    --baseline sample-data/prepared/192.168.50.11.csv \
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
            [[ $# -ge 2 ]] || \
                die "--start requires a value"

            START="$2"
            shift 2
            ;;

        --end)
            [[ $# -ge 2 ]] || \
                die "--end requires a value"

            END="$2"
            shift 2
            ;;

        --host)
            [[ $# -ge 2 ]] || \
                die "--host requires a value"

            HOST="$2"
            shift 2
            ;;

        --model-dir)
            [[ $# -ge 2 ]] || \
                die "--model-dir requires a value"

            MODEL_DIR="$2"
            shift 2
            ;;

        --baseline)
            [[ $# -ge 2 ]] || \
                die "--baseline requires a value"

            BASELINE_FILE="$2"
            shift 2
            ;;

        --network)
            [[ $# -ge 2 ]] || \
                die "--network requires a value"

            NETWORK="$2"
            shift 2
            ;;

        --window-minutes)
            [[ $# -ge 2 ]] || \
                die "--window-minutes requires a value"

            WINDOW_MINUTES="$2"
            shift 2
            ;;

        --exclude-ip)
            [[ $# -ge 2 ]] || \
                die "--exclude-ip requires a value"

            EXCLUDED_IPS+=(
                "$2"
            )

            shift 2
            ;;

        --top-k)
            [[ $# -ge 2 ]] || \
                die "--top-k requires a value"

            TOP_K="$2"
            shift 2
            ;;

        --data-stream)
            [[ $# -ge 2 ]] || \
                die "--data-stream requires a value"

            DATA_STREAM="$2"
            shift 2
            ;;

        --output-dir)
            [[ $# -ge 2 ]] || \
                die "--output-dir requires a value"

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


[[ -n "${START}" ]] || \
    die "--start is required"

[[ -n "${END}" ]] || \
    die "--end is required"

[[ -n "${NETWORK}" ]] || \
    die "--network is required; specify the monitored network in CIDR notation"

[[ -n "${HOST}" ]] || \
    die "--host is required"

[[ -n "${MODEL_DIR}" ]] || \
    die "--model-dir is required"

[[ -n "${BASELINE_FILE}" ]] || \
    die "--baseline is required"


[[ -n "${SENTINELFLOW_ES_USERNAME:-}" ]] || \
    die "SENTINELFLOW_ES_USERNAME is not configured"

[[ -n "${SENTINELFLOW_ES_PASSWORD:-}" ]] || \
    die "SENTINELFLOW_ES_PASSWORD is not configured"


if ! [[ "${WINDOW_MINUTES}" =~ ^[0-9]+$ ]] \
    || [[ "${WINDOW_MINUTES}" -le 0 ]]; then

    die "--window-minutes must be a positive integer"
fi


if ! [[ "${TOP_K}" =~ ^[0-9]+$ ]] \
    || [[ "${TOP_K}" -le 0 ]]; then

    die "--top-k must be a positive integer"
fi


SCRIPT_DIR="$(
    cd -- "$(dirname -- "${BASH_SOURCE[0]}")" \
    && pwd
)"

REPO_ROOT="$(
    cd -- "${SCRIPT_DIR}/../.." \
    && pwd
)"


EXTRACT_SCRIPT="${REPO_ROOT}/ml/src/extract.py"
FEATURE_SCRIPT="${REPO_ROOT}/ml/src/features.py"
BASELINE_SCRIPT="${REPO_ROOT}/ml/src/baseline.py"
PREPARE_SCRIPT="${REPO_ROOT}/ml/src/prepare.py"
SCORE_SCRIPT="${REPO_ROOT}/ml/src/score.py"
EXPLAIN_SCRIPT="${REPO_ROOT}/ml/src/explain.py"
INDEX_SCRIPT="${REPO_ROOT}/ml/src/index_detections.py"


for script in \
    "${EXTRACT_SCRIPT}" \
    "${FEATURE_SCRIPT}" \
    "${BASELINE_SCRIPT}" \
    "${PREPARE_SCRIPT}" \
    "${SCORE_SCRIPT}" \
    "${EXPLAIN_SCRIPT}" \
    "${INDEX_SCRIPT}"
do
    [[ -f "${script}" ]] || \
        die "Missing ${script}"
done


if [[ "${MODEL_DIR}" != /* ]]; then
    MODEL_DIR="${REPO_ROOT}/${MODEL_DIR}"
fi


if [[ "${BASELINE_FILE}" != /* ]]; then
    BASELINE_FILE="${REPO_ROOT}/${BASELINE_FILE}"
fi


[[ -d "${MODEL_DIR}" ]] || \
    die "Model directory does not exist: ${MODEL_DIR}"


[[ -f "${BASELINE_FILE}" ]] || \
    die "Baseline file does not exist: ${BASELINE_FILE}"


if [[ -z "${OUTPUT_DIR}" ]]; then
    OUTPUT_DIR="${REPO_ROOT}/sample-data"
fi


RAW_DIR="${OUTPUT_DIR}/raw"
PROCESSED_DIR="${OUTPUT_DIR}/processed"
PREPARED_DIR="${OUTPUT_DIR}/prepared"
SCORES_DIR="${OUTPUT_DIR}/scores"
EXPLANATIONS_DIR="${OUTPUT_DIR}/explanations"


mkdir -p \
    "${RAW_DIR}" \
    "${PROCESSED_DIR}" \
    "${PREPARED_DIR}" \
    "${SCORES_DIR}" \
    "${EXPLANATIONS_DIR}"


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

EXPLANATION_FILE="${EXPLANATIONS_DIR}/inference-${RUN_ID}.jsonl"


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
echo "Start:        ${START}"
echo "End:          ${END}"
echo "Host:         ${HOST}"
echo "Network:      ${NETWORK}"
echo "Window:       ${WINDOW_MINUTES} minutes"
echo "Model dir:    ${MODEL_DIR}"
echo "Baseline:     ${BASELINE_FILE}"
echo "Top features: ${TOP_K}"
echo "Data stream:  ${DATA_STREAM}"
echo "Output dir:   ${OUTPUT_DIR}"


if [[ ${#EXCLUDED_IPS[@]} -gt 0 ]]; then
    echo "Excluded IPs: ${EXCLUDED_IPS[*]}"
fi


echo
echo "[1/7] Extracting telemetry..."

EXTRACT_CONNECTION_ARGS=()
INDEX_CONNECTION_ARGS=()
if [[ -n "${SENTINELFLOW_ES_URL:-}" ]]; then
    EXTRACT_CONNECTION_ARGS+=(--es-url "${SENTINELFLOW_ES_URL}")
    INDEX_CONNECTION_ARGS+=(--elasticsearch "${SENTINELFLOW_ES_URL}")
fi
if [[ -n "${SENTINELFLOW_ES_CA:-}" ]]; then
    [[ -f "${SENTINELFLOW_ES_CA}" ]] || die "CA certificate not found: ${SENTINELFLOW_ES_CA}"
    EXTRACT_CONNECTION_ARGS+=(--ca "${SENTINELFLOW_ES_CA}")
    INDEX_CONNECTION_ARGS+=(--ca-cert "${SENTINELFLOW_ES_CA}")
fi

python3 "${EXTRACT_SCRIPT}" \
    --start "${START}" \
    --end "${END}" \
    --output "${RAW_FILE}" \
    "${EXTRACT_CONNECTION_ARGS[@]}"


echo
echo "[2/7] Generating host-window features..."

python3 "${FEATURE_SCRIPT}" \
    "${FEATURE_ARGS[@]}"


echo
echo "[3/7] Filtering observed windows..."

python3 "${BASELINE_SCRIPT}" \
    --input "${FEATURE_FILE}" \
    --output "${ELIGIBLE_FILE}" \
    --host "${HOST}"


echo
echo "[4/7] Preparing model features..."

python3 "${PREPARE_SCRIPT}" \
    --input "${ELIGIBLE_FILE}" \
    --output "${PREPARED_FILE}" \
    --host "${HOST}"


echo
echo "[5/7] Scoring anomalies..."

python3 "${SCORE_SCRIPT}" \
    --input "${PREPARED_FILE}" \
    --model-dir "${MODEL_DIR}" \
    --output "${SCORE_FILE}" \
    --host "${HOST}"


echo
echo "[6/7] Explaining anomalies..."

python3 "${EXPLAIN_SCRIPT}" \
    --baseline "${BASELINE_FILE}" \
    --input "${PREPARED_FILE}" \
    --raw-input "${FEATURE_FILE}" \
    --scores "${SCORE_FILE}" \
    --output "${EXPLANATION_FILE}" \
    --host "${HOST}" \
    --top-k "${TOP_K}" \
    --anomalies-only


echo
echo "[7/7] Indexing detections..."

python3 "${INDEX_SCRIPT}" \
    --scores "${SCORE_FILE}" \
    --explanations "${EXPLANATION_FILE}" \
    --model-dir "${MODEL_DIR}" \
    --host "${HOST}" \
    --data-stream "${DATA_STREAM}" \
    "${INDEX_CONNECTION_ARGS[@]}"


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
echo "Anomaly explanations:"
echo "  ${EXPLANATION_FILE}"
echo
echo "Elasticsearch index prefix:"
echo "  ${DATA_STREAM}"
echo
