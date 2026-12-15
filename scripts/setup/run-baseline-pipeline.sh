#!/usr/bin/env bash

set -euo pipefail


DEFAULT_WINDOW_MINUTES="5"

START=""
END=""
NETWORK=""
WINDOW_MINUTES="${DEFAULT_WINDOW_MINUTES}"
OUTPUT_DIR=""
REQUIRE_SURICATA=0

EXCLUDED_IPS=()
HOSTS=()


usage() {
    cat <<'EOF'
Usage:
  run-baseline-pipeline.sh \
    --start <ISO8601> \
    --end <ISO8601> \
    --network <CIDR> \
    [options]

Required arguments:
  --start <timestamp>
      Extraction start time in ISO 8601 format.
      Example: 2026-10-20T10:00:00Z

  --end <timestamp>
      Extraction end time in ISO 8601 format.
      Example: 2026-10-20T12:00:00Z

  --network <CIDR>
      Monitored network, for example 192.168.50.0/24.

Options:
  --window-minutes <minutes>
      Feature aggregation window.
      Default: 5

  --exclude-ip <IP>
      Exclude an IP from host feature generation.
      Can be specified multiple times.

  --host <IP>
      Explicitly select a monitored host.
      Can be specified multiple times.

  --require-suricata
      Require both Zeek and Suricata observability
      for rows included in the final training dataset.

  --output-dir <directory>
      Base directory for generated local datasets.
      Default: <repository>/sample-data

  -h, --help
      Show this help message.

Environment:
  SENTINELFLOW_ES_USERNAME
      Elasticsearch username.

  SENTINELFLOW_ES_PASSWORD
      Elasticsearch password.

  SENTINELFLOW_ES_URL
      Optional Elasticsearch URL (default: https://localhost:9200).

  SENTINELFLOW_ES_CA
      Optional CA certificate path for Elasticsearch.

Example:
  ./scripts/setup/run-baseline-pipeline.sh \
    --start 2026-10-20T10:00:00Z \
    --end 2026-10-20T12:00:00Z \
    --network 192.168.50.0/24 \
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

        --host)
            [[ $# -ge 2 ]] || die "--host requires a value"
            HOSTS+=("$2")
            shift 2
            ;;

        --require-suricata)
            REQUIRE_SURICATA=1
            shift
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
[[ -n "${NETWORK}" ]] || die "--network is required; specify the monitored network in CIDR notation"

[[ -n "${SENTINELFLOW_ES_USERNAME:-}" ]] || \
    die "SENTINELFLOW_ES_USERNAME is not configured"

[[ -n "${SENTINELFLOW_ES_PASSWORD:-}" ]] || \
    die "SENTINELFLOW_ES_PASSWORD is not configured"


SCRIPT_DIR="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd)"
REPO_ROOT="$(cd -- "${SCRIPT_DIR}/../.." && pwd)"

EXTRACT_SCRIPT="${REPO_ROOT}/ml/src/extract.py"
FEATURE_SCRIPT="${REPO_ROOT}/ml/src/features.py"
BASELINE_SCRIPT="${REPO_ROOT}/ml/src/baseline.py"


[[ -f "${EXTRACT_SCRIPT}" ]] || \
    die "Missing ${EXTRACT_SCRIPT}"

[[ -f "${FEATURE_SCRIPT}" ]] || \
    die "Missing ${FEATURE_SCRIPT}"

[[ -f "${BASELINE_SCRIPT}" ]] || \
    die "Missing ${BASELINE_SCRIPT}"


if [[ -z "${OUTPUT_DIR}" ]]; then
    OUTPUT_DIR="${REPO_ROOT}/sample-data"
fi


RAW_DIR="${OUTPUT_DIR}/raw"
PROCESSED_DIR="${OUTPUT_DIR}/processed"

mkdir -p \
    "${RAW_DIR}" \
    "${PROCESSED_DIR}"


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

RUN_ID="${SAFE_START}--${SAFE_END}"

RAW_FILE="${RAW_DIR}/telemetry-${RUN_ID}.ndjson"
FEATURE_FILE="${PROCESSED_DIR}/features-${RUN_ID}.csv"
TRAINING_FILE="${PROCESSED_DIR}/baseline-${RUN_ID}.csv"


FEATURE_ARGS=(
    --input "${RAW_FILE}"
    --output "${FEATURE_FILE}"
    --start "${START}"
    --end "${END}"
    --network "${NETWORK}"
    --window-minutes "${WINDOW_MINUTES}"
)

for ip in "${EXCLUDED_IPS[@]}"; do
    FEATURE_ARGS+=(
        --exclude-ip "${ip}"
    )
done

for host in "${HOSTS[@]}"; do
    FEATURE_ARGS+=(
        --host "${host}"
    )
done


BASELINE_ARGS=(
    --input "${FEATURE_FILE}"
    --output "${TRAINING_FILE}"
)

for host in "${HOSTS[@]}"; do
    BASELINE_ARGS+=(
        --host "${host}"
    )
done

if [[ "${REQUIRE_SURICATA}" -eq 1 ]]; then
    BASELINE_ARGS+=(
        --require-suricata
    )
fi


echo
echo "SentinelFlow baseline pipeline"
echo "=============================="
echo
echo "Start:          ${START}"
echo "End:            ${END}"
echo "Network:        ${NETWORK}"
echo "Window:         ${WINDOW_MINUTES} minutes"
echo "Output:         ${OUTPUT_DIR}"

if [[ ${#EXCLUDED_IPS[@]} -gt 0 ]]; then
    echo "Excluded IPs:   ${EXCLUDED_IPS[*]}"
fi

if [[ ${#HOSTS[@]} -gt 0 ]]; then
    echo "Explicit hosts: ${HOSTS[*]}"
fi

echo


echo "[1/3] Extracting telemetry..."

EXTRACT_CONNECTION_ARGS=()
if [[ -n "${SENTINELFLOW_ES_URL:-}" ]]; then
    EXTRACT_CONNECTION_ARGS+=(--es-url "${SENTINELFLOW_ES_URL}")
fi
if [[ -n "${SENTINELFLOW_ES_CA:-}" ]]; then
    [[ -f "${SENTINELFLOW_ES_CA}" ]] || die "CA certificate not found: ${SENTINELFLOW_ES_CA}"
    EXTRACT_CONNECTION_ARGS+=(--ca "${SENTINELFLOW_ES_CA}")
fi

python3 "${EXTRACT_SCRIPT}" \
    --start "${START}" \
    --end "${END}" \
    --output "${RAW_FILE}" \
    "${EXTRACT_CONNECTION_ARGS[@]}"


echo
echo "[2/3] Generating host-window features..."

python3 "${FEATURE_SCRIPT}" \
    "${FEATURE_ARGS[@]}"


echo
echo "[3/3] Building ML baseline dataset..."

python3 "${BASELINE_SCRIPT}" \
    "${BASELINE_ARGS[@]}"


echo
echo "Pipeline completed"
echo "=================="
echo
echo "Raw telemetry:"
echo "  ${RAW_FILE}"
echo
echo "Feature dataset:"
echo "  ${FEATURE_FILE}"
echo
echo "Training baseline:"
echo "  ${TRAINING_FILE}"
echo
