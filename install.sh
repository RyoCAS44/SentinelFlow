#!/usr/bin/env bash
set -euo pipefail

usage() {
  cat <<'EOF'
Usage: bash install.sh --prefix DIRECTORY [--requirements FILE]

Installs SentinelFlow application files and a Python environment into a new
directory. The parent of DIRECTORY must already exist. Defaults to the
repository's ml/requirements.txt; use --requirements to choose another file.
Requires Linux, Python 3 with venv and pip, and access to a package source.
It does not install or configure Zeek, Suricata, Filebeat, Docker, Elasticsearch,
Kibana, certificates, credentials, or system services.
EOF
}

prefix=""
requirements=""
while [[ $# -gt 0 ]]; do
  case "$1" in
    --prefix) [[ $# -ge 2 ]] || { usage >&2; exit 2; }; prefix="$2"; shift 2 ;;
    --requirements) [[ $# -ge 2 ]] || { usage >&2; exit 2; }; requirements="$2"; shift 2 ;;
    -h|--help) usage; exit 0 ;;
    *) echo "Unknown argument: $1" >&2; usage >&2; exit 2 ;;
  esac
done

[[ -n "$prefix" ]] || { echo "--prefix is required" >&2; exit 2; }
[[ "$(uname -s)" == Linux ]] || { echo "Linux is required" >&2; exit 1; }
command -v python3 >/dev/null || { echo "Python 3 is required" >&2; exit 1; }
root="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd)"
requirements="${requirements:-$root/ml/requirements.txt}"
exec python3 "$root/scripts/setup/install_app.py" --prefix "$prefix" --requirements "$requirements"
