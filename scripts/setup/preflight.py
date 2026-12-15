#!/usr/bin/env python3
"""Read-only deployment checks for SentinelFlow (Julio Romero)."""

import importlib.util
import importlib.metadata
import platform
import shutil
import subprocess
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
MODULES = {"requests": "requests", "numpy": "numpy", "joblib": "joblib", "scikit-learn": "sklearn"}


def command_status(command):
    """Return a short result without raising if a tool is absent or unresponsive."""
    if not shutil.which(command[0]):
        return False, "not found"
    try:
        result = subprocess.run(command, capture_output=True, text=True, timeout=10, check=False)
    except (OSError, subprocess.TimeoutExpired) as exc:
        return False, str(exc)
    output = (result.stdout or result.stderr).strip().splitlines()
    return result.returncode == 0, output[0] if output else f"exit {result.returncode}"


def dependency_status(distribution, module):
    """Report availability and installed version without importing the package."""
    if importlib.util.find_spec(module) is None:
        return False, "not installed in this interpreter"
    try:
        return True, f"available; version {importlib.metadata.version(distribution)}"
    except importlib.metadata.PackageNotFoundError:
        return True, "module available; distribution version unknown"


def main():
    print("SentinelFlow preflight (read-only)")
    print(f"Host: {platform.system()} {platform.release()}; Python {platform.python_version()}")
    print("These checks do not prove installation, capture visibility or detection quality.\n")

    for label, command in (("Docker CLI", ["docker", "--version"]),
                           ("Docker Compose", ["docker", "compose", "version"]),
                           ("Docker engine", ["docker", "info", "--format", "{{.ServerVersion}}"])):
        ok, detail = command_status(command)
        print(f"{'OK' if ok else 'CHECK'} {label}: {detail}")

    for label, module in MODULES.items():
        available, detail = dependency_status(label, module)
        print(f"{'OK' if available else 'CHECK'} Python module {label}: {detail}")

    dashboard = ROOT / "dashboards" / "sentinelflow-dashboard.ndjson"
    print(f"{'OK' if dashboard.is_file() else 'CHECK'} Dashboard export: {'present' if dashboard.is_file() else 'not found in repository'}")

    compose_dir = ROOT / "docker"
    required = ["certs/elasticsearch/elasticsearch.key.pem", "certs/elasticsearch/elasticsearch.fullchain.pem",
                "certs/elasticsearch/root-ca.cert.pem", "certs/kibana/kibana.key.pem",
                "certs/kibana/kibana.fullchain.pem", "certs/kibana/root-ca.cert.pem",
                "config/kibana/kibana.keystore"]
    missing = [name for name in required if not (compose_dir / name).is_file()]
    print(f"{'OK' if not missing else 'CHECK'} Compose TLS and keystore files: {len(missing)} missing")
    for name in missing:
        print(f"  missing: docker/{name}")

    if platform.system() == "Linux":
        for binary in ("zeek", "suricata", "filebeat"):
            print(f"{'OK' if shutil.which(binary) else 'CHECK'} Sensor tool {binary}: {'found in PATH' if shutil.which(binary) else 'not found in PATH'}")
    else:
        print("CHECK Platform: SentinelFlow targets Linux; this host is not a supported deployment platform.")
    print("CHECK Network interface, authorized traffic visibility, sensor health and disk capacity must be verified on the target.")
    return 0


if __name__ == "__main__":
    sys.exit(main())
