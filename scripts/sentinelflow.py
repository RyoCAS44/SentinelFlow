#!/usr/bin/env python3
"""SentinelFlow command line entry point (development version)."""

import argparse
import ipaddress
import json
import os
import shutil
import socket
from pathlib import Path
import subprocess
import sys
from urllib.parse import urlsplit

ROOT = Path(__file__).resolve().parents[1]


def load_config(path):
    with path.open(encoding="utf-8") as source:
        config = json.load(source)
    return validate_config(config)


def validate_config(config):
    if not isinstance(config, dict):
        raise ValueError("Configuration must be a JSON object")
    allowed = {"network", "capture_interface", "elasticsearch_url", "elasticsearch_ca", "detection_index_prefix"}
    if set(config) != allowed or not all(isinstance(config.get(key), str) and config[key].strip() for key in allowed):
        raise ValueError("Configuration must contain the five non-empty string fields from the example")
    ipaddress.ip_network(config["network"], strict=True)
    url = urlsplit(config["elasticsearch_url"])
    if url.scheme != "https" or not url.hostname or url.username or url.password or url.query or url.fragment:
        raise ValueError("Elasticsearch URL must be HTTPS and must not contain credentials")
    prefix = config["detection_index_prefix"]
    if not prefix.startswith("sentinelflow-alerts") or any(c not in "abcdefghijklmnopqrstuvwxyz0123456789-" for c in prefix):
        raise ValueError("Detection index prefix must start with sentinelflow-alerts and use lowercase letters, digits or hyphens")
    return config


def service_status(command):
    try:
        result = subprocess.run(command, capture_output=True, text=True, timeout=10, check=False)
    except (OSError, subprocess.TimeoutExpired):
        return "unavailable"
    if result.returncode != 0:
        if command[0] == "systemctl" and result.stdout.strip() in {"inactive", "failed", "activating", "deactivating", "unknown"}:
            return result.stdout.strip()
        if command[0] == "docker" and "permission denied" in result.stderr.lower():
            return "unknown (Docker access denied for current user)"
        return "unavailable or not running"
    return result.stdout.strip() or "unknown"


def interface_state(name):
    """Read the Linux operational state; availability does not prove capture visibility."""
    try:
        return (Path("/sys/class/net") / name / "operstate").read_text(encoding="utf-8").strip() or "unknown"
    except OSError:
        return "unknown"


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--config", type=Path, default=Path("/etc/sentinelflow/sentinelflow.json"))
    sub = parser.add_subparsers(dest="command", required=True)
    sub.add_parser("interfaces", help="List network interfaces detected by the operating system")
    init = sub.add_parser("init-config", help="Create a new configuration without overwriting an existing file")
    init.add_argument("--network", required=True)
    init.add_argument("--capture-interface", required=True)
    init.add_argument("--elasticsearch-url", default="https://localhost:9200")
    init.add_argument("--elasticsearch-ca", required=True)
    init.add_argument("--detection-index-prefix", default="sentinelflow-alerts")
    sub.add_parser("check-config", help="Validate configuration without changing the system")
    sub.add_parser("status", help="Show configured settings and service states")
    sub.add_parser("check-install", help="Check local prerequisites without modifying the system")
    baseline = sub.add_parser("baseline", help="Build baseline datasets for an interval")
    for option in ("start", "end", "output-dir"):
        baseline.add_argument("--" + option, required=True)
    baseline.add_argument("--host", action="append", default=[])
    baseline.add_argument("--exclude-ip", action="append", default=[])
    baseline.add_argument("--require-suricata", action="store_true")
    prepare = sub.add_parser("prepare", help="Prepare a per-host baseline for model training")
    for option in ("input", "output", "host"):
        prepare.add_argument("--" + option, required=True)
    train = sub.add_parser("train", help="Train a model using a prepared per-host baseline")
    for option in ("input", "output-dir", "host"):
        train.add_argument("--" + option, required=True)
    train.add_argument("--n-estimators", type=int, default=300)
    train.add_argument("--contamination", default="auto")
    train.add_argument("--random-state", type=int, default=42)
    detect = sub.add_parser("detect", help="Run inference for a host and time interval")
    for option in ("start", "end", "host", "model-dir", "baseline", "output-dir"):
        detect.add_argument("--" + option, required=True)
    detect.add_argument("--exclude-ip", action="append", default=[])
    args = parser.parse_args(argv)
    try:
        if args.command == "interfaces":
            interfaces = socket.if_nameindex()
            if not interfaces:
                print("No network interfaces were reported by the operating system.")
            for _, name in interfaces:
                print(f"{name}: {interface_state(name)}")
            print("A listed interface is not necessarily active or able to observe the desired traffic.")
            return 0
        if args.command == "init-config":
            config = validate_config({"network": args.network, "capture_interface": args.capture_interface,
                                      "elasticsearch_url": args.elasticsearch_url, "elasticsearch_ca": args.elasticsearch_ca,
                                      "detection_index_prefix": args.detection_index_prefix})
            descriptor = os.open(args.config, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
            with os.fdopen(descriptor, "w", encoding="utf-8") as destination:
                json.dump(config, destination, indent=2)
                destination.write("\n")
            print(f"Configuration created: {args.config}. Interface and connectivity have not been verified.")
            return 0
        config = load_config(args.config)
        if args.command == "check-config":
            print("Configuration syntax is valid. Interface, certificates and connectivity were not checked.")
            return 0
        if args.command == "check-install":
            try:
                names = {name for _, name in socket.if_nameindex()}
            except OSError:
                names = set()
            checks = {
                "Configured interface exists": config["capture_interface"] in names,
                "Elasticsearch CA is readable": os.access(config["elasticsearch_ca"], os.R_OK) and Path(config["elasticsearch_ca"]).is_file(),
                "Docker command available": shutil.which("docker") is not None,
                "Zeek command available": shutil.which("zeek") is not None,
                "Suricata command available": shutil.which("suricata") is not None,
                "Filebeat command available": shutil.which("filebeat") is not None,
            }
            for label, ok in checks.items():
                print(f"{'OK' if ok else 'CHECK'} {label}")
            print("These checks do not verify traffic visibility, services, connectivity or sensor configuration.")
            return 0 if all(checks.values()) else 1
        if args.command == "status":
            print(f"Network: {config['network']}")
            print(f"Configured capture interface: {config['capture_interface']} (not verified)")
            for name in ("zeek", "suricata", "filebeat"):
                print(f"{name}: {service_status(['systemctl', 'is-active', name])}")
            for name in ("sentinelflow-elasticsearch", "sentinelflow-kibana"):
                print(f"{name}: {service_status(['docker', 'inspect', '--format', '{{.State.Status}}', name])}")
            print("Service state does not verify capture, ingestion, connectivity or model health.")
            return 0
        if args.command == "prepare":
            command = [sys.executable, str(ROOT / "ml/src/prepare.py"),
                       "--input", args.input, "--output", args.output, "--host", args.host]
            return subprocess.run(command, check=False).returncode
        if args.command == "train":
            command = [sys.executable, str(ROOT / "ml/src/train.py"),
                       "--input", args.input, "--output-dir", args.output_dir,
                       "--host", args.host, "--n-estimators", str(args.n_estimators),
                       "--contamination", args.contamination, "--random-state", str(args.random_state)]
            return subprocess.run(command, check=False).returncode
        if not os.environ.get("SENTINELFLOW_ES_USERNAME") or not os.environ.get("SENTINELFLOW_ES_PASSWORD"):
            raise ValueError("Set SENTINELFLOW_ES_USERNAME and SENTINELFLOW_ES_PASSWORD before accessing Elasticsearch")
        env = os.environ.copy()
        env["SENTINELFLOW_ES_URL"] = config["elasticsearch_url"]
        env["SENTINELFLOW_ES_CA"] = config["elasticsearch_ca"]
        if args.command == "baseline":
            command = ["bash", str(ROOT / "scripts/setup/run-baseline-pipeline.sh"),
                       "--start", args.start, "--end", args.end, "--network", config["network"],
                       "--output-dir", args.output_dir]
            for address in args.host:
                command.extend(["--host", address])
            for address in args.exclude_ip:
                command.extend(["--exclude-ip", address])
            if args.require_suricata:
                command.append("--require-suricata")
            return subprocess.run(command, env=env, check=False).returncode
        command = ["bash", str(ROOT / "scripts/setup/run-inference-pipeline.sh"),
                   "--start", args.start, "--end", args.end, "--network", config["network"],
                   "--host", args.host, "--model-dir", args.model_dir, "--baseline", args.baseline,
                   "--output-dir", args.output_dir, "--data-stream", config["detection_index_prefix"]]
        for address in args.exclude_ip:
            command.extend(["--exclude-ip", address])
        return subprocess.run(command, env=env, check=False).returncode
    except (OSError, ValueError, json.JSONDecodeError) as exc:
        print(f"SentinelFlow: {exc}", file=sys.stderr)
        return 1


if __name__ == "__main__":
    sys.exit(main())
