#!/usr/bin/env python3
"""Stage SentinelFlow application files into a new directory, without installing services."""

import argparse
from pathlib import Path
import shutil
import sys

ROOT = Path(__file__).resolve().parents[2]
FILES = (
    *(f"ml/src/{name}.py" for name in ("analyze", "baseline", "explain", "extract", "features", "index_detections", "prepare", "score", "train")),
    "ml/requirements.txt", "ml/requirements-kali-python314.txt", "scripts/sentinelflow.py",
    *(f"scripts/setup/{name}" for name in ("bootstrap_python.py", "check_dashboard.py", "check_telemetry.py", "environment_report.py", "install_template.py", "preflight.py", "run-baseline-pipeline.sh", "run-inference-pipeline.sh")),
    "config/elasticsearch/sentinelflow-alerts-template.json", "config/sentinelflow.example.json",
    "dashboards/sentinelflow-dashboard.ndjson", "docker/compose.yaml",
)


def stage(source, destination):
    source = source.resolve(strict=True)
    destination = destination.absolute()
    if source == destination.resolve() or source in destination.resolve().parents:
        raise ValueError("Destination must be outside the source tree")
    selected = []
    for relative in FILES:
        path = source / relative
        if not path.is_file() or any(parent.is_symlink() for parent in (path, *path.parents) if parent != source and source in parent.parents):
            raise ValueError(f"Missing or unsafe source file: {relative}")
        selected.append(Path(relative))
    destination.mkdir(parents=False, exist_ok=False)
    for relative in selected:
        target = destination / relative
        target.parent.mkdir(parents=True, exist_ok=True)
        shutil.copy2(source / relative, target)
    return len(selected)


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("destination", type=Path, help="New directory outside the source tree")
    args = parser.parse_args(argv)
    try:
        count = stage(ROOT, args.destination)
    except (OSError, ValueError) as exc:
        print(f"Staging failed: {exc}", file=sys.stderr)
        print("If a destination was created, it may contain a partial copy; inspect it before removing it.", file=sys.stderr)
        return 1
    print(f"Staged {count} application files at {args.destination}.")
    print("Services, dependencies, certificates and configuration are not installed.")
    return 0


if __name__ == "__main__":
    sys.exit(main())
