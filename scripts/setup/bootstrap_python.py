#!/usr/bin/env python3
"""Create a new isolated Python environment for SentinelFlow."""

import argparse
import os
import subprocess
import sys
import venv
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]


def main(argv=None):
    parser = argparse.ArgumentParser(description="Create a new SentinelFlow Python environment and install its dependencies.")
    parser.add_argument("--venv", type=Path, default=ROOT / ".venv", help="New environment directory (default: repository .venv).")
    parser.add_argument("--requirements", type=Path, default=ROOT / "ml" / "requirements.txt", help="Requirements file to install.")
    args = parser.parse_args(argv)

    target = args.venv.expanduser().absolute()
    if target.exists() or target.is_symlink():
        parser.error(f"Environment path already exists; choose a new path: {target}")

    requirements = args.requirements.expanduser().absolute()
    if not requirements.is_file():
        parser.error(f"Requirements file not found: {requirements}")

    print(f"Creating a Python environment at {target}", flush=True)
    try:
        venv.create(target, with_pip=True)
        interpreter = target / ("Scripts/python.exe" if os.name == "nt" else "bin/python")
        subprocess.run([str(interpreter), "-m", "pip", "install", "-r", str(requirements)], check=True)
    except (OSError, subprocess.CalledProcessError) as exc:
        print(f"Setup failed: {exc}", file=sys.stderr)
        print(f"The incomplete environment remains at {target}; inspect it before removing or replacing it.", file=sys.stderr)
        return 1

    print("\nPython dependencies installed. Validate their versions and compatibility on the target.")
    if (ROOT / "tests").is_dir():
        print(f"Run tests with: {interpreter} -m unittest discover -s {ROOT / 'tests'} -v")
    else:
        print("The installation does not include the repository test suite.")
    print("This step does not configure Elasticsearch, Kibana, sensors or packet capture.")
    return 0


if __name__ == "__main__":
    sys.exit(main())
