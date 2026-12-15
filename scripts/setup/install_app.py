#!/usr/bin/env python3
"""Install the SentinelFlow application files into a new local prefix."""

import argparse
import os
from pathlib import Path
import subprocess
import sys

from stage_linux import ROOT, stage

WRAPPER = '''#!/bin/sh
set -eu
PREFIX=$(CDPATH= cd -- "$(dirname -- "$0")/.." && pwd)
if [ -x "$PREFIX/venv/bin/python3" ]; then
    PATH="$PREFIX/venv/bin:$PATH"
    export PATH
fi
exec python3 "$PREFIX/app/scripts/sentinelflow.py" "$@"
'''


def install(prefix, requirements=None):
    prefix = prefix.absolute()
    resolved = prefix.resolve()
    if ROOT.resolve() == resolved or ROOT.resolve() in resolved.parents:
        raise ValueError("Installation prefix must be outside the source tree")
    prefix.mkdir(parents=False, exist_ok=False)
    count = stage(ROOT, prefix / "app")
    binary_dir = prefix / "bin"
    binary_dir.mkdir()
    wrapper = binary_dir / "sentinelflow"
    wrapper.write_text(WRAPPER, encoding="utf-8", newline="\n")
    wrapper.chmod(0o755)
    if requirements is not None:
        subprocess.run([sys.executable, str(ROOT / "scripts/setup/bootstrap_python.py"),
                        "--venv", str(prefix / "venv"), "--requirements", str(requirements)], check=True)
    return count


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--prefix", type=Path, required=True, help="New installation directory; its parent must exist")
    parser.add_argument("--requirements", type=Path, help="Create an isolated Python environment and install this requirements file")
    args = parser.parse_args(argv)
    if os.name != "posix" or not sys.platform.startswith("linux"):
        print("This development installer runs on Linux only.", file=sys.stderr)
        return 1
    try:
        if args.requirements is not None and not args.requirements.is_file():
            raise ValueError(f"Requirements file not found: {args.requirements}")
        count = install(args.prefix, args.requirements)
    except (OSError, ValueError, subprocess.CalledProcessError) as exc:
        print(f"Installation failed: {exc}", file=sys.stderr)
        print("If the prefix was created, it may contain a partial installation; inspect it before removing it.", file=sys.stderr)
        return 1
    print(f"Installed {count} application files under {args.prefix}.")
    print(f"Command: {args.prefix / 'bin/sentinelflow'}")
    if args.requirements is None:
        print("Python dependencies still require setup.")
    print("Configuration, sensors, certificates and services still require setup.")
    return 0


if __name__ == "__main__":
    sys.exit(main())
