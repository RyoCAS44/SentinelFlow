#!/usr/bin/env python3
"""Print installed Python dependency versions for deployment records."""

import importlib.metadata
import json
import platform

PACKAGES = ("requests", "numpy", "joblib", "scikit-learn", "scipy", "threadpoolctl", "urllib3", "certifi", "charset-normalizer", "idna", "cloudpickle", "narwhals")


def report():
    versions = {}
    for package in PACKAGES:
        try:
            versions[package] = importlib.metadata.version(package)
        except importlib.metadata.PackageNotFoundError:
            versions[package] = None
    return {"python": platform.python_version(), "platform": platform.system(),
            "architecture": platform.machine(), "packages": versions}


if __name__ == "__main__":
    print(json.dumps(report(), indent=2, sort_keys=True))
