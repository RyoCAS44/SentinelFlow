#!/usr/bin/env python3
"""Check the structure and saved-object references in a Kibana NDJSON export."""

import argparse
import json
from pathlib import Path
import sys

DEFAULT_EXPORT = Path(__file__).resolve().parents[2] / "dashboards/sentinelflow-dashboard.ndjson"


def check(path):
    objects = []
    with path.open(encoding="utf-8") as source:
        for line_number, line in enumerate(source, 1):
            if not line.strip():
                continue
            try:
                obj = json.loads(line)
            except json.JSONDecodeError as exc:
                raise ValueError(f"Invalid JSON on line {line_number}: {exc.msg}") from exc
            if not isinstance(obj, dict):
                raise ValueError(f"Line {line_number} is not a JSON object")
            objects.append(obj)

    saved = [obj for obj in objects if "type" in obj and "id" in obj]
    keys = [(obj["type"], obj["id"]) for obj in saved]
    if len(set(keys)) != len(keys):
        raise ValueError("Export contains duplicate saved-object identifiers")
    if not any(obj.get("type") == "dashboard" for obj in saved):
        raise ValueError("Export does not contain a dashboard")
    known = set(keys)
    for obj in saved:
        for ref in obj.get("references", []):
            if (ref.get("type"), ref.get("id")) not in known:
                raise ValueError(f"Missing saved-object reference: {ref.get('type')}/{ref.get('id')}")
    for obj in objects:
        if obj.get("missingRefCount", 0) or obj.get("missingReferences") or obj.get("excludedObjectsCount", 0):
            raise ValueError("Export summary reports missing or excluded objects")
    return len(saved)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("file", nargs="?", type=Path, default=DEFAULT_EXPORT)
    args = parser.parse_args()
    try:
        count = check(args.file)
    except (OSError, ValueError, TypeError, AttributeError) as exc:
        print(f"Dashboard export check failed: {exc}", file=sys.stderr)
        return 1
    print(f"Dashboard export: {count} saved objects; all listed references are present.")
    print("This offline check does not verify Kibana compatibility or panel behavior.")
    return 0


if __name__ == "__main__":
    sys.exit(main())
