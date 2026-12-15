#!/usr/bin/env python3
"""Check recent Zeek and Suricata telemetry in Elasticsearch, without writing data."""

import argparse
import base64
import getpass
import json
import os
import ssl
import sys
from urllib.error import HTTPError, URLError
from urllib.parse import urlsplit
from urllib.request import Request, urlopen

DATASETS = ("zeek.connection", "zeek.dns", "suricata.eve")


def check(url, ca, username, password, minutes):
    parts = urlsplit(url)
    if parts.scheme != "https" or not parts.hostname or parts.username or parts.password or parts.query or parts.fragment:
        raise ValueError("Elasticsearch URL must be HTTPS without credentials, query or fragment")
    if minutes < 1 or minutes > 10080:
        raise ValueError("Minutes must be between 1 and 10080")
    payload = {"size": 0, "query": {"range": {"@timestamp": {"gte": f"now-{minutes}m", "lte": "now"}}},
               "aggs": {"datasets": {"filters": {"filters": {
                   name: {"term": {"event.dataset": name}} for name in DATASETS
               }}}}}
    token = base64.b64encode(f"{username}:{password}".encode()).decode("ascii")
    request = Request(url.rstrip("/") + "/filebeat-*/_search", data=json.dumps(payload).encode(),
                      headers={"Content-Type": "application/json", "Authorization": "Basic " + token}, method="POST")
    with urlopen(request, context=ssl.create_default_context(cafile=ca), timeout=30) as response:
        result = json.load(response)
    if result.get("timed_out") or result.get("_shards", {}).get("failed", 0):
        raise ValueError("Elasticsearch returned incomplete search results")
    buckets = result["aggregations"]["datasets"]["buckets"]
    return {name: buckets[name]["doc_count"] for name in DATASETS}


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--url", default="https://localhost:9200")
    parser.add_argument("--ca", help="CA certificate for Elasticsearch")
    parser.add_argument("--username", default=os.environ.get("SENTINELFLOW_ES_USERNAME"), required=not bool(os.environ.get("SENTINELFLOW_ES_USERNAME")))
    parser.add_argument("--minutes", type=int, default=15)
    args = parser.parse_args(argv)
    password = os.environ.get("SENTINELFLOW_ES_PASSWORD")
    if password is None:
        password = getpass.getpass("Elasticsearch password: ")
    try:
        counts = check(args.url, args.ca, args.username, password, args.minutes)
    except HTTPError as exc:
        print(f"Telemetry check failed: Elasticsearch returned HTTP {exc.code}", file=sys.stderr)
        return 1
    except (OSError, URLError, ValueError, KeyError, TypeError) as exc:
        print(f"Telemetry check failed: {exc}", file=sys.stderr)
        return 1
    for dataset in DATASETS:
        print(f"{dataset}: {counts[dataset]} events in the last {args.minutes} minutes")
    print("Zero events may mean no matching traffic; counts do not prove complete capture.")
    return 0


if __name__ == "__main__":
    sys.exit(main())
