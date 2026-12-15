#!/usr/bin/env python3
"""Install the SentinelFlow index template without replacing an existing one."""

import argparse
import base64
import getpass
import json
import os
from pathlib import Path
import ssl
import sys
from urllib.error import HTTPError, URLError
from urllib.parse import urlsplit
from urllib.request import Request, urlopen

TEMPLATE = Path(__file__).resolve().parents[2] / "config/elasticsearch/sentinelflow-alerts-template.json"


def install(url, username, password, ca=None):
    parts = urlsplit(url)
    if parts.scheme != "https" or not parts.hostname or parts.username or parts.password or parts.query or parts.fragment:
        raise ValueError("Elasticsearch URL must be an HTTPS URL without credentials, query or fragment")
    template = json.loads(TEMPLATE.read_text(encoding="utf-8"))
    context = ssl.create_default_context(cafile=ca)
    credentials = base64.b64encode(f"{username}:{password}".encode()).decode("ascii")
    request = Request(
        url.rstrip("/") + "/_index_template/sentinelflow-alerts?create=true",
        data=json.dumps(template).encode("utf-8"),
        headers={"Content-Type": "application/json", "Authorization": "Basic " + credentials},
        method="PUT",
    )
    with urlopen(request, context=context, timeout=30) as response:
        result = json.load(response)
    if result.get("acknowledged") is not True:
        raise ValueError("Elasticsearch did not acknowledge the template")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--url", default="https://localhost:9200", help="HTTPS Elasticsearch URL")
    parser.add_argument("--ca", help="Path to the Elasticsearch CA certificate")
    parser.add_argument("--username", default=os.environ.get("SENTINELFLOW_ES_USERNAME"), required=not bool(os.environ.get("SENTINELFLOW_ES_USERNAME")))
    args = parser.parse_args()
    password = os.environ.get("SENTINELFLOW_ES_PASSWORD")
    if password is None:
        password = getpass.getpass("Elasticsearch password: ")
    try:
        install(args.url, args.username, password, args.ca)
    except HTTPError as exc:
        print(f"Template installation failed: Elasticsearch returned HTTP {exc.code}. An existing template is never replaced.", file=sys.stderr)
        return 1
    except (OSError, URLError, ValueError, json.JSONDecodeError) as exc:
        print(f"Template installation failed: {exc}", file=sys.stderr)
        return 1
    print("SentinelFlow index template installed.")
    return 0


if __name__ == "__main__":
    sys.exit(main())
