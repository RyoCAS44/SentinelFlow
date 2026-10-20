#!/usr/bin/env python3

import argparse
import json
import os
import sys

import requests
from requests.auth import HTTPBasicAuth


DEFAULT_ES_URL = "https://localhost:9200"
DEFAULT_INDEX = "filebeat-*"
DEFAULT_CA = "/etc/filebeat/certs/root-ca.cert.pem"
PAGE_SIZE = 1000


def parse_args():
    parser = argparse.ArgumentParser(
        description=(
            "Extract SentinelFlow telemetry from Elasticsearch "
            "into an NDJSON file."
        )
    )

    parser.add_argument(
        "--start",
        required=True,
        help=(
            "Start time in ISO 8601 format, "
            "for example 2026-10-20T10:00:00Z"
        ),
    )

    parser.add_argument(
        "--end",
        required=True,
        help=(
            "End time in ISO 8601 format, "
            "for example 2026-10-20T12:00:00Z"
        ),
    )

    parser.add_argument(
        "--output",
        required=True,
        help="Output NDJSON file.",
    )

    parser.add_argument(
        "--es-url",
        default=DEFAULT_ES_URL,
        help=(
            "Elasticsearch URL. "
            f"Default: {DEFAULT_ES_URL}"
        ),
    )

    parser.add_argument(
        "--index",
        default=DEFAULT_INDEX,
        help=(
            "Elasticsearch index pattern. "
            f"Default: {DEFAULT_INDEX}"
        ),
    )

    parser.add_argument(
        "--ca",
        default=DEFAULT_CA,
        help=(
            "CA certificate used to verify Elasticsearch TLS. "
            f"Default: {DEFAULT_CA}"
        ),
    )

    return parser.parse_args()


def get_credentials():
    username = os.getenv(
        "SENTINELFLOW_ES_USERNAME"
    )

    password = os.getenv(
        "SENTINELFLOW_ES_PASSWORD"
    )

    if not username or not password:
        print(
            "Missing SENTINELFLOW_ES_USERNAME "
            "or SENTINELFLOW_ES_PASSWORD",
            file=sys.stderr,
        )

        sys.exit(1)

    return username, password


def build_query(start, end):
    return {
        "_source": [
            "@timestamp",

            "event.dataset",
            "event.duration",
            "event.outcome",
            "event.severity",

            "source.ip",
            "source.port",
            "source.bytes",
            "source.packets",

            "destination.ip",
            "destination.port",
            "destination.bytes",
            "destination.packets",

            "network.bytes",
            "network.packets",
            "network.transport",
            "network.protocol",
            "network.direction",
            "network.community_id",

            "zeek.connection.state",

            "zeek.stats",
            "zeek.capture_loss",

            "dns.question.name",
            "dns.response_code",

            "suricata.eve.event_type",
            "suricata.eve.alert.signature",
            "suricata.eve.alert.signature_severity",
        ],

        "query": {
            "bool": {
                "filter": [
                    {
                        "range": {
                            "@timestamp": {
                                "gte": start,
                                "lt": end,
                            }
                        }
                    },
                    {
                        "terms": {
                            "event.dataset": [
                                "zeek.connection",
                                "zeek.dns",
                                "zeek.stats",
                                "zeek.capture_loss",
                                "suricata.eve",
                            ]
                        }
                    },
                ]
            }
        },

        "sort": [
            {
                "@timestamp": {
                    "order": "asc"
                }
            },
            {
                "_shard_doc": {
                    "order": "asc"
                }
            },
        ],
    }


def extract_events(
    es_url,
    index,
    ca,
    username,
    password,
    start,
    end,
    output,
):
    session = requests.Session()

    session.auth = HTTPBasicAuth(
        username,
        password,
    )

    session.verify = ca

    search_url = (
        f"{es_url}/{index}/_search"
    )

    query = build_query(
        start,
        end,
    )

    query["size"] = PAGE_SIZE

    total = 0
    search_after = None

    with open(
        output,
        "w",
        encoding="utf-8",
    ) as fh:

        while True:
            request_body = dict(query)

            if search_after is not None:
                request_body[
                    "search_after"
                ] = search_after

            response = session.post(
                search_url,
                json=request_body,
                timeout=30,
            )

            response.raise_for_status()

            data = response.json()

            hits = (
                data
                .get("hits", {})
                .get("hits", [])
            )

            if not hits:
                break

            for hit in hits:
                source = hit.get(
                    "_source",
                    {},
                )

                fh.write(
                    json.dumps(
                        source,
                        ensure_ascii=False,
                    )
                    + "\n"
                )

            total += len(hits)

            search_after = (
                hits[-1]
                .get("sort")
            )

            if not search_after:
                raise RuntimeError(
                    "Elasticsearch did not return "
                    "sort values required for "
                    "search_after pagination."
                )

    return total


def main():
    args = parse_args()

    username, password = (
        get_credentials()
    )

    count = extract_events(
        es_url=args.es_url,
        index=args.index,
        ca=args.ca,
        username=username,
        password=password,
        start=args.start,
        end=args.end,
        output=args.output,
    )

    print(
        f"Extracted {count} events"
    )

    print(
        f"Output: {args.output}"
    )


if __name__ == "__main__":
    main()
