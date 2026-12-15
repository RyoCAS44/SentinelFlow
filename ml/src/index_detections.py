#!/usr/bin/env python3

import argparse
import base64
import csv
import hashlib
import json
import os
import ssl
import sys
import urllib.error
import urllib.request
from datetime import datetime, timezone
from pathlib import Path


DEFAULT_ELASTICSEARCH_URL = "https://localhost:9200"
DEFAULT_DATA_STREAM = "sentinelflow-alerts"


def canonical_timestamp(value):
    timestamp = datetime.fromisoformat(value.replace("Z", "+00:00"))
    if timestamp.tzinfo is None or timestamp.utcoffset() is None:
        raise ValueError("Timestamp must include a timezone")
    return timestamp.astimezone(timezone.utc).isoformat(timespec="microseconds")


def monthly_index(prefix, window_start):
    timestamp = datetime.fromisoformat(canonical_timestamp(window_start))
    return f"{prefix}-{timestamp:%Y.%m}"


def parse_args():
    parser = argparse.ArgumentParser(
        description=(
            "Index SentinelFlow anomaly detections "
            "into monthly Elasticsearch indices."
        )
    )

    parser.add_argument(
        "--scores",
        required=True,
        help="CSV produced by score.py.",
    )

    parser.add_argument(
        "--explanations",
        required=True,
        help="JSONL produced by explain.py.",
    )

    parser.add_argument(
        "--model-dir",
        required=True,
        help=(
            "Directory containing the trained "
            "model metadata.json."
        ),
    )

    parser.add_argument(
        "--host",
        required=True,
        help="Expected host IP.",
    )

    parser.add_argument(
        "--data-stream",
        default=DEFAULT_DATA_STREAM,
        help=(
            "Destination monthly index prefix. "
            f"Default: {DEFAULT_DATA_STREAM}"
        ),
    )

    parser.add_argument(
        "--elasticsearch",
        default=DEFAULT_ELASTICSEARCH_URL,
        help=(
            "Elasticsearch URL. "
            f"Default: {DEFAULT_ELASTICSEARCH_URL}"
        ),
    )

    parser.add_argument(
        "--ca-cert",
        help=(
            "Optional CA certificate used to verify "
            "the Elasticsearch TLS certificate."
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
        raise RuntimeError(
            "SENTINELFLOW_ES_USERNAME and "
            "SENTINELFLOW_ES_PASSWORD must "
            "be configured."
        )

    return username, password


def load_json(path):
    with open(
        path,
        "r",
        encoding="utf-8",
    ) as fh:
        return json.load(fh)


def load_scores(
    path,
    expected_host,
):
    rows = []

    with open(
        path,
        newline="",
        encoding="utf-8",
    ) as fh:

        reader = csv.DictReader(fh)

        required = {
            "window_start",
            "window_end",
            "host_ip",
            "decision_score",
            "anomaly_score",
            "prediction",
            "is_anomaly",
        }

        if not reader.fieldnames:
            raise RuntimeError(
                f"Score CSV has no header: {path}"
            )

        missing = (
            required
            - set(reader.fieldnames)
        )

        if missing:
            raise RuntimeError(
                "Score CSV is missing required columns: "
                + ", ".join(
                    sorted(missing)
                )
            )

        for line_number, row in enumerate(
            reader,
            start=2,
        ):
            host = row.get(
                "host_ip"
            )

            if host != expected_host:
                raise RuntimeError(
                    f"Unexpected host at line "
                    f"{line_number}: {host!r}; "
                    f"expected {expected_host!r}"
                )

            try:
                decision_score = float(
                    row["decision_score"]
                )

                anomaly_score = float(
                    row["anomaly_score"]
                )

                prediction = int(
                    row["prediction"]
                )

                is_anomaly = int(
                    row["is_anomaly"]
                )

            except ValueError as exc:
                raise RuntimeError(
                    f"Invalid score data at "
                    f"line {line_number}."
                ) from exc

            if is_anomaly != 1:
                continue

            rows.append(
                {
                    "window_start": row[
                        "window_start"
                    ],
                    "window_end": row[
                        "window_end"
                    ],
                    "host_ip": host,
                    "decision_score": (
                        decision_score
                    ),
                    "anomaly_score": (
                        anomaly_score
                    ),
                    "prediction": prediction,
                    "is_anomaly": True,
                }
            )

    return rows


def load_explanations(
    path,
    expected_host,
):
    explanations = {}

    with open(
        path,
        "r",
        encoding="utf-8",
    ) as fh:

        for line_number, line in enumerate(
            fh,
            start=1,
        ):
            line = line.strip()

            if not line:
                continue

            try:
                item = json.loads(
                    line
                )

            except json.JSONDecodeError as exc:
                raise RuntimeError(
                    f"Invalid JSON at line "
                    f"{line_number}: {exc}"
                ) from exc

            host = item.get(
                "host_ip"
            )

            if host != expected_host:
                raise RuntimeError(
                    f"Unexpected host in explanation "
                    f"line {line_number}: {host!r}"
                )

            key = (
                item.get(
                    "window_start"
                ),
                item.get(
                    "window_end"
                ),
            )

            if not all(key):
                raise RuntimeError(
                    "Explanation is missing "
                    "window metadata at line "
                    f"{line_number}."
                )

            if key in explanations:
                raise RuntimeError(
                    "Duplicate explanation window: "
                    f"{key[0]} -> {key[1]}"
                )

            explanations[
                key
            ] = item

    return explanations


def deterministic_id(
    host,
    window_start,
    window_end,
    model_type,
):
    value = "|".join(
        [
            host,
            canonical_timestamp(window_start),
            canonical_timestamp(window_end),
            model_type,
        ]
    )

    return hashlib.sha256(
        value.encode(
            "utf-8"
        )
    ).hexdigest()


def severity_from_score(
    anomaly_score,
):
    if anomaly_score >= 0.15:
        return 80

    if anomaly_score >= 0.10:
        return 60

    if anomaly_score >= 0.05:
        return 40

    return 20


def clean_contributor(
    contributor,
):
    return {
        "feature": contributor.get(
            "feature"
        ),
        "raw_value": contributor.get(
            "raw_value"
        ),
        "model_value": contributor.get(
            "model_value"
        ),
        "baseline_model_median": (
            contributor.get(
                "baseline_model_median"
            )
        ),
        "direction": contributor.get(
            "direction"
        ),
        "deviation_method": (
            contributor.get(
                "deviation_method"
            )
        ),
        "robust_deviation": (
            contributor.get(
                "robust_deviation"
            )
        ),
        "constant_baseline": bool(
            contributor.get(
                "constant_baseline",
                False,
            )
        ),
        "changed_from_constant": bool(
            contributor.get(
                "changed_from_constant",
                False,
            )
        ),
    }


def build_document(
    score,
    explanation,
    model_metadata,
):
    host = score[
        "host_ip"
    ]

    model_type = model_metadata.get(
        "model_type",
        "unknown",
    )

    created_at = model_metadata.get("created_at")
    if not created_at:
        raise ValueError("Model metadata must include created_at")
    model_version = canonical_timestamp(created_at)

    contributors = [
        clean_contributor(
            contributor
        )
        for contributor in explanation.get(
            "top_contributing_features",
            [],
        )
    ]

    top_contributor = (
        contributors[0]
        if contributors
        else None
    )

    sentinelflow_document = {
        "window_start": score[
            "window_start"
        ],
        "window_end": score[
            "window_end"
        ],
        "decision_score": score[
            "decision_score"
        ],
        "anomaly_score": score[
            "anomaly_score"
        ],
        "prediction": score[
            "prediction"
        ],
        "is_anomaly": True,
        "model": {
            "type": model_type,
            "version": model_version,
            "training_rows": (
                model_metadata.get(
                    "training_rows"
                )
            ),
            "selected_feature_count": (
                model_metadata.get(
                    "selected_feature_count"
                )
            ),
            "n_estimators": (
                model_metadata.get(
                    "n_estimators"
                )
            ),
            "random_state": (
                model_metadata.get(
                    "random_state"
                )
            ),
            "created_at": (
                model_metadata.get(
                    "created_at"
                )
            ),
        },
        "top_contributors": (
            contributors
        ),
    }

    if top_contributor is not None:
        sentinelflow_document[
            "top_contributor"
        ] = top_contributor

    document = {
        "@timestamp": score[
            "window_start"
        ],
        "message": (
            "SentinelFlow behavioural anomaly "
            f"detected for {host}"
        ),
        "event": {
            "kind": "alert",
            "category": [
                "network"
            ],
            "type": [
                "info"
            ],
            "module": "sentinelflow",
            "dataset": (
                "sentinelflow.detection"
            ),
            "severity": severity_from_score(
                score[
                    "anomaly_score"
                ]
            ),
        },
        "host": {
            "ip": [
                host
            ]
        },
        "sentinelflow": (
            sentinelflow_document
        ),
    }

    document_id = deterministic_id(
        host,
        score[
            "window_start"
        ],
        score[
            "window_end"
        ],
        model_type + "|" + model_version,
    )

    return (
        document_id,
        document,
    )


def build_bulk_payload(
    scores,
    explanations,
    model_metadata,
    data_stream,
):
    lines = []
    expected_documents = 0

    for score in scores:
        key = (
            score[
                "window_start"
            ],
            score[
                "window_end"
            ],
        )

        explanation = (
            explanations.get(
                key
            )
        )

        if explanation is None:
            raise RuntimeError(
                "Missing explanation for "
                f"anomalous window "
                f"{key[0]} -> {key[1]}"
            )

        (
            document_id,
            document,
        ) = build_document(
            score,
            explanation,
            model_metadata,
        )

        action = {
            "create": {
                "_index": monthly_index(data_stream, score["window_start"]),
                "_id": document_id,
            }
        }

        lines.append(
            json.dumps(
                action,
                separators=(
                    ",",
                    ":",
                ),
            )
        )

        lines.append(
            json.dumps(
                document,
                separators=(
                    ",",
                    ":",
                ),
            )
        )

        expected_documents += 1

    if not lines:
        return (
            b"",
            0,
        )

    payload = (
        "\n".join(lines)
        + "\n"
    )

    return (
        payload.encode(
            "utf-8"
        ),
        expected_documents,
    )


def create_ssl_context(
    ca_cert,
):
    if ca_cert:
        return ssl.create_default_context(
            cafile=ca_cert
        )

    return ssl.create_default_context()


def bulk_request(
    elasticsearch_url,
    data_stream,
    payload,
    username,
    password,
    ssl_context,
):
    url = (
        elasticsearch_url.rstrip("/")
        + "/_bulk"
    )

    credentials = (
        f"{username}:{password}"
    )

    encoded_credentials = (
        base64.b64encode(
            credentials.encode(
                "utf-8"
            )
        ).decode(
            "ascii"
        )
    )

    request = urllib.request.Request(
        url,
        data=payload,
        method="POST",
    )

    request.add_header(
        "Content-Type",
        "application/x-ndjson",
    )

    request.add_header(
        "Authorization",
        "Basic "
        + encoded_credentials,
    )

    try:
        with urllib.request.urlopen(
            request,
            context=ssl_context,
            timeout=30,
        ) as response:

            body = response.read()

    except urllib.error.HTTPError as exc:
        body = exc.read().decode(
            "utf-8",
            errors="replace",
        )

        raise RuntimeError(
            "Elasticsearch bulk request "
            f"failed with HTTP {exc.code}: "
            f"{body}"
        ) from exc

    except urllib.error.URLError as exc:
        raise RuntimeError(
            "Unable to connect to "
            f"Elasticsearch: {exc}"
        ) from exc

    try:
        return json.loads(
            body
        )

    except json.JSONDecodeError as exc:
        raise RuntimeError(
            "Elasticsearch returned "
            "invalid JSON."
        ) from exc


def evaluate_bulk_response(
    response,
):
    created = 0
    duplicates = 0
    failed = []

    for item in response.get(
        "items",
        [],
    ):
        result = item.get(
            "create",
            {}
        )

        status = result.get(
            "status"
        )

        if status in {
            200,
            201,
        }:
            created += 1
            continue

        if status == 409:
            duplicates += 1
            continue

        failed.append(
            {
                "status": status,
                "id": result.get(
                    "_id"
                ),
                "error": result.get(
                    "error"
                ),
            }
        )

    return (
        created,
        duplicates,
        failed,
    )


def main():
    args = parse_args()

    scores_path = Path(
        args.scores
    )

    explanations_path = Path(
        args.explanations
    )

    model_dir = Path(
        args.model_dir
    )

    metadata_path = (
        model_dir
        / "metadata.json"
    )

    for path in (
        scores_path,
        explanations_path,
        metadata_path,
    ):
        if not path.is_file():
            raise RuntimeError(
                f"Input file does not "
                f"exist: {path}"
            )

    username, password = (
        get_credentials()
    )

    scores = load_scores(
        scores_path,
        args.host,
    )

    if not scores:
        print(
            "No anomalous windows "
            "to index."
        )

        return

    explanations = (
        load_explanations(
            explanations_path,
            args.host,
        )
    )

    model_metadata = (
        load_json(
            metadata_path
        )
    )

    model_host = (
        model_metadata.get(
            "host_ip"
        )
    )

    if model_host != args.host:
        raise RuntimeError(
            "Model host mismatch: "
            f"{model_host!r} != "
            f"{args.host!r}"
        )

    (
        payload,
        document_count,
    ) = build_bulk_payload(
        scores,
        explanations,
        model_metadata,
        args.data_stream,
    )

    ssl_context = (
        create_ssl_context(
            args.ca_cert
        )
    )

    response = bulk_request(
        args.elasticsearch,
        args.data_stream,
        payload,
        username,
        password,
        ssl_context,
    )

    if len(response.get("items", [])) != document_count:
        raise RuntimeError("Bulk response item count does not match the request")

    (
        created,
        duplicates,
        failed,
    ) = evaluate_bulk_response(
        response
    )

    print(
        f"Host: {args.host}"
    )

    print(
        "Anomalous windows: "
        f"{document_count}"
    )

    print(
        f"Created: {created}"
    )

    print(
        "Already indexed: "
        f"{duplicates}"
    )

    print(
        f"Failed: {len(failed)}"
    )

    print(
        "Index prefix: "
        f"{args.data_stream}"
    )

    if failed:
        print(
            "\nFailed documents:",
            file=sys.stderr,
        )

        for failure in failed:
            print(
                json.dumps(
                    failure,
                    indent=2,
                ),
                file=sys.stderr,
            )

        raise SystemExit(1)


if __name__ == "__main__":
    main()
