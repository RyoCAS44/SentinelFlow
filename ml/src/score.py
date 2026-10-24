#!/usr/bin/env python3

import argparse
import csv
import json
from pathlib import Path

import joblib
import numpy as np


METADATA_COLUMNS = [
    "window_start",
    "window_end",
    "host_ip",
]


def parse_args():
    parser = argparse.ArgumentParser(
        description=(
            "Score prepared SentinelFlow host-window data "
            "with a trained anomaly detection model."
        )
    )

    parser.add_argument(
        "--input",
        required=True,
        help="Prepared per-host ML CSV.",
    )

    parser.add_argument(
        "--model-dir",
        required=True,
        help=(
            "Directory containing model.joblib, "
            "variance-selector.joblib and model metadata."
        ),
    )

    parser.add_argument(
        "--output",
        required=True,
        help="Output anomaly-score CSV.",
    )

    parser.add_argument(
        "--host",
        required=True,
        help="Expected host IP.",
    )

    return parser.parse_args()


def load_json(path):
    with open(
        path,
        "r",
        encoding="utf-8",
    ) as fh:
        return json.load(fh)


def load_model_artifacts(model_dir):
    model_path = (
        model_dir
        / "model.joblib"
    )

    selector_path = (
        model_dir
        / "variance-selector.joblib"
    )

    metadata_path = (
        model_dir
        / "metadata.json"
    )

    manifest_path = (
        model_dir
        / "feature-manifest.json"
    )

    required_files = [
        model_path,
        selector_path,
        metadata_path,
        manifest_path,
    ]

    for path in required_files:
        if not path.is_file():
            raise RuntimeError(
                f"Missing model artifact: {path}"
            )

    model = joblib.load(
        model_path
    )

    selector = joblib.load(
        selector_path
    )

    metadata = load_json(
        metadata_path
    )

    manifest = load_json(
        manifest_path
    )

    return (
        model,
        selector,
        metadata,
        manifest,
    )


def validate_model_host(
    metadata,
    expected_host,
):
    model_host = metadata.get(
        "host_ip"
    )

    if model_host != expected_host:
        raise RuntimeError(
            "Model host mismatch: "
            f"model={model_host!r}, "
            f"requested={expected_host!r}"
        )


def to_float(
    value,
    feature,
    line_number,
):
    try:
        number = float(value)

    except (
        TypeError,
        ValueError,
    ) as exc:
        raise ValueError(
            f"Invalid value for feature "
            f"{feature!r} at line "
            f"{line_number}: {value!r}"
        ) from exc

    if not np.isfinite(number):
        raise ValueError(
            f"Non-finite value for "
            f"{feature!r} at line "
            f"{line_number}."
        )

    return number


def load_prepared_dataset(
    input_path,
    expected_host,
    input_features,
):
    rows = []
    matrix = []

    with open(
        input_path,
        newline="",
        encoding="utf-8",
    ) as fh:

        reader = csv.DictReader(
            fh
        )

        if not reader.fieldnames:
            raise RuntimeError(
                "Input CSV has no header."
            )

        required_columns = set(
            METADATA_COLUMNS
            + input_features
        )

        missing = (
            required_columns
            - set(reader.fieldnames)
        )

        if missing:
            raise RuntimeError(
                "Input CSV is missing required columns: "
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
                    f"{line_number}: {host!r}. "
                    f"Expected {expected_host!r}."
                )

            values = []

            for feature in input_features:
                values.append(
                    to_float(
                        row.get(feature),
                        feature,
                        line_number,
                    )
                )

            rows.append(
                {
                    "window_start": row[
                        "window_start"
                    ],
                    "window_end": row[
                        "window_end"
                    ],
                    "host_ip": host,
                }
            )

            matrix.append(
                values
            )

    if not matrix:
        raise RuntimeError(
            "No rows available for scoring."
        )

    return (
        rows,
        np.asarray(
            matrix,
            dtype=np.float64,
        ),
    )


def validate_feature_manifest(
    manifest,
):
    input_features = manifest.get(
        "input_features"
    )

    selected_features = manifest.get(
        "selected_features"
    )

    if not isinstance(
        input_features,
        list,
    ) or not input_features:
        raise RuntimeError(
            "Feature manifest contains no "
            "input_features."
        )

    if not isinstance(
        selected_features,
        list,
    ) or not selected_features:
        raise RuntimeError(
            "Feature manifest contains no "
            "selected_features."
        )

    return (
        input_features,
        selected_features,
    )


def validate_selector_output(
    transformed_matrix,
    selected_features,
):
    expected_columns = len(
        selected_features
    )

    actual_columns = (
        transformed_matrix.shape[1]
    )

    if actual_columns != expected_columns:
        raise RuntimeError(
            "Variance selector output does not "
            "match the feature manifest: "
            f"expected {expected_columns}, "
            f"got {actual_columns}."
        )


def calculate_scores(
    model,
    matrix,
):
    decision_scores = (
        model.decision_function(
            matrix
        )
    )

    anomaly_scores = (
        -decision_scores
    )

    predictions = model.predict(
        matrix
    )

    return (
        decision_scores,
        anomaly_scores,
        predictions,
    )


def write_scores(
    rows,
    decision_scores,
    anomaly_scores,
    predictions,
    output_path,
):
    fieldnames = [
        "window_start",
        "window_end",
        "host_ip",
        "decision_score",
        "anomaly_score",
        "prediction",
        "is_anomaly",
    ]

    with open(
        output_path,
        "w",
        newline="",
        encoding="utf-8",
    ) as fh:

        writer = csv.DictWriter(
            fh,
            fieldnames=fieldnames,
        )

        writer.writeheader()

        for (
            row,
            decision_score,
            anomaly_score,
            prediction,
        ) in zip(
            rows,
            decision_scores,
            anomaly_scores,
            predictions,
        ):
            is_anomaly = (
                1
                if int(prediction) == -1
                else 0
            )

            writer.writerow(
                {
                    **row,
                    "decision_score": float(
                        decision_score
                    ),
                    "anomaly_score": float(
                        anomaly_score
                    ),
                    "prediction": int(
                        prediction
                    ),
                    "is_anomaly": (
                        is_anomaly
                    ),
                }
            )


def main():
    args = parse_args()

    input_path = Path(
        args.input
    )

    model_dir = Path(
        args.model_dir
    )

    output_path = Path(
        args.output
    )

    if not input_path.is_file():
        raise RuntimeError(
            f"Input file does not exist: "
            f"{input_path}"
        )

    if not model_dir.is_dir():
        raise RuntimeError(
            f"Model directory does not exist: "
            f"{model_dir}"
        )

    (
        model,
        selector,
        metadata,
        manifest,
    ) = load_model_artifacts(
        model_dir
    )

    validate_model_host(
        metadata,
        args.host,
    )

    (
        input_features,
        selected_features,
    ) = validate_feature_manifest(
        manifest
    )

    (
        rows,
        matrix,
    ) = load_prepared_dataset(
        input_path,
        args.host,
        input_features,
    )

    transformed_matrix = (
        selector.transform(
            matrix
        )
    )

    validate_selector_output(
        transformed_matrix,
        selected_features,
    )

    (
        decision_scores,
        anomaly_scores,
        predictions,
    ) = calculate_scores(
        model,
        transformed_matrix,
    )

    anomaly_count = int(
        np.sum(
            predictions == -1
        )
    )

    normal_count = int(
        np.sum(
            predictions == 1
        )
    )

    output_path.parent.mkdir(
        parents=True,
        exist_ok=True,
    )

    write_scores(
        rows,
        decision_scores,
        anomaly_scores,
        predictions,
        output_path,
    )

    print(
        f"Host: {args.host}"
    )

    print(
        f"Rows scored: {len(rows)}"
    )

    print(
        f"Input features: "
        f"{len(input_features)}"
    )

    print(
        f"Model features: "
        f"{len(selected_features)}"
    )

    print(
        f"Normal predictions: "
        f"{normal_count}"
    )

    print(
        f"Anomaly predictions: "
        f"{anomaly_count}"
    )

    print(
        f"Output: {output_path}"
    )


if __name__ == "__main__":
    main()
