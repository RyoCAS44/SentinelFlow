#!/usr/bin/env python3

import argparse
import csv
import json
from datetime import datetime, timezone
from pathlib import Path

import joblib
import numpy as np
import sklearn

from sklearn.ensemble import IsolationForest
from sklearn.feature_selection import VarianceThreshold


METADATA_COLUMNS = [
    "window_start",
    "window_end",
    "host_ip",
]


def parse_args():
    parser = argparse.ArgumentParser(
        description=(
            "Train a host-specific SentinelFlow "
            "Isolation Forest anomaly detector."
        )
    )

    parser.add_argument(
        "--input",
        required=True,
        help="Prepared per-host ML CSV.",
    )

    parser.add_argument(
        "--output-dir",
        required=True,
        help="Directory where model artifacts will be stored.",
    )

    parser.add_argument(
        "--host",
        required=True,
        help="Host IP associated with the training dataset.",
    )

    parser.add_argument(
        "--n-estimators",
        type=int,
        default=300,
        help="Number of Isolation Forest trees. Default: 300",
    )

    parser.add_argument(
        "--contamination",
        default="auto",
        help=(
            "Isolation Forest contamination. "
            "Use 'auto' or a float in (0, 0.5]. "
            "Default: auto"
        ),
    )

    parser.add_argument(
        "--random-state",
        type=int,
        default=42,
        help="Random seed. Default: 42",
    )

    return parser.parse_args()


def parse_contamination(value):
    if value == "auto":
        return "auto"

    try:
        contamination = float(value)
    except ValueError as exc:
        raise ValueError(
            "--contamination must be 'auto' "
            "or a numeric value."
        ) from exc

    if not 0.0 < contamination <= 0.5:
        raise ValueError(
            "--contamination must be in (0, 0.5]."
        )

    return contamination


def load_dataset(path, expected_host):
    metadata = []
    feature_names = []
    matrix = []

    with open(
        path,
        newline="",
        encoding="utf-8",
    ) as fh:

        reader = csv.DictReader(fh)

        if not reader.fieldnames:
            raise RuntimeError(
                "Input CSV has no header."
            )

        feature_names = [
            column
            for column in reader.fieldnames
            if column not in METADATA_COLUMNS
        ]

        if not feature_names:
            raise RuntimeError(
                "No model features were found."
            )

        for line_number, row in enumerate(
            reader,
            start=2,
        ):
            host = row.get("host_ip")

            if host != expected_host:
                raise RuntimeError(
                    f"Unexpected host at line "
                    f"{line_number}: {host!r}. "
                    f"Expected {expected_host!r}."
                )

            values = []

            for feature in feature_names:
                raw_value = row.get(feature)

                try:
                    value = float(raw_value)
                except (TypeError, ValueError) as exc:
                    raise ValueError(
                        f"Invalid value for feature "
                        f"{feature!r} at line "
                        f"{line_number}: "
                        f"{raw_value!r}"
                    ) from exc

                if not np.isfinite(value):
                    raise ValueError(
                        f"Non-finite value for feature "
                        f"{feature!r} at line "
                        f"{line_number}."
                    )

                values.append(value)

            matrix.append(values)

            metadata.append(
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

    if not matrix:
        raise RuntimeError(
            "No training rows were found."
        )

    return (
        metadata,
        feature_names,
        np.asarray(
            matrix,
            dtype=np.float64,
        ),
    )


def remove_constant_features(
    matrix,
    feature_names,
):
    selector = VarianceThreshold(
        threshold=0.0
    )

    reduced_matrix = selector.fit_transform(
        matrix
    )

    support = selector.get_support()

    selected_features = [
        feature
        for feature, keep in zip(
            feature_names,
            support,
        )
        if keep
    ]

    removed_features = [
        feature
        for feature, keep in zip(
            feature_names,
            support,
        )
        if not keep
    ]

    if not selected_features:
        raise RuntimeError(
            "All features are constant. "
            "Model training cannot continue."
        )

    return (
        selector,
        reduced_matrix,
        selected_features,
        removed_features,
    )


def calculate_training_scores(
    model,
    matrix,
):
    decision_scores = model.decision_function(
        matrix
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


def score_summary(values):
    values = np.asarray(
        values,
        dtype=np.float64,
    )

    return {
        "min": float(
            np.min(values)
        ),
        "p05": float(
            np.percentile(
                values,
                5,
            )
        ),
        "p25": float(
            np.percentile(
                values,
                25,
            )
        ),
        "median": float(
            np.median(values)
        ),
        "mean": float(
            np.mean(values)
        ),
        "p75": float(
            np.percentile(
                values,
                75,
            )
        ),
        "p95": float(
            np.percentile(
                values,
                95,
            )
        ),
        "max": float(
            np.max(values)
        ),
        "stddev": float(
            np.std(
                values,
                ddof=1,
            )
            if len(values) > 1
            else 0.0
        ),
    }


def write_training_scores(
    metadata,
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
            meta,
            decision_score,
            anomaly_score,
            prediction,
        ) in zip(
            metadata,
            decision_scores,
            anomaly_scores,
            predictions,
        ):
            writer.writerow(
                {
                    **meta,
                    "decision_score": float(
                        decision_score
                    ),
                    "anomaly_score": float(
                        anomaly_score
                    ),
                    "prediction": int(
                        prediction
                    ),
                }
            )


def write_json(
    path,
    data,
):
    with open(
        path,
        "w",
        encoding="utf-8",
    ) as fh:

        json.dump(
            data,
            fh,
            indent=2,
            sort_keys=True,
        )

        fh.write("\n")


def main():
    args = parse_args()

    contamination = (
        parse_contamination(
            args.contamination
        )
    )

    input_path = Path(
        args.input
    )

    output_dir = Path(
        args.output_dir
    )

    if not input_path.is_file():
        raise RuntimeError(
            f"Input file does not exist: "
            f"{input_path}"
        )

    if args.n_estimators <= 0:
        raise ValueError(
            "--n-estimators must be greater "
            "than zero."
        )

    output_dir.mkdir(
        parents=True,
        exist_ok=True,
    )

    (
        metadata,
        feature_names,
        matrix,
    ) = load_dataset(
        input_path,
        args.host,
    )

    (
        selector,
        training_matrix,
        selected_features,
        removed_features,
    ) = remove_constant_features(
        matrix,
        feature_names,
    )

    model = IsolationForest(
        n_estimators=args.n_estimators,
        contamination=contamination,
        random_state=args.random_state,
        n_jobs=-1,
    )

    model.fit(
        training_matrix
    )

    (
        decision_scores,
        anomaly_scores,
        predictions,
    ) = calculate_training_scores(
        model,
        training_matrix,
    )

    outlier_count = int(
        np.sum(
            predictions == -1
        )
    )

    inlier_count = int(
        np.sum(
            predictions == 1
        )
    )

    model_file = (
        output_dir
        / "model.joblib"
    )

    selector_file = (
        output_dir
        / "variance-selector.joblib"
    )

    metadata_file = (
        output_dir
        / "metadata.json"
    )

    feature_file = (
        output_dir
        / "feature-manifest.json"
    )

    scores_file = (
        output_dir
        / "training-scores.csv"
    )

    joblib.dump(
        model,
        model_file,
    )

    joblib.dump(
        selector,
        selector_file,
    )

    feature_manifest = {
        "input_features": feature_names,
        "selected_features": selected_features,
        "removed_constant_features": removed_features,
        "selected_feature_count": len(
            selected_features
        ),
    }

    write_json(
        feature_file,
        feature_manifest,
    )

    training_metadata = {
        "model_type": "IsolationForest",
        "host_ip": args.host,
        "training_rows": int(
            training_matrix.shape[0]
        ),
        "input_feature_count": int(
            matrix.shape[1]
        ),
        "selected_feature_count": int(
            training_matrix.shape[1]
        ),
        "removed_constant_features": (
            removed_features
        ),
        "n_estimators": (
            args.n_estimators
        ),
        "contamination": contamination,
        "random_state": (
            args.random_state
        ),
        "training_period": {
            "start": metadata[0][
                "window_start"
            ],
            "end": metadata[-1][
                "window_end"
            ],
        },
        "training_predictions": {
            "inliers": inlier_count,
            "outliers": outlier_count,
        },
        "decision_score_summary": (
            score_summary(
                decision_scores
            )
        ),
        "anomaly_score_summary": (
            score_summary(
                anomaly_scores
            )
        ),
        "software": {
            "scikit_learn": (
                sklearn.__version__
            ),
            "numpy": np.__version__,
            "python_model_format": (
                "joblib"
            ),
        },
        "created_at": (
            datetime.now(
                timezone.utc
            ).isoformat()
        ),
    }

    write_json(
        metadata_file,
        training_metadata,
    )

    write_training_scores(
        metadata,
        decision_scores,
        anomaly_scores,
        predictions,
        scores_file,
    )

    print(
        f"Host: {args.host}"
    )

    print(
        f"Training rows: "
        f"{training_matrix.shape[0]}"
    )

    print(
        f"Input features: "
        f"{matrix.shape[1]}"
    )

    print(
        f"Selected features: "
        f"{training_matrix.shape[1]}"
    )

    print(
        f"Constant features removed: "
        f"{len(removed_features)}"
    )

    if removed_features:
        print(
            "  "
            + ", ".join(
                removed_features
            )
        )

    print(
        f"Training inliers: "
        f"{inlier_count}"
    )

    print(
        f"Training outliers: "
        f"{outlier_count}"
    )

    print()
    print("Artifacts:")
    print(
        f"  {model_file}"
    )
    print(
        f"  {selector_file}"
    )
    print(
        f"  {metadata_file}"
    )
    print(
        f"  {feature_file}"
    )
    print(
        f"  {scores_file}"
    )


if __name__ == "__main__":
    main()
