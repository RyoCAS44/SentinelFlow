#!/usr/bin/env python3

import argparse
import csv
import json
import math
import statistics
from pathlib import Path


METADATA_COLUMNS = {
    "window_start",
    "window_end",
    "host_ip",
}

MAD_SCALE = 1.4826
IQR_TO_SIGMA = 1.349


def parse_args():
    parser = argparse.ArgumentParser(
        description=(
            "Explain SentinelFlow anomaly scores by comparing "
            "new host-window features with the host baseline."
        )
    )

    parser.add_argument(
        "--baseline",
        required=True,
        help=(
            "Prepared per-host baseline CSV used to establish "
            "normal feature distributions."
        ),
    )

    parser.add_argument(
        "--input",
        required=True,
        help="Prepared per-host inference CSV.",
    )

    parser.add_argument(
        "--scores",
        required=True,
        help="Anomaly score CSV produced by score.py.",
    )

    parser.add_argument(
        "--output",
        required=True,
        help="Output JSONL explanation file.",
    )

    parser.add_argument(
        "--host",
        required=True,
        help="Expected host IP.",
    )

    parser.add_argument(
        "--top-k",
        type=int,
        default=5,
        help=(
            "Number of strongest contributing features "
            "to include per window. Default: 5"
        ),
    )

    parser.add_argument(
        "--anomalies-only",
        action="store_true",
        help="Only generate explanations for anomalous windows.",
    )

    return parser.parse_args()


def to_float(
    value,
    field,
    line_number,
):
    try:
        number = float(value)

    except (
        TypeError,
        ValueError,
    ) as exc:
        raise ValueError(
            f"Invalid numeric value for "
            f"{field!r} at line "
            f"{line_number}: {value!r}"
        ) from exc

    if not math.isfinite(number):
        raise ValueError(
            f"Non-finite numeric value for "
            f"{field!r} at line "
            f"{line_number}: {value!r}"
        )

    return number


def load_feature_csv(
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

        if not reader.fieldnames:
            raise RuntimeError(
                f"CSV has no header: {path}"
            )

        feature_names = [
            field
            for field in reader.fieldnames
            if field not in METADATA_COLUMNS
        ]

        if not feature_names:
            raise RuntimeError(
                f"No feature columns found in {path}"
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
                    f"{line_number} in {path}: "
                    f"{host!r}; expected "
                    f"{expected_host!r}"
                )

            numeric_features = {}

            for feature in feature_names:
                numeric_features[
                    feature
                ] = to_float(
                    row.get(feature),
                    feature,
                    line_number,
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
                    "features": numeric_features,
                }
            )

    if not rows:
        raise RuntimeError(
            f"No rows found in {path}"
        )

    return (
        rows,
        feature_names,
    )


def load_scores(
    path,
    expected_host,
):
    scores = {}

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
                f"Score CSV has no header: "
                f"{path}"
            )

        missing = (
            required
            - set(reader.fieldnames)
        )

        if missing:
            raise RuntimeError(
                "Score CSV is missing "
                "required columns: "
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
                    f"{line_number} in {path}: "
                    f"{host!r}; expected "
                    f"{expected_host!r}"
                )

            key = (
                row["window_start"],
                row["window_end"],
            )

            if key in scores:
                raise RuntimeError(
                    "Duplicate score window: "
                    f"{key[0]} -> {key[1]}"
                )

            scores[key] = {
                "decision_score": to_float(
                    row["decision_score"],
                    "decision_score",
                    line_number,
                ),
                "anomaly_score": to_float(
                    row["anomaly_score"],
                    "anomaly_score",
                    line_number,
                ),
                "prediction": int(
                    row["prediction"]
                ),
                "is_anomaly": int(
                    row["is_anomaly"]
                ),
            }

    if not scores:
        raise RuntimeError(
            f"No score rows found in {path}"
        )

    return scores


def calculate_quartiles(
    values,
):
    if len(values) == 1:
        return (
            values[0],
            values[0],
        )

    quartiles = (
        statistics.quantiles(
            values,
            n=4,
            method="inclusive",
        )
    )

    return (
        quartiles[0],
        quartiles[2],
    )


def build_baseline_profile(
    baseline_rows,
    feature_names,
):
    profile = {}

    for feature in feature_names:
        values = [
            row["features"][feature]
            for row in baseline_rows
        ]

        median = (
            statistics.median(
                values
            )
        )

        absolute_deviations = [
            abs(
                value - median
            )
            for value in values
        ]

        mad = (
            statistics.median(
                absolute_deviations
            )
        )

        q1, q3 = (
            calculate_quartiles(
                values
            )
        )

        minimum = min(
            values
        )

        maximum = max(
            values
        )

        profile[feature] = {
            "median": median,
            "mad": mad,
            "q1": q1,
            "q3": q3,
            "iqr": q3 - q1,
            "min": minimum,
            "max": maximum,
            "range": (
                maximum
                - minimum
            ),
            "constant": (
                minimum
                == maximum
            ),
        }

    return profile


def calculate_deviation(
    value,
    baseline_stats,
):
    median = baseline_stats[
        "median"
    ]

    mad = baseline_stats[
        "mad"
    ]

    iqr = baseline_stats[
        "iqr"
    ]

    value_range = baseline_stats[
        "range"
    ]

    difference = (
        value - median
    )

    if mad > 0:
        scale = (
            MAD_SCALE
            * mad
        )

        method = "mad"

    elif iqr > 0:
        scale = (
            iqr
            / IQR_TO_SIGMA
        )

        method = "iqr"

    elif value_range > 0:
        scale = value_range

        method = "range"

    else:
        if difference == 0:
            return {
                "deviation": 0.0,
                "ranking_score": 0.0,
                "method": (
                    "constant"
                ),
                "constant_baseline": True,
                "changed_from_constant": False,
            }

        return {
            "deviation": None,
            "ranking_score": (
                abs(difference)
            ),
            "method": (
                "constant"
            ),
            "constant_baseline": True,
            "changed_from_constant": True,
        }

    deviation = (
        difference
        / scale
    )

    return {
        "deviation": deviation,
        "ranking_score": abs(
            deviation
        ),
        "method": method,
        "constant_baseline": False,
        "changed_from_constant": False,
    }


def classify_direction(
    value,
    median,
):
    if value > median:
        return "above"

    if value < median:
        return "below"

    return "equal"


def explain_feature(
    feature,
    value,
    baseline_stats,
):
    deviation_result = (
        calculate_deviation(
            value,
            baseline_stats,
        )
    )

    return {
        "feature": feature,
        "value": value,
        "baseline_median": (
            baseline_stats[
                "median"
            ]
        ),
        "baseline_mad": (
            baseline_stats[
                "mad"
            ]
        ),
        "baseline_q1": (
            baseline_stats[
                "q1"
            ]
        ),
        "baseline_q3": (
            baseline_stats[
                "q3"
            ]
        ),
        "baseline_iqr": (
            baseline_stats[
                "iqr"
            ]
        ),
        "baseline_min": (
            baseline_stats[
                "min"
            ]
        ),
        "baseline_max": (
            baseline_stats[
                "max"
            ]
        ),
        "direction": (
            classify_direction(
                value,
                baseline_stats[
                    "median"
                ],
            )
        ),
        "deviation_method": (
            deviation_result[
                "method"
            ]
        ),
        "robust_deviation": (
            deviation_result[
                "deviation"
            ]
        ),
        "constant_baseline": (
            deviation_result[
                "constant_baseline"
            ]
        ),
        "changed_from_constant": (
            deviation_result[
                "changed_from_constant"
            ]
        ),
        "_ranking_score": (
            deviation_result[
                "ranking_score"
            ]
        ),
    }


def build_explanation(
    inference_row,
    score_row,
    baseline_profile,
    feature_names,
    top_k,
):
    contributions = []

    for feature in feature_names:
        contribution = (
            explain_feature(
                feature,
                inference_row[
                    "features"
                ][feature],
                baseline_profile[
                    feature
                ],
            )
        )

        contributions.append(
            contribution
        )

    contributions.sort(
        key=lambda item: (
            item[
                "changed_from_constant"
            ],
            item[
                "_ranking_score"
            ],
            abs(
                item["value"]
                - item[
                    "baseline_median"
                ]
            ),
        ),
        reverse=True,
    )

    top_contributions = (
        contributions[:top_k]
    )

    for contribution in (
        top_contributions
    ):
        contribution.pop(
            "_ranking_score",
            None,
        )

    return {
        "window_start": (
            inference_row[
                "window_start"
            ]
        ),
        "window_end": (
            inference_row[
                "window_end"
            ]
        ),
        "host_ip": (
            inference_row[
                "host_ip"
            ]
        ),
        "decision_score": (
            score_row[
                "decision_score"
            ]
        ),
        "anomaly_score": (
            score_row[
                "anomaly_score"
            ]
        ),
        "prediction": (
            score_row[
                "prediction"
            ]
        ),
        "is_anomaly": (
            score_row[
                "is_anomaly"
            ]
        ),
        "top_contributing_features": (
            top_contributions
        ),
    }


def write_jsonl(
    explanations,
    path,
):
    with open(
        path,
        "w",
        encoding="utf-8",
    ) as fh:

        for explanation in explanations:
            fh.write(
                json.dumps(
                    explanation,
                    ensure_ascii=False,
                )
            )

            fh.write("\n")


def main():
    args = parse_args()

    if args.top_k <= 0:
        raise ValueError(
            "--top-k must be "
            "greater than zero."
        )

    baseline_path = Path(
        args.baseline
    )

    input_path = Path(
        args.input
    )

    scores_path = Path(
        args.scores
    )

    output_path = Path(
        args.output
    )

    for path in (
        baseline_path,
        input_path,
        scores_path,
    ):
        if not path.is_file():
            raise RuntimeError(
                "Input file does not "
                f"exist: {path}"
            )

    (
        baseline_rows,
        baseline_features,
    ) = load_feature_csv(
        baseline_path,
        args.host,
    )

    (
        inference_rows,
        inference_features,
    ) = load_feature_csv(
        input_path,
        args.host,
    )

    if (
        baseline_features
        != inference_features
    ):
        raise RuntimeError(
            "Baseline and inference "
            "feature schemas do not "
            "match exactly."
        )

    scores = load_scores(
        scores_path,
        args.host,
    )

    baseline_profile = (
        build_baseline_profile(
            baseline_rows,
            baseline_features,
        )
    )

    explanations = []

    for row in inference_rows:
        key = (
            row[
                "window_start"
            ],
            row[
                "window_end"
            ],
        )

        score_row = (
            scores.get(key)
        )

        if score_row is None:
            raise RuntimeError(
                "No anomaly score found "
                "for window "
                f"{key[0]} -> {key[1]}"
            )

        if (
            args.anomalies_only
            and score_row[
                "is_anomaly"
            ] != 1
        ):
            continue

        explanations.append(
            build_explanation(
                row,
                score_row,
                baseline_profile,
                baseline_features,
                args.top_k,
            )
        )

    output_path.parent.mkdir(
        parents=True,
        exist_ok=True,
    )

    write_jsonl(
        explanations,
        output_path,
    )

    anomaly_count = sum(
        item[
            "is_anomaly"
        ]
        for item in explanations
    )

    print(
        f"Host: {args.host}"
    )

    print(
        "Baseline rows: "
        f"{len(baseline_rows)}"
    )

    print(
        "Inference rows explained: "
        f"{len(explanations)}"
    )

    print(
        "Anomalies explained: "
        f"{anomaly_count}"
    )

    print(
        "Features analysed: "
        f"{len(baseline_features)}"
    )

    print(
        "Top contributors per window: "
        f"{args.top_k}"
    )

    print(
        f"Output: {output_path}"
    )


if __name__ == "__main__":
    main()
