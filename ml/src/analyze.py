#!/usr/bin/env python3

import argparse
import csv
import math
import statistics
from collections import Counter
from pathlib import Path


METADATA_COLUMNS = {
    "window_start",
    "window_end",
    "host_ip",
    "zeek_observed",
    "suricata_observed",
    "training_eligible",
}


def parse_args():
    parser = argparse.ArgumentParser(
        description=(
            "Perform descriptive statistical analysis "
            "on a SentinelFlow baseline dataset."
        )
    )

    parser.add_argument(
        "--input",
        required=True,
        help="Input baseline CSV file.",
    )

    parser.add_argument(
        "--output-dir",
        required=True,
        help="Directory where analysis files will be written.",
    )

    parser.add_argument(
        "--host",
        action="append",
        default=[],
        help=(
            "Restrict analysis to one or more host IPs. "
            "Can be specified multiple times."
        ),
    )

    return parser.parse_args()


def percentile(values, percentile_value):
    if not values:
        return 0.0

    ordered = sorted(values)

    if len(ordered) == 1:
        return ordered[0]

    position = (
        percentile_value
        / 100
        * (len(ordered) - 1)
    )

    lower_index = math.floor(position)
    upper_index = math.ceil(position)

    if lower_index == upper_index:
        return ordered[lower_index]

    lower_value = ordered[lower_index]
    upper_value = ordered[upper_index]

    fraction = position - lower_index

    return (
        lower_value
        + (upper_value - lower_value)
        * fraction
    )


def to_float(value):
    if value is None:
        return None

    value = value.strip()

    if not value:
        return None

    try:
        result = float(value)
    except ValueError:
        return None

    if not math.isfinite(result):
        return None

    return result


def load_rows(path, allowed_hosts):
    rows = []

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

        required_columns = {
            "window_start",
            "window_end",
            "host_ip",
        }

        missing = (
            required_columns
            - set(reader.fieldnames)
        )

        if missing:
            raise RuntimeError(
                "Input CSV is missing required columns: "
                + ", ".join(sorted(missing))
            )

        for row in reader:
            if (
                allowed_hosts
                and row["host_ip"]
                not in allowed_hosts
            ):
                continue

            rows.append(row)

    if not rows:
        raise RuntimeError(
            "No rows available for analysis."
        )

    return rows, reader.fieldnames


def detect_numeric_columns(
    rows,
    fieldnames,
):
    numeric_columns = []

    for column in fieldnames:
        if column in METADATA_COLUMNS:
            continue

        has_numeric_value = False
        valid = True

        for row in rows:
            value = row.get(column)

            if value is None or value == "":
                continue

            number = to_float(value)

            if number is None:
                valid = False
                break

            has_numeric_value = True

        if valid and has_numeric_value:
            numeric_columns.append(column)

    return numeric_columns


def collect_numeric_values(
    rows,
    numeric_columns,
):
    values = {
        column: []
        for column in numeric_columns
    }

    for row in rows:
        for column in numeric_columns:
            number = to_float(
                row.get(column)
            )

            if number is not None:
                values[column].append(number)

    return values


def calculate_statistics(values):
    stats = {}

    for feature, feature_values in values.items():
        if not feature_values:
            continue

        count = len(feature_values)
        unique_count = len(
            set(feature_values)
        )

        mean = statistics.fmean(
            feature_values
        )

        median = statistics.median(
            feature_values
        )

        if count > 1:
            stddev = statistics.stdev(
                feature_values
            )
        else:
            stddev = 0.0

        stats[feature] = {
            "count": count,
            "unique_values": unique_count,
            "constant": (
                1
                if unique_count == 1
                else 0
            ),
            "min": min(feature_values),
            "p05": percentile(
                feature_values,
                5,
            ),
            "p25": percentile(
                feature_values,
                25,
            ),
            "median": median,
            "mean": mean,
            "p75": percentile(
                feature_values,
                75,
            ),
            "p95": percentile(
                feature_values,
                95,
            ),
            "max": max(feature_values),
            "stddev": stddev,
        }

    return stats


def pearson_correlation(x, y):
    if len(x) != len(y):
        raise ValueError(
            "Correlation inputs must have "
            "the same length."
        )

    if len(x) < 2:
        return 0.0

    mean_x = statistics.fmean(x)
    mean_y = statistics.fmean(y)

    numerator = 0.0
    denominator_x = 0.0
    denominator_y = 0.0

    for x_value, y_value in zip(
        x,
        y,
    ):
        diff_x = x_value - mean_x
        diff_y = y_value - mean_y

        numerator += diff_x * diff_y
        denominator_x += diff_x ** 2
        denominator_y += diff_y ** 2

    denominator = math.sqrt(
        denominator_x
        * denominator_y
    )

    if denominator == 0:
        return 0.0

    return numerator / denominator


def calculate_correlations(
    rows,
    numeric_columns,
):
    matrix = {}

    for feature_x in numeric_columns:
        matrix[feature_x] = {}

        for feature_y in numeric_columns:
            pairs = []

            for row in rows:
                x_value = to_float(
                    row.get(feature_x)
                )

                y_value = to_float(
                    row.get(feature_y)
                )

                if (
                    x_value is None
                    or y_value is None
                ):
                    continue

                pairs.append(
                    (
                        x_value,
                        y_value,
                    )
                )

            if len(pairs) < 2:
                correlation = 0.0
            else:
                x_values = [
                    pair[0]
                    for pair in pairs
                ]

                y_values = [
                    pair[1]
                    for pair in pairs
                ]

                correlation = (
                    pearson_correlation(
                        x_values,
                        y_values,
                    )
                )

            matrix[feature_x][
                feature_y
            ] = correlation

    return matrix


def write_summary(
    statistics_data,
    output_path,
):
    fieldnames = [
        "feature",
        "count",
        "unique_values",
        "constant",
        "min",
        "p05",
        "p25",
        "median",
        "mean",
        "p75",
        "p95",
        "max",
        "stddev",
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

        for feature in sorted(
            statistics_data
        ):
            row = {
                "feature": feature,
                **statistics_data[
                    feature
                ],
            }

            writer.writerow(row)


def write_correlation_matrix(
    matrix,
    numeric_columns,
    output_path,
):
    fieldnames = [
        "feature",
        *numeric_columns,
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

        for feature in numeric_columns:
            row = {
                "feature": feature,
            }

            for other_feature in numeric_columns:
                row[other_feature] = (
                    matrix[feature][
                        other_feature
                    ]
                )

            writer.writerow(row)


def get_strong_correlations(
    matrix,
    numeric_columns,
    threshold=0.90,
):
    correlations = []

    for index, feature_x in enumerate(
        numeric_columns
    ):
        for feature_y in (
            numeric_columns[index + 1:]
        ):
            value = (
                matrix[feature_x][
                    feature_y
                ]
            )

            if abs(value) >= threshold:
                correlations.append(
                    (
                        feature_x,
                        feature_y,
                        value,
                    )
                )

    correlations.sort(
        key=lambda item: abs(item[2]),
        reverse=True,
    )

    return correlations


def write_strong_correlations(
    correlations,
    output_path,
):
    with open(
        output_path,
        "w",
        newline="",
        encoding="utf-8",
    ) as fh:

        writer = csv.writer(fh)

        writer.writerow(
            [
                "feature_a",
                "feature_b",
                "correlation",
            ]
        )

        for row in correlations:
            writer.writerow(row)


def calculate_host_summary(rows):
    host_rows = Counter()
    active_rows = Counter()
    zero_rows = Counter()

    for row in rows:
        host = row["host_ip"]

        host_rows[host] += 1

        flows = to_float(
            row.get("flows")
        )

        if flows and flows > 0:
            active_rows[host] += 1
        else:
            zero_rows[host] += 1

    return (
        host_rows,
        active_rows,
        zero_rows,
    )


def write_host_summary(
    rows,
    output_path,
):
    (
        host_rows,
        active_rows,
        zero_rows,
    ) = calculate_host_summary(rows)

    with open(
        output_path,
        "w",
        newline="",
        encoding="utf-8",
    ) as fh:

        writer = csv.writer(fh)

        writer.writerow(
            [
                "host_ip",
                "rows",
                "active_windows",
                "zero_windows",
                "active_ratio",
            ]
        )

        for host in sorted(host_rows):
            total = host_rows[host]
            active = active_rows[host]
            zero = zero_rows[host]

            active_ratio = (
                active / total
                if total
                else 0.0
            )

            writer.writerow(
                [
                    host,
                    total,
                    active,
                    zero,
                    active_ratio,
                ]
            )


def main():
    args = parse_args()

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

    output_dir.mkdir(
        parents=True,
        exist_ok=True,
    )

    allowed_hosts = set(
        args.host
    )

    rows, fieldnames = load_rows(
        input_path,
        allowed_hosts,
    )

    numeric_columns = (
        detect_numeric_columns(
            rows,
            fieldnames,
        )
    )

    if not numeric_columns:
        raise RuntimeError(
            "No numeric feature columns "
            "were detected."
        )

    values = collect_numeric_values(
        rows,
        numeric_columns,
    )

    statistics_data = (
        calculate_statistics(
            values
        )
    )

    correlation_matrix = (
        calculate_correlations(
            rows,
            numeric_columns,
        )
    )

    strong_correlations = (
        get_strong_correlations(
            correlation_matrix,
            numeric_columns,
        )
    )

    summary_file = (
        output_dir
        / "feature-summary.csv"
    )

    correlation_file = (
        output_dir
        / "correlation-matrix.csv"
    )

    strong_file = (
        output_dir
        / "strong-correlations.csv"
    )

    host_file = (
        output_dir
        / "host-summary.csv"
    )

    write_summary(
        statistics_data,
        summary_file,
    )

    write_correlation_matrix(
        correlation_matrix,
        numeric_columns,
        correlation_file,
    )

    write_strong_correlations(
        strong_correlations,
        strong_file,
    )

    write_host_summary(
        rows,
        host_file,
    )

    constant_features = [
        feature
        for feature, stats
        in statistics_data.items()
        if stats["constant"] == 1
    ]

    print(
        f"Rows analysed: {len(rows)}"
    )

    print(
        f"Numeric features: "
        f"{len(numeric_columns)}"
    )

    print(
        f"Constant features: "
        f"{len(constant_features)}"
    )

    if constant_features:
        print(
            "  "
            + ", ".join(
                sorted(
                    constant_features
                )
            )
        )

    print(
        "Strong correlations "
        f"(|r| >= 0.90): "
        f"{len(strong_correlations)}"
    )

    print()
    print("Outputs:")
    print(
        f"  {summary_file}"
    )
    print(
        f"  {correlation_file}"
    )
    print(
        f"  {strong_file}"
    )
    print(
        f"  {host_file}"
    )


if __name__ == "__main__":
    main()
