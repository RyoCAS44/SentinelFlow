#!/usr/bin/env python3

import argparse
import csv
import math
from pathlib import Path


MODEL_FEATURES = [
    "flows",
    "bytes_sent",
    "bytes_received",
    "packets_sent",
    "packets_received",
    "unique_destinations",
    "unique_peer_ports",
    "unique_protocols",
    "tcp_flows",
    "udp_flows",
    "icmp_flows",
    "avg_flow_duration",
    "max_flow_duration",
    "failed_connection_ratio",
    "dns_queries",
    "dns_unique_domains",
    "dns_nxdomain_ratio",
    "suricata_alerts",
]


LOG1P_FEATURES = {
    "flows",
    "bytes_sent",
    "bytes_received",
    "packets_sent",
    "packets_received",
    "unique_destinations",
    "unique_peer_ports",
    "tcp_flows",
    "udp_flows",
    "icmp_flows",
    "avg_flow_duration",
    "max_flow_duration",
    "dns_queries",
    "dns_unique_domains",
    "suricata_alerts",
}


METADATA_COLUMNS = [
    "window_start",
    "window_end",
    "host_ip",
]


def parse_args():
    parser = argparse.ArgumentParser(
        description=(
            "Prepare SentinelFlow baseline features "
            "for machine-learning model training."
        )
    )

    parser.add_argument(
        "--input",
        required=True,
        help="Input training-eligible baseline CSV.",
    )

    parser.add_argument(
        "--output",
        required=True,
        help="Output prepared ML CSV.",
    )

    parser.add_argument(
        "--host",
        required=True,
        help=(
            "Host IP whose behavioural model "
            "will be prepared."
        ),
    )

    parser.add_argument(
        "--no-log1p",
        action="store_true",
        help=(
            "Disable log1p transformation of "
            "highly skewed count and volume features."
        ),
    )

    return parser.parse_args()


def to_float(value, column):
    try:
        result = float(value)
    except (TypeError, ValueError) as exc:
        raise ValueError(
            f"Invalid numeric value for "
            f"{column}: {value!r}"
        ) from exc

    if not math.isfinite(result):
        raise ValueError(
            f"Non-finite value for "
            f"{column}: {value!r}"
        )

    return result


def validate_header(fieldnames):
    if not fieldnames:
        raise RuntimeError(
            "Input CSV has no header."
        )

    required = set(
        METADATA_COLUMNS
        + MODEL_FEATURES
    )

    missing = (
        required
        - set(fieldnames)
    )

    if missing:
        raise RuntimeError(
            "Input CSV is missing required columns: "
            + ", ".join(
                sorted(missing)
            )
        )


def transform_value(
    feature,
    value,
    apply_log1p,
):
    number = to_float(
        value,
        feature,
    )

    if (
        apply_log1p
        and feature in LOG1P_FEATURES
    ):
        if number < 0:
            raise ValueError(
                f"log1p feature {feature} "
                f"contains negative value: {number}"
            )

        number = math.log1p(
            number
        )

    return number


def load_host_rows(
    input_path,
    host,
    apply_log1p,
):
    rows = []

    with open(
        input_path,
        newline="",
        encoding="utf-8",
    ) as fh:

        reader = csv.DictReader(fh)

        validate_header(
            reader.fieldnames
        )

        for source_row in reader:
            if (
                source_row.get("host_ip")
                != host
            ):
                continue

            output_row = {
                column: source_row[column]
                for column in METADATA_COLUMNS
            }

            for feature in MODEL_FEATURES:
                output_row[feature] = (
                    transform_value(
                        feature,
                        source_row.get(feature),
                        apply_log1p,
                    )
                )

            rows.append(
                output_row
            )

    if not rows:
        raise RuntimeError(
            f"No baseline rows found "
            f"for host {host}."
        )

    return rows


def find_constant_features(rows):
    constants = []

    for feature in MODEL_FEATURES:
        values = {
            row[feature]
            for row in rows
        }

        if len(values) == 1:
            constants.append(
                feature
            )

    return constants


def write_rows(
    rows,
    output_path,
):
    fieldnames = (
        METADATA_COLUMNS
        + MODEL_FEATURES
    )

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
        writer.writerows(rows)


def main():
    args = parse_args()

    input_path = Path(
        args.input
    )

    output_path = Path(
        args.output
    )

    if not input_path.is_file():
        raise RuntimeError(
            f"Input file does not exist: "
            f"{input_path}"
        )

    output_path.parent.mkdir(
        parents=True,
        exist_ok=True,
    )

    apply_log1p = (
        not args.no_log1p
    )

    rows = load_host_rows(
        input_path,
        args.host,
        apply_log1p,
    )

    constant_features = (
        find_constant_features(
            rows
        )
    )

    write_rows(
        rows,
        output_path,
    )

    print(
        f"Host: {args.host}"
    )

    print(
        f"Rows prepared: {len(rows)}"
    )

    print(
        f"Model features: "
        f"{len(MODEL_FEATURES)}"
    )

    print(
        "log1p transformation: "
        + (
            "enabled"
            if apply_log1p
            else "disabled"
        )
    )

    print(
        "Constant features for this host: "
        f"{len(constant_features)}"
    )

    if constant_features:
        print(
            "  "
            + ", ".join(
                constant_features
            )
        )

    print(
        f"Output: {output_path}"
    )


if __name__ == "__main__":
    main()
