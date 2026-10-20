#!/usr/bin/env python3

import argparse
import csv
from collections import Counter


NON_FEATURE_COLUMNS = {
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
            "Build a SentinelFlow ML baseline dataset "
            "from host-window feature CSV data."
        )
    )

    parser.add_argument(
        "--input",
        required=True,
        help="Input feature CSV file.",
    )

    parser.add_argument(
        "--output",
        required=True,
        help="Output training CSV file.",
    )

    parser.add_argument(
        "--host",
        action="append",
        default=[],
        help=(
            "Restrict the baseline to one or more hosts. "
            "Can be specified multiple times."
        ),
    )

    parser.add_argument(
        "--require-suricata",
        action="store_true",
        help=(
            "Only include rows where both Zeek "
            "and Suricata were observed."
        ),
    )

    return parser.parse_args()


def row_is_eligible(
    row,
    allowed_hosts,
    require_suricata,
):
    if row.get("training_eligible") != "1":
        return False

    if (
        allowed_hosts
        and row.get("host_ip")
        not in allowed_hosts
    ):
        return False

    if (
        require_suricata
        and row.get("suricata_observed") != "1"
    ):
        return False

    return True


def load_eligible_rows(
    path,
    allowed_hosts,
    require_suricata,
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
                "Input CSV has no header."
            )

        required_columns = {
            "window_start",
            "window_end",
            "host_ip",
            "zeek_observed",
            "suricata_observed",
            "training_eligible",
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
            if row_is_eligible(
                row,
                allowed_hosts,
                require_suricata,
            ):
                rows.append(row)

    return rows


def write_training_dataset(
    rows,
    output_path,
):
    if not rows:
        raise RuntimeError(
            "No training-eligible rows were found."
        )

    fieldnames = list(
        rows[0].keys()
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


def print_summary(rows):
    host_counts = Counter(
        row["host_ip"]
        for row in rows
    )

    active_counts = Counter()
    zero_counts = Counter()

    for row in rows:
        host = row["host_ip"]

        if int(row.get("flows", 0)) > 0:
            active_counts[host] += 1
        else:
            zero_counts[host] += 1

    print(
        f"Training rows: {len(rows)}"
    )

    print("Rows by host:")

    for host in sorted(host_counts):
        print(
            f"  {host}: "
            f"{host_counts[host]}"
        )

    print("Observed activity:")

    for host in sorted(host_counts):
        print(
            f"  {host}: "
            f"active={active_counts[host]}, "
            f"zero={zero_counts[host]}"
        )


def main():
    args = parse_args()

    allowed_hosts = set(
        args.host
    )

    rows = load_eligible_rows(
        args.input,
        allowed_hosts,
        args.require_suricata,
    )

    write_training_dataset(
        rows,
        args.output,
    )

    print_summary(rows)

    print(
        f"Output: {args.output}"
    )


if __name__ == "__main__":
    main()
