#!/usr/bin/env python3

import argparse
import csv
import ipaddress
import json
from datetime import datetime, timedelta


DEFAULT_NETWORK = "192.168.50.0/24"
WINDOW_MINUTES = 5

FAILED_CONNECTION_STATES = {
    "S0",
    "REJ",
    "RSTOS0",
    "RSTRH",
    "SH",
    "SHR",
}

ZEEK_OBSERVABILITY_DATASETS = {
    "zeek.connection",
    "zeek.dns",
    "zeek.stats",
    "zeek.capture_loss",
}


def parse_args():
    parser = argparse.ArgumentParser(
        description=(
            "Generate SentinelFlow host-window features "
            "from NDJSON telemetry."
        )
    )

    parser.add_argument(
        "--input",
        required=True,
        help="Input NDJSON telemetry file.",
    )

    parser.add_argument(
        "--output",
        required=True,
        help="Output CSV feature dataset.",
    )

    parser.add_argument(
        "--start",
        required=True,
        help="Feature interval start in ISO 8601 format.",
    )

    parser.add_argument(
        "--end",
        required=True,
        help="Feature interval end in ISO 8601 format.",
    )

    parser.add_argument(
        "--network",
        default=DEFAULT_NETWORK,
        help=f"Monitored network. Default: {DEFAULT_NETWORK}",
    )

    parser.add_argument(
        "--window-minutes",
        type=int,
        default=WINDOW_MINUTES,
        help=f"Window size in minutes. Default: {WINDOW_MINUTES}",
    )

    parser.add_argument(
        "--exclude-ip",
        action="append",
        default=[],
        help=(
            "IP address to exclude from feature generation. "
            "Can be specified multiple times."
        ),
    )

    parser.add_argument(
        "--host",
        action="append",
        default=[],
        help=(
            "Explicit monitored host. "
            "Can be specified multiple times. "
            "If supplied, feature generation is restricted "
            "to these hosts."
        ),
    )

    return parser.parse_args()


def parse_timestamp(value):
    if value.endswith("Z"):
        value = value[:-1] + "+00:00"

    return datetime.fromisoformat(value)


def floor_window(timestamp, minutes):
    minute = (
        timestamp.minute
        // minutes
        * minutes
    )

    return timestamp.replace(
        minute=minute,
        second=0,
        microsecond=0,
    )


def new_features(
    window_start,
    window_end,
    host_ip,
):
    return {
        "window_start": (
            window_start.isoformat()
        ),
        "window_end": (
            window_end.isoformat()
        ),
        "host_ip": host_ip,

        "zeek_observed": 0,
        "suricata_observed": 0,
        "training_eligible": 0,

        "flows": 0,

        "bytes_sent": 0,
        "bytes_received": 0,

        "packets_sent": 0,
        "packets_received": 0,

        "total_bytes": 0,
        "total_packets": 0,

        "unique_destinations": set(),
        "unique_peer_ports": set(),
        "unique_protocols": set(),

        "tcp_flows": 0,
        "udp_flows": 0,
        "icmp_flows": 0,

        "flow_duration_sum": 0.0,
        "max_flow_duration": 0.0,

        "failed_connections": 0,

        "dns_queries": 0,
        "dns_unique_domains": set(),
        "dns_nxdomain": 0,

        "suricata_alerts": 0,
        "suricata_high_severity_alerts": 0,
    }


def get_window(
    features,
    timestamp,
    host_ip,
    window_minutes,
):
    window_start = floor_window(
        timestamp,
        window_minutes,
    )

    window_end = (
        window_start
        + timedelta(
            minutes=window_minutes
        )
    )

    key = (
        window_start,
        host_ip,
    )

    if key not in features:
        features[key] = new_features(
            window_start,
            window_end,
            host_ip,
        )

    return features[key]


def parse_excluded_ips(values):
    excluded = set()

    for value in values:
        excluded.add(
            ipaddress.ip_address(
                value
            )
        )

    return excluded


def parse_explicit_hosts(
    values,
    network,
    excluded_ips,
):
    hosts = set()

    for value in values:
        address = ipaddress.ip_address(
            value
        )

        if address not in network:
            raise ValueError(
                f"Explicit host {address} "
                f"is outside monitored network "
                f"{network}."
            )

        if address in excluded_ips:
            raise ValueError(
                f"Explicit host {address} "
                "is also configured as excluded."
            )

        hosts.add(
            str(address)
        )

    return hosts


def is_monitored(
    ip,
    network,
    excluded_ips,
):
    if not ip:
        return False

    try:
        address = (
            ipaddress.ip_address(ip)
        )

    except ValueError:
        return False

    return (
        address in network
        and address not in excluded_ips
    )


def is_target_host(
    ip,
    monitored_network,
    excluded_ips,
    target_hosts,
):
    if not is_monitored(
        ip,
        monitored_network,
        excluded_ips,
    ):
        return False

    return ip in target_hosts


def add_connection_features(
    row,
    event,
    host_is_source,
):
    source = event.get(
        "source",
        {},
    )

    destination = event.get(
        "destination",
        {},
    )

    network = event.get(
        "network",
        {},
    )

    zeek = (
        event
        .get("zeek", {})
        .get("connection", {})
    )

    source_bytes = (
        source.get("bytes")
        or 0
    )

    destination_bytes = (
        destination.get("bytes")
        or 0
    )

    source_packets = (
        source.get("packets")
        or 0
    )

    destination_packets = (
        destination.get("packets")
        or 0
    )

    row["flows"] += 1

    if host_is_source:
        row["bytes_sent"] += (
            source_bytes
        )

        row["bytes_received"] += (
            destination_bytes
        )

        row["packets_sent"] += (
            source_packets
        )

        row["packets_received"] += (
            destination_packets
        )

        peer_ip = (
            destination.get("ip")
        )

        peer_port = (
            destination.get("port")
        )

    else:
        row["bytes_sent"] += (
            destination_bytes
        )

        row["bytes_received"] += (
            source_bytes
        )

        row["packets_sent"] += (
            destination_packets
        )

        row["packets_received"] += (
            source_packets
        )

        peer_ip = (
            source.get("ip")
        )

        peer_port = (
            source.get("port")
        )

    row["total_bytes"] += (
        source_bytes
        + destination_bytes
    )

    row["total_packets"] += (
        source_packets
        + destination_packets
    )

    if peer_ip:
        row[
            "unique_destinations"
        ].add(
            peer_ip
        )

    if peer_port is not None:
        row[
            "unique_peer_ports"
        ].add(
            peer_port
        )

    transport = (
        network.get("transport")
    )

    if transport:
        row[
            "unique_protocols"
        ].add(
            transport
        )

        if transport == "tcp":
            row[
                "tcp_flows"
            ] += 1

        elif transport == "udp":
            row[
                "udp_flows"
            ] += 1

        elif transport in {
            "icmp",
            "ipv6-icmp",
        }:
            row[
                "icmp_flows"
            ] += 1

    duration_ns = (
        event
        .get("event", {})
        .get("duration")
    )

    if duration_ns is not None:
        duration_seconds = (
            duration_ns
            / 1_000_000_000
        )

        row[
            "flow_duration_sum"
        ] += duration_seconds

        row[
            "max_flow_duration"
        ] = max(
            row[
                "max_flow_duration"
            ],
            duration_seconds,
        )

    state = zeek.get(
        "state"
    )

    if (
        state
        in FAILED_CONNECTION_STATES
    ):
        row[
            "failed_connections"
        ] += 1


def add_dns_features(
    row,
    event,
):
    dns = event.get(
        "dns",
        {},
    )

    row[
        "dns_queries"
    ] += 1

    question = dns.get(
        "question"
    )

    domain = None

    if isinstance(
        question,
        dict,
    ):
        domain = question.get(
            "name"
        )

    if domain:
        row[
            "dns_unique_domains"
        ].add(
            domain
        )

    if (
        dns.get(
            "response_code"
        )
        == "NXDOMAIN"
    ):
        row[
            "dns_nxdomain"
        ] += 1


def add_suricata_features(
    row,
    event,
):
    eve = (
        event
        .get("suricata", {})
        .get("eve", {})
    )

    alert = eve.get(
        "alert"
    )

    if not isinstance(
        alert,
        dict,
    ):
        return

    row[
        "suricata_alerts"
    ] += 1

    severity = alert.get(
        "signature_severity"
    )

    if severity in {
        "High",
        "Critical",
    }:
        row[
            "suricata_high_severity_alerts"
        ] += 1


def mark_zeek_observed(
    features,
    timestamp,
    hosts,
    window_minutes,
):
    for host_ip in hosts:
        row = get_window(
            features,
            timestamp,
            host_ip,
            window_minutes,
        )

        row[
            "zeek_observed"
        ] = 1


def mark_suricata_observed(
    features,
    timestamp,
    hosts,
    window_minutes,
):
    for host_ip in hosts:
        row = get_window(
            features,
            timestamp,
            host_ip,
            window_minutes,
        )

        row[
            "suricata_observed"
        ] = 1


def load_raw_events(path):
    events = []

    with open(
        path,
        "r",
        encoding="utf-8",
    ) as fh:

        for (
            line_number,
            line,
        ) in enumerate(
            fh,
            start=1,
        ):
            line = (
                line.strip()
            )

            if not line:
                continue

            try:
                event = (
                    json.loads(line)
                )

            except json.JSONDecodeError as exc:
                raise ValueError(
                    "Invalid JSON at line "
                    f"{line_number}: {exc}"
                ) from exc

            events.append(
                event
            )

    return events


def discover_hosts(
    events,
    monitored_network,
    excluded_ips,
):
    hosts = set()

    for event in events:
        source_ip = (
            event
            .get("source", {})
            .get("ip")
        )

        destination_ip = (
            event
            .get("destination", {})
            .get("ip")
        )

        if is_monitored(
            source_ip,
            monitored_network,
            excluded_ips,
        ):
            hosts.add(
                source_ip
            )

        if is_monitored(
            destination_ip,
            monitored_network,
            excluded_ips,
        ):
            hosts.add(
                destination_ip
            )

    return hosts


def process_events(
    events,
    monitored_network,
    excluded_ips,
    target_hosts,
    window_minutes,
):
    features = {}

    for event in events:
        timestamp_raw = (
            event.get(
                "@timestamp"
            )
        )

        if not timestamp_raw:
            continue

        timestamp = parse_timestamp(
            timestamp_raw
        )

        dataset = (
            event
            .get("event", {})
            .get("dataset")
        )

        source_ip = (
            event
            .get("source", {})
            .get("ip")
        )

        destination_ip = (
            event
            .get("destination", {})
            .get("ip")
        )

        source_target = is_target_host(
            source_ip,
            monitored_network,
            excluded_ips,
            target_hosts,
        )

        destination_target = (
            is_target_host(
                destination_ip,
                monitored_network,
                excluded_ips,
                target_hosts,
            )
        )

        if (
            dataset
            in ZEEK_OBSERVABILITY_DATASETS
        ):
            mark_zeek_observed(
                features,
                timestamp,
                target_hosts,
                window_minutes,
            )

        if (
            dataset
            == "suricata.eve"
        ):
            mark_suricata_observed(
                features,
                timestamp,
                target_hosts,
                window_minutes,
            )

        if (
            dataset
            == "zeek.connection"
        ):
            if source_target:
                row = get_window(
                    features,
                    timestamp,
                    source_ip,
                    window_minutes,
                )

                add_connection_features(
                    row,
                    event,
                    host_is_source=True,
                )

            if (
                destination_target
                and destination_ip
                != source_ip
            ):
                row = get_window(
                    features,
                    timestamp,
                    destination_ip,
                    window_minutes,
                )

                add_connection_features(
                    row,
                    event,
                    host_is_source=False,
                )

        elif dataset == "zeek.dns":
            if source_target:
                row = get_window(
                    features,
                    timestamp,
                    source_ip,
                    window_minutes,
                )

                add_dns_features(
                    row,
                    event,
                )

        elif dataset == "suricata.eve":
            eve = (
                event
                .get("suricata", {})
                .get("eve", {})
            )

            if (
                eve.get("event_type")
                != "alert"
            ):
                continue

            affected_hosts = set()

            if source_target:
                affected_hosts.add(
                    source_ip
                )

            if destination_target:
                affected_hosts.add(
                    destination_ip
                )

            for host_ip in affected_hosts:
                row = get_window(
                    features,
                    timestamp,
                    host_ip,
                    window_minutes,
                )

                add_suricata_features(
                    row,
                    event,
                )

    return features


def fill_empty_windows(
    features,
    hosts,
    start,
    end,
    window_minutes,
):
    current = floor_window(
        start,
        window_minutes,
    )

    while current < end:
        window_end = (
            current
            + timedelta(
                minutes=window_minutes
            )
        )

        for host_ip in hosts:
            key = (
                current,
                host_ip,
            )

            if key not in features:
                features[
                    key
                ] = new_features(
                    current,
                    window_end,
                    host_ip,
                )

        current = window_end


def finalize_row(row):
    flows = row["flows"]

    dns_queries = (
        row["dns_queries"]
    )

    output = dict(
        row
    )

    output[
        "training_eligible"
    ] = (
        1
        if row[
            "zeek_observed"
        ] == 1
        else 0
    )

    output[
        "unique_destinations"
    ] = len(
        row[
            "unique_destinations"
        ]
    )

    output[
        "unique_peer_ports"
    ] = len(
        row[
            "unique_peer_ports"
        ]
    )

    output[
        "unique_protocols"
    ] = len(
        row[
            "unique_protocols"
        ]
    )

    output[
        "dns_unique_domains"
    ] = len(
        row[
            "dns_unique_domains"
        ]
    )

    output[
        "avg_flow_duration"
    ] = (
        row[
            "flow_duration_sum"
        ] / flows
        if flows
        else 0.0
    )

    output[
        "failed_connection_ratio"
    ] = (
        row[
            "failed_connections"
        ] / flows
        if flows
        else 0.0
    )

    output[
        "tcp_ratio"
    ] = (
        row[
            "tcp_flows"
        ] / flows
        if flows
        else 0.0
    )

    output[
        "udp_ratio"
    ] = (
        row[
            "udp_flows"
        ] / flows
        if flows
        else 0.0
    )

    output[
        "dns_nxdomain_ratio"
    ] = (
        row[
            "dns_nxdomain"
        ] / dns_queries
        if dns_queries
        else 0.0
    )

    del output[
        "flow_duration_sum"
    ]

    return output


def write_csv(
    features,
    path,
):
    rows = [
        finalize_row(row)
        for _, row in sorted(
            features.items(),
            key=lambda item: (
                item[0][0],
                item[0][1],
            ),
        )
    ]

    if not rows:
        raise RuntimeError(
            "No feature rows "
            "were generated."
        )

    fieldnames = list(
        rows[0].keys()
    )

    with open(
        path,
        "w",
        newline="",
        encoding="utf-8",
    ) as fh:

        writer = csv.DictWriter(
            fh,
            fieldnames=fieldnames,
        )

        writer.writeheader()
        writer.writerows(
            rows
        )

    return len(rows)


def main():
    args = parse_args()

    if args.window_minutes <= 0:
        raise ValueError(
            "--window-minutes must "
            "be greater than zero."
        )

    start = parse_timestamp(
        args.start
    )

    end = parse_timestamp(
        args.end
    )

    if start >= end:
        raise ValueError(
            "--start must be "
            "earlier than --end."
        )

    network = (
        ipaddress.ip_network(
            args.network,
            strict=False,
        )
    )

    excluded_ips = (
        parse_excluded_ips(
            args.exclude_ip
        )
    )

    explicit_hosts = (
        parse_explicit_hosts(
            args.host,
            network,
            excluded_ips,
        )
    )

    events = load_raw_events(
        args.input
    )

    discovered_hosts = (
        discover_hosts(
            events,
            network,
            excluded_ips,
        )
    )

    if explicit_hosts:
        target_hosts = (
            explicit_hosts
        )

    else:
        target_hosts = (
            discovered_hosts
        )

    if not target_hosts:
        raise RuntimeError(
            "No monitored hosts "
            "were found."
        )

    features = process_events(
        events,
        network,
        excluded_ips,
        target_hosts,
        args.window_minutes,
    )

    fill_empty_windows(
        features,
        target_hosts,
        start,
        end,
        args.window_minutes,
    )

    count = write_csv(
        features,
        args.output,
    )

    print(
        f"Generated {count} "
        "feature rows"
    )

    print(
        "Window size: "
        f"{args.window_minutes} "
        "minutes"
    )

    print(
        f"Monitored network: "
        f"{network}"
    )

    print(
        "Monitored hosts: "
        + ", ".join(
            sorted(
                target_hosts
            )
        )
    )

    if excluded_ips:
        print(
            "Excluded IPs: "
            + ", ".join(
                str(ip)
                for ip in sorted(
                    excluded_ips,
                    key=lambda value: (
                        int(value)
                    ),
                )
            )
        )

    print(
        f"Output: {args.output}"
    )


if __name__ == "__main__":
    main()
