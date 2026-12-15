# SentinelFlow Behavioural Baseline

## Overview

SentinelFlow builds a behavioural baseline from real network telemetry
collected by Zeek and Suricata.

The baseline transforms raw network events into fixed-duration,
per-host feature windows suitable for statistical analysis and
machine-learning-based anomaly detection.

The processing pipeline is:

```text
Elasticsearch
      |
      v
  extract.py
      |
      | NDJSON telemetry
      v
  features.py
      |
      | Host-window features
      v
  baseline.py
      |
      | Training-eligible rows
      v
ML baseline dataset
```

The complete process can also be executed using:

```text
scripts/setup/run-baseline-pipeline.sh
```

## Data Sources

The baseline pipeline uses telemetry already normalized and indexed
by SentinelFlow.

The primary datasets are:

```text
zeek.connection
zeek.dns
zeek.stats
zeek.capture_loss
suricata.eve
```

### Zeek

Zeek provides the primary behavioural telemetry.

`zeek.connection` is used to derive network-flow features including:

- flow count
- bytes sent and received
- packets sent and received
- peer diversity
- peer port diversity
- transport distribution
- flow duration
- connection-state information

`zeek.dns` provides DNS-specific behavioural features.

`zeek.stats` and `zeek.capture_loss` are used as observability signals.

### Suricata

Suricata provides IDS context and alert telemetry.

Suricata events are used to derive:

- alert count
- high-severity alert count

Suricata observability is recorded independently from Zeek observability.

## Monitored Entities

SentinelFlow models network behaviour per host.

The reference deployment monitors:

```text
192.168.50.0/24
```

A feature row therefore represents:

```text
host + time window
```

Example:

```text
Host:   192.168.50.11
Window: 12:00-12:05 UTC
```

Specify the monitored network for your deployment with:

```text
--network 192.168.50.0/24
```

The address above is an example; use the destination network. The network is
required by the pipeline and the feature-generation command.

Hosts can also be selected explicitly using:

```text
--host
```

## Host Exclusions

Infrastructure used by SentinelFlow itself can be excluded from
behavioural modelling.

The reference sensor uses:

```text
192.168.50.200
```

It can be excluded using:

```text
--exclude-ip 192.168.50.200
```

Multiple exclusions can be supplied by repeating the argument.

## Feature Windows

The default aggregation window is:

```text
5 minutes
```

The window size can be changed using:

```text
--window-minutes
```

Every host receives one feature row for each window in the requested
time interval.

This allows SentinelFlow to represent both:

- active periods
- observed periods with zero network activity

## Observability

A zero-valued feature window is only meaningful if the network sensor
was operating during that period.

SentinelFlow therefore records sensor observability separately.

### Zeek observability

The field:

```text
zeek_observed
```

is set when Zeek telemetry confirms that the sensor was active during
the window.

The following datasets contribute to Zeek observability:

```text
zeek.connection
zeek.dns
zeek.stats
zeek.capture_loss
```

### Suricata observability

The field:

```text
suricata_observed
```

is set when Suricata telemetry is present during the corresponding
window.

Observability represents sensor availability, not host activity.

Therefore:

```text
flows = 0
zeek_observed = 1
```

means that the host had no Zeek connection activity during an observed
window.

In contrast:

```text
flows = 0
zeek_observed = 0
```

does not imply inactivity. It represents a period without sufficient
Zeek observability.

## Training Eligibility

SentinelFlow uses:

```text
training_eligible
```

to identify windows suitable for behavioural model training.

The initial eligibility rule is:

```text
training_eligible = 1
when zeek_observed = 1
```

This is based on Zeek because `zeek.connection` is the primary source
for behavioural network features.

The final baseline dataset only includes eligible windows.

Optionally, the baseline builder can also require Suricata
observability:

```text
--require-suricata
```

## Feature Schema

The current baseline feature schema includes:

### Traffic volume

```text
flows
bytes_sent
bytes_received
packets_sent
packets_received
total_bytes
total_packets
```

### Peer diversity

```text
unique_destinations
unique_peer_ports
unique_protocols
```

### Transport distribution

```text
tcp_flows
udp_flows
icmp_flows
tcp_ratio
udp_ratio
```

### Flow behaviour

```text
avg_flow_duration
max_flow_duration
failed_connections
failed_connection_ratio
```

### DNS behaviour

```text
dns_queries
dns_unique_domains
dns_nxdomain
dns_nxdomain_ratio
```

### IDS context

```text
suricata_alerts
suricata_high_severity_alerts
```

## Flow Direction

For every monitored host, SentinelFlow calculates traffic from the
perspective of that host.

If the host is the source of a flow:

```text
source.bytes      -> bytes_sent
destination.bytes -> bytes_received
```

If the host is the destination:

```text
destination.bytes -> bytes_sent
source.bytes      -> bytes_received
```

The same logic is applied to packet counters.

This enables the same feature schema to represent both client and
server behaviour.

## Community ID

Zeek and Suricata preserve:

```text
network.community_id
```

This provides cross-sensor correlation for network flows.

The behavioural baseline uses Zeek as the primary flow source to avoid
double-counting the same network conversation.

Suricata is used as an enrichment and IDS signal source.

## Pipeline Stages

### 1. Telemetry extraction

`extract.py` retrieves the required telemetry from Elasticsearch over
HTTPS.

Credentials are provided through environment variables:

```text
SENTINELFLOW_ES_USERNAME
SENTINELFLOW_ES_PASSWORD
```

Credentials are not stored in the repository.

The extractor uses paginated Elasticsearch queries so datasets larger
than a single search page can be processed.

### 2. Feature generation

`features.py` converts the raw telemetry into per-host,
fixed-duration windows.

It performs:

- host discovery
- network filtering
- host exclusion
- temporal aggregation
- behavioural feature extraction
- sensor observability tracking
- training eligibility assignment

### 3. Baseline construction

`baseline.py` filters the generated feature dataset to retain only
training-eligible windows.

The resulting CSV is suitable for:

- exploratory data analysis
- statistical profiling
- feature scaling
- unsupervised anomaly detection
- model training and evaluation

## Automated Execution

The complete pipeline can be executed with:

```bash
./scripts/setup/run-baseline-pipeline.sh \
  --start 2026-10-20T10:00:00Z \
  --end 2026-10-20T12:00:00Z \
  --network 192.168.50.0/24 \
  --exclude-ip 192.168.50.200
```

The pipeline creates:

```text
sample-data/raw/
    telemetry-<interval>.ndjson

sample-data/processed/
    features-<interval>.csv
    baseline-<interval>.csv
```

These directories contain local telemetry and are excluded from Git.

## Baseline Collection Strategy

A behavioural model requires representative normal traffic.

The recommended initial collection period is:

```text
Minimum:     7 days
Recommended: 14 days
Extended:    14-30 days
```

With five-minute windows:

```text
12 windows/hour
288 windows/day
4032 windows/host over 14 days
```

Actual training volume depends on sensor observability and the number
of monitored hosts.

Only training-eligible windows are used for model development.

## Next Stage

The baseline dataset will be used for:

1. exploratory statistical analysis
2. feature distribution analysis
3. feature scaling and transformation
4. anomaly detector training
5. controlled attack simulation
6. detection evaluation
7. model performance measurement
