# SentinelFlow Data Pipeline

## Overview

SentinelFlow collects and correlates network telemetry from multiple sensors.

The current pipeline uses:

- Zeek for network security monitoring and protocol metadata
- Suricata for IDS/IPS inspection and EVE JSON telemetry
- Filebeat for log collection and normalization
- Elasticsearch for indexing and search
- Kibana for visualization and analysis

```text
Network Traffic
      |
      +----------------------+
      |                      |
      v                      v
     Zeek                 Suricata
      |                      |
 JSON logs               EVE JSON
      |                      |
      +----------+-----------+
                 |
              Filebeat
                 |
              TLS 1.3
                 |
          Elasticsearch
                 |
               Kibana
```

## Monitored Interface

Both Zeek and Suricata monitor the same network interface:

```text
Interface: eth2
Network:   192.168.50.0/24
Sensor IP: 192.168.50.200
```

Monitoring the same interface allows both sensors to observe the same network flows.

## Zeek Telemetry

Zeek writes protocol and connection metadata in JSON format under:

```text
/opt/zeek/logs/current/
```

Examples include:

```text
conn.log
dns.log
ssl.log
ntp.log
notice.log
stats.log
capture_loss.log
```

Relevant events are normalized by the Filebeat Zeek module.

## Suricata Telemetry

Suricata captures traffic using AF_PACKET on `eth2` and writes EVE JSON events to:

```text
/var/log/suricata/eve.json
```

These events are normalized by the Filebeat Suricata module.

## Filebeat

Filebeat collects telemetry from both sensors and forwards it securely to Elasticsearch.

Transport security:

```text
Protocol: HTTPS
TLS:      1.3
CA:       Ryo Root CA
```

The Filebeat service uses a dedicated Elasticsearch account with least-privilege permissions.

## ECS Normalization

Filebeat normalizes events into Elastic Common Schema (ECS).

Relevant normalized fields include:

```text
@timestamp
event.module
event.dataset
source.ip
source.port
destination.ip
destination.port
network.transport
network.community_id
```

## Community ID Correlation

SentinelFlow uses `network.community_id` to correlate events generated independently by Zeek and Suricata.

A controlled DNS flow was observed:

```text
192.168.50.200:46290
        |
        | UDP/53
        v
192.168.50.11
```

The flow generated the Community ID:

```text
1:ufyFi3+ZGA4qP1NFI6DhYQPDMTc=
```

Elasticsearch indexed the following correlated events:

```text
suricata.eve      2
zeek.connection   1
zeek.dns          1
```

This confirms that both sensors independently observed the same network conversation and produced a matching Community ID.

## Correlation Model

```text
                    Network Flow
                         |
                 network.community_id
                         |
          +--------------+--------------+
          |                             |
          v                             v
        Zeek                         Suricata
          |                             |
          +-- zeek.connection           +-- suricata.eve
          |
          +-- zeek.dns
```

## Purpose

Cross-sensor correlation enables SentinelFlow to combine:

* connection metadata
* protocol metadata
* IDS events
* flow telemetry

into a single analytical context.

This correlation will later be used for:

* baseline generation
* feature engineering
* anomaly detection
* alert enrichment
* event correlation
* incident timelines
