# SentinelFlow

Network telemetry, intrusion detection and behavioural anomaly detection platform.

SentinelFlow combines Zeek network security monitoring, Suricata IDS,
Filebeat, Elasticsearch, Kibana and machine-learning-based anomaly detection
to analyse real network traffic and identify suspicious behaviour.

## Architecture

```text
Network Traffic
      |
      +----------------+
      |                |
      v                v
     Zeek           Suricata
      |                |
      | JSON logs      | EVE JSON
      +-------+--------+
              |
              v
           Filebeat
              |
          TLS 1.3
              |
              v
        Elasticsearch
              |
              v
            Kibana
              |
              v
     Feature Engineering
              |
              v
      Anomaly Detection
```

## Current status

* Real network capture
* Zeek deployment
* Suricata deployment
* JSON telemetry
* Filebeat ingestion
* Elasticsearch
* Kibana
* TLS 1.3
* Private PKI
* Zeek ingest pipelines
* Suricata ingest pipelines
* Kibana dashboards
* Zeek connection and DNS telemetry validated
* Community ID preserved
* Zeek/Suricata cross-sensor correlation
* Traffic baseline
* Feature engineering
* Machine-learning anomaly detector
* Detection evaluation
* Custom dashboards
* Reproducible deployment
* Final technical documentation

## Security

The reference deployment uses:

* TLS 1.3
* private Root and Intermediate CAs
* dedicated service accounts
* Filebeat keystore
* Kibana keystore
* least-privilege Elasticsearch roles
* localhost-only exposure of Elasticsearch and Kibana

No private keys, passwords, certificates or keystores are stored in this repository.

## Project status

SentinelFlow is under active development.

The current pipeline is:

```text
Network traffic
      |
      +----------+
      |          |
     Zeek     Suricata
      |          |
      +----+-----+
           |
        Filebeat
           |
         TLS 1.3
           |
     Elasticsearch
           |
         Kibana
```

The next development stage focuses on cross-sensor correlation,
traffic baselining and behavioural anomaly detection.

## License

To be defined.
