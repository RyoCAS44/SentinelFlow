# Suricata Configuration

SentinelFlow uses Suricata in IDS mode with AF_PACKET capture.

## Capture Interface

The monitored interface is:

```yaml
af-packet:
  - interface: eth2

Reference network:
192.168.50.0/24

The capture interface must match the interface monitored by Zeek so that both sensors observe the same network traffic.
EVE JSON
Suricata writes structured events to:
/var/log/suricata/eve.json

The Filebeat Suricata module collects this file and forwards normalized events to Elasticsearch.
Correlation
Suricata events preserve:
network.community_id

This field is used to correlate Suricata events with Zeek telemetry generated from the same network flow.
