# Sensor configuration in the reference deployment

This document describes the working Kali development setup, not an automated installer. Package installation, service names and paths differ between distributions; verify them on the target host. Debian and Ubuntu installation has not yet been validated.

## Capture interface

Run `python3 scripts/sentinelflow.py interfaces` and select the interface that receives traffic you are authorized to observe. An interface being up does not establish visibility of other devices: switched networks and Wi-Fi may require a properly configured mirror port or network tap. In the reference lab, Zeek and Suricata both used `eth2` on `192.168.50.0/24`; replace those values for another network.

## Zeek

The reference ZeekControl node at `/opt/zeek/etc/node.cfg` uses `interface=eth2`. Configure the equivalent node for your chosen interface and use the ZeekControl deployment procedure appropriate to your installation. [local.zeek](../config/zeek/local.zeek) records the lab's JSON logging and Community ID settings; it is a reference file, not a script to copy blindly over an existing configuration. Use a fresh local digest salt when provisioning a new instance.

In the reference setup `sudo /opt/zeek/bin/zeekctl status` reports the node and `sudo /opt/zeek/bin/zeekctl netstats` reports captured packets and drops. Logs were written under `/opt/zeek/logs/current/`; `conn.log` may appear only after observable connections are logged.

## Suricata

Configure the intended capture interface and local networks in the Suricata configuration supplied by your distribution. The reference deployment uses AF_PACKET on the same interface as Zeek and writes EVE JSON to `/var/log/suricata/eve.json`. Check Suricata configuration and service health using the commands and paths for your installed version before starting it.

## Filebeat and Elasticsearch

The reference module files are [Zeek](../config/filebeat/modules.d/zeek.yml) and [Suricata](../config/filebeat/modules.d/suricata.yml). They contain lab-specific log paths; adapt them to your host. Enable and configure the corresponding Filebeat modules, set the Elasticsearch HTTPS endpoint and CA, and provision a dedicated account with the required privileges. Store credentials in a suitable local secret store, not in this repository. Filebeat module ingest pipelines must be installed with sufficient setup privileges before relying on normalized events.

After configuring sensors, verify that recent `zeek.connection` and `suricata.eve` events arrive in `filebeat-*`. If authorized traffic is absent, a zero count alone does not establish a failure. The [telemetry check](../scripts/setup/check_telemetry.py) queries recent dataset counts using HTTPS and a CA certificate; it has not yet been tested against the live Kali Elasticsearch instance.

Install the included monthly alerts template before indexing detections, using the instructions in [monthly detections](monthly-detections.md). The dashboard expects monthly `sentinelflow-alerts-20*` indices.
