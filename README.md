# SentinelFlow

Network telemetry and behavioural anomaly detection for Linux, created by **Julio Romero**.

SentinelFlow collects Zeek and Suricata telemetry through Filebeat, stores events in Elasticsearch, and uses an Isolation Forest model to score host activity. Kibana displays detections and their strongest contributing features.

## Portfolio preview: v0.9

The reference implementation has been exercised on Kali Linux with Elasticsearch and Kibana 9.5.4. The dashboard, historical inference and repeated indexing have been tested in that environment. Debian and Ubuntu are intended targets, but a clean installation has not yet been validated there.

The existing model was trained on only eight windows and is **for development**, not a validated detector. The repository excludes local traffic, trained models, certificates and credentials. A fresh installation must collect its own authorized telemetry, train a model and evaluate results.

```text
Network -> Zeek + Suricata -> Filebeat -> Elasticsearch -> Kibana
                                               |
                                features -> model -> detections
                                               +----> Elasticsearch -> dashboard
```

## Requirements

- Linux, Python 3 with `venv` and pip, Bash, and access to a Python package source.
- Docker and Docker Compose for Elasticsearch and Kibana. The supplied Compose file targets Elastic 9.5.4 and binds ports 9200 and 5601 to localhost.
- Zeek, Suricata and Filebeat configured on the Linux host and access to an interface that actually receives the authorized traffic.
- Elasticsearch and Kibana certificates, keystores and credentials provisioned for your deployment. They are not included.

The Compose file has explicit certificate and keystore bind mounts under `docker/`; it cannot start successfully on a clean machine until they are provisioned. The installer does **not** configure the Elastic stack or the sensors. See [sensor setup](docs/sensors.md), [deployment checklist](docs/deployment-checklist.md) and [PKI notes](pki/README.md).

## Install the application

Clone this repository and run from its root:

```bash
git clone https://github.com/RyoCAS44/SentinelFlow.git
cd SentinelFlow
mkdir -p "$HOME/.local/opt"
bash install.sh --prefix "$HOME/.local/opt/sentinelflow"
```

The prefix must not already exist. The script creates application files and an isolated Python environment. It does not install system packages, configure sensors, create credentials or certificates, start services, or import the dashboard. If it fails, it reports the location of any partial installation for inspection.

`ml/requirements.txt` lists direct dependencies without version pins. The optional `ml/requirements-kali-python314.txt` records versions tested on one Kali x86_64/Python 3.14 environment, without artifact hashes; compatibility elsewhere is unverified.

```bash
bash install.sh --prefix "$HOME/.local/opt/sentinelflow" \
  --requirements "$PWD/ml/requirements-kali-python314.txt"
```

Use only one installation command. To test the repository before installing:

```bash
python3 -m venv .venv
. .venv/bin/activate
python -m pip install -r ml/requirements.txt
python -m unittest discover -s tests -v
```

## Configure and run

After preparing Elasticsearch, Kibana and the sensors, create a local configuration. Replace the interface, network and CA path with values from your environment:

```bash
SF="$HOME/.local/opt/sentinelflow/bin/sentinelflow"
"$SF" interfaces
"$SF" --config "$HOME/sentinelflow.json" init-config \
  --network 192.168.1.0/24 --capture-interface eth0 \
  --elasticsearch-ca /path/to/root-ca.cert.pem
"$SF" --config "$HOME/sentinelflow.json" check-install
"$SF" --config "$HOME/sentinelflow.json" status
```

The interface field records the intended interface; the CLI does not configure capture. `status` reports known service and container states, and may need Docker access. It does not verify end-to-end ingestion. No automatic start/stop service is provided.

For a demonstration with actual collected events, use `baseline`, `prepare`, `train` and `detect` in that order. The baseline and detection commands require `SENTINELFLOW_ES_USERNAME` and `SENTINELFLOW_ES_PASSWORD`; use a dedicated account and keep credentials out of the repository. Run each command with `--help` for its required inputs:

```bash
"$SF" --config "$HOME/sentinelflow.json" baseline --help
"$SF" --config "$HOME/sentinelflow.json" prepare --help
"$SF" --config "$HOME/sentinelflow.json" train --help
"$SF" --config "$HOME/sentinelflow.json" detect --help
```

The development workflow and illustrative lab values are described in [baseline](docs/baseline.md) and [monthly detections](docs/monthly-detections.md). Replace all example addresses and timestamps with your own. A representative baseline and separate evaluation are still required.

## Dashboard

Import [sentinelflow-dashboard.ndjson](dashboards/sentinelflow-dashboard.ndjson) through Kibana **Stack Management → Saved Objects → Import**. The export was made on Kibana 9.5.4 and has not been tested on a clean installation. It includes the data view for `sentinelflow-alerts-20*`, the dashboard, visualizations and controls. Set the time range to the dates of your detections. See [dashboard instructions](dashboards/README.md).

## Security and status

Use least-privilege accounts and verify TLS with your own CA. Local telemetry, models, keys and credentials are excluded from this repository. Only capture traffic you are authorized to monitor.

This is a portfolio preview, not a fully automated production installer. Configuration of sensors, certificates, Elastic users and roles, service management, fresh-system verification, model evaluation and retention policy remain manual or pending.

## License

[MIT](LICENSE) © 2026 Julio Romero.
