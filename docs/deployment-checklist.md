# Deployment on a new network

Project author: Julio Romero.

SentinelFlow can be installed and checked before a representative baseline is
available. The current model is for development: its eight training windows do
not establish detection performance. Train and evaluate a new model on the
destination network before treating its detections as operational results.

## Before transfer

The development staging tool `python3 scripts/setup/stage_linux.py DESTINATION`
copies an explicit list of application files to a new directory outside the
source tree. It does not install dependencies, create certificates or users,
configure sensors or start services. It is not yet a complete installer.

`python3 scripts/setup/install_app.py --prefix DESTINATION` is an experimental
Linux-only application-file installer. It creates a new prefix containing the
application and `bin/sentinelflow`, and refuses to replace an existing prefix.
With `--requirements /path/to/requirements.txt`, it also creates an isolated
Python environment and installs the specified dependencies. It does not
configure sensors, create credentials or start services; use it for isolated
development tests only.
To prepare a Python environment separately after installing application files,
run `python3 PREFIX/app/scripts/setup/bootstrap_python.py --venv PREFIX/venv`.
The installed command uses that environment when present, including for the
pipeline's `python3` calls. Dependency versions are not yet locked and the
bootstrap requires access to a package source. If no environment is present,
the command uses the system Python.

- Transfer the repository, the exported Kibana dashboard and the configuration
  required to rebuild the deployment. Do not copy passwords, private keys,
  keystores, raw telemetry or Elasticsearch data as part of a public release.
- Provision separate credentials and certificates for the target installation.
  Preserve the certificates and keys securely where required for recovery.
- Record the tested operating system, Elastic version and exact Python package
  versions. The current `ml/requirements.txt` lists dependencies but is not a
  lock file.
- `ml/requirements-kali-python314.txt` records the versions from one Kali
  x86_64 / Python 3.14 environment where training, inference and 24 tests ran.
  It does not include artifact hashes and has not been validated on another
  distribution or Python version. To select it when creating a new environment,
  pass `--requirements /path/to/requirements-kali-python314.txt` to
  `bootstrap_python.py`.
- To record versions from the active Python environment, run
  `python3 scripts/setup/environment_report.py`. This records installed
  versions only; it is not a lock file, does not verify dependencies and does
  not establish compatibility across operating systems or Python versions.

## On the target computer

- Provision Elasticsearch and Kibana, their TLS certificates and keystores,
  service credentials and the monthly detections index template. The Compose
  file runs Elasticsearch and Kibana; it does not install Zeek, Suricata or
  Filebeat. Its bind mounts must be populated on the destination host.
- Set `SENTINELFLOW_ES_CA` to the destination Elasticsearch CA certificate path
  when using a private CA. The baseline and inference scripts pass this path to
  the extractor; inference also passes it to the detection indexer. Set
  `SENTINELFLOW_ES_URL` if Elasticsearch is not at `https://localhost:9200`.
  The certificate must be valid for the host name in that URL. Configure runtime
  credentials separately and do not commit them to the repository.
- Use a Linux host. Kali is the development environment; clean installations
  on Debian and Ubuntu still need validation. Sensor capture must be checked on
  the target interface, including when Linux itself runs in a virtual machine.
- Pass the destination network explicitly with `--network` to the baseline and
  inference pipeline scripts and when invoking `ml/src/features.py` directly.
  Addresses in examples are from the development lab and must be replaced for
  the destination.
- Install and configure Zeek, Suricata and Filebeat, select the capture interface
  and verify end-to-end ingestion. Monitoring other devices requires traffic to
  reach the sensor interface, for example through a configured mirror port or a
  network tap; ordinary switched or Wi-Fi traffic is not automatically visible.
  Capture only traffic the operator is authorized to monitor.
- To inspect recent event counts, run `python3 scripts/setup/check_telemetry.py
  --username USER --ca /path/to/root-ca.cert.pem`. It prompts for the password
  and verifies TLS. A zero count can indicate no matching traffic; counts alone
  do not prove complete capture. The command targets `filebeat-*` by default.
- Import the dashboard export and its referenced objects into a compatible
  Kibana instance. Verify the data view targets the monthly detection indices and
  the dashboard works with actual indexed records.
- Collect normal traffic across representative operating periods. Seven to
  fourteen days is a collection target, not a guarantee of data quality. The
  machine does not have to run continuously, but record capture gaps and ensure
  the observed hours and days represent the intended workload.
- Check sensor health, packet loss, clock synchronization, storage, retention
  and host coverage. Train on eligible windows and evaluate using separately
  labeled, authorized test activity; report false positives and true positives.

## Release gate

Validate installation on a clean target, run the test suite with the ML
dependencies, verify dashboard import, test repeated and concurrent indexing,
and document remaining limitations. A local development success does not replace
those checks or a measured detection evaluation on the destination network.
