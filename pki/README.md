# SentinelFlow PKI

SentinelFlow uses a private Public Key Infrastructure (PKI) to secure
communications between the Elastic Stack components.

The reference deployment uses the following hierarchy:

Ryo Root CA
└── Ryo Intermediate CA
    ├── Elasticsearch certificate
    └── Kibana certificate

Private keys, issued certificates, keystores and production PKI material
are intentionally excluded from this repository.

Certificate generation and Elastic keystore provisioning are not automated in
this preview. Operators must provision certificates and credentials appropriate
for their deployment before starting the stack; the Compose bind mounts list
the required local files. A complete clean-install PKI procedure is still pending.
