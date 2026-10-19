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

The deployment documentation describes how to generate local certificates
before starting the stack.
