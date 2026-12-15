# Monthly detection indices

New detections are written to `sentinelflow-alerts-YYYY.MM`, using the UTC
month of the window start. The `create` action and a deterministic identifier
make repeated writes of the same host, window and model version conflict in the
same monthly index. The model version is its metadata `created_at` timestamp;
retain this value with the model artifacts and do not reuse it for another model.
Timestamps must contain a timezone. The identifier and index month use UTC.

## Installation

Install `config/elasticsearch/sentinelflow-alerts-template.json` as an index
template before the first write. Use an account authorized to manage templates;
the ingestion account also needs `create_doc` and, when automatic creation is
enabled, permission to create the monthly indices. Configure automatic index
creation deliberately for the deployment.

The dashboard data view should use `sentinelflow-alerts-20*` for monthly indices
in years 2000–2099; this excludes indices named `sentinelflow-alerts-test-*`.
The previous
`sentinelflow-detections` data stream remains a separate source. Do not combine
both sources blindly if they contain copies of the same detections.

## Operations

No retention policy is configured by this template. Define and test retention
for the deployment before relying on it in production. Deleting an index removes
its deduplication history: a replay can create its detections again if the index
is recreated. Establish a late-event and replay policy for expired periods.

The indexer reports Elasticsearch `409` create conflicts as duplicates. Other
bulk failures are errors; an incomplete bulk response is rejected. Test the
complete deployment with repeated and concurrent writes, including a UTC month
boundary, before switching a dashboard to the new data view. Model outputs from
different versions are distinct detections, so dashboard counts can include both
when a window has been scored by multiple versions.
