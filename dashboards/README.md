# SentinelFlow dashboard

`sentinelflow-dashboard.ndjson` is an export from Kibana 9.5.4. It contains
the SentinelFlow dashboard, 11 Lens visualizations and its data view. The
dashboard also includes an embedded Discover table, a development-model note
and four controls. The data view targets `sentinelflow-alerts-20*` with
`@timestamp` as its time field; test indices are intentionally excluded.

To import it, open Kibana's **Stack Management → Saved Objects → Import**,
select the NDJSON file and follow the prompts. Review any conflicts before
choosing whether to overwrite existing saved objects. The target Kibana must
support imports from the export's version; importing into an older version is
not supported. This export has not yet been tested on a clean installation.

Before importing, optionally check the local export and its listed references:

```bash
python scripts/setup/check_dashboard.py
```

Run the command from the repository root; use `python3` if needed. This is an
offline structural check and does not replace an import and visual inspection.

The saved time range covers the historical development data from October 2026.
Change the time range to match your own detections. Importing the dashboard
does not install the Elasticsearch index template, ingest events or create
anomaly detections. The historical model is for development and must not be
treated as a validated production model.
