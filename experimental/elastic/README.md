# Elastic / Kibana — v1 experimental

## Quick Start

Requires ECS-normalized Elastic Agent/Beats web access logs with expected dataset names and fields. Default scope is `logs-*.access-*` AND exactly `iis.access`, `nginx.access`, or `apache.access` in event.dataset, intentionally excluding firewall, Windows, WAF and unrelated access logs. For older Filebeat or nonstandard index names, replace the FROM expression and event.dataset filter consistently. Do not select all indices by default.

1. In Discover, open ES|QL mode and paste `queries/web-server-threat-hunting/coverage.esql`. Run field_coverage equivalent `fields.esql` next. Verify field values against a few records. A missing matching data stream can produce an index-not-found error; narrow to an existing stream (e.g. logs-iis.access-*) or configure ingestion. An empty aggregate is not a detection.
2. Run the individual ES|QL queries for compatible Elasticsearch versions. They use a 1-hour lookback. The ES|QL `SET unmapped_fields = "nullify";` directive makes missing field mappings return null on supported versions; if not supported, remove it only after confirming required fields are actually mapped. Filtered aggregates and other functions also require version support. No claim of compatibility with every 8.x/9.x release.
3. For **Kibana 9.5+** or compatible current Serverless, use the JSON payload in dashboards/ with the documented Dashboards API. These are **not Saved Objects NDJSON**; do not use the normal Saved Objects import screen. Kibana 9.4's API was experimental and had breaking changes; for earlier versions use the manual ES|QL queries and add them to a dashboard via the UI.
4. Set API credentials locally with permissions to create dashboards, plus read access to relevant data. Send each payload separately (new dashboard, not overwrite). Example:

```sh
# Set KIBANA_URL and API_KEY securely in your local shell.
# KIBANA_URL is your Kibana base URL, optionally including /s/<space-id>.
curl --fail-with-body --request POST "${KIBANA_URL}/api/dashboards" \
  --header "Authorization: ApiKey ${API_KEY}" \
  --header "kbn-xsrf: true" \
  --header "Content-Type: application/json" \
  --data-binary @dashboards/web-server-threat-hunting.json
```

Repeat with ai-assisted-web-attack-hunting.json. Never paste credentials into shared files. The payloads use the dashboard time range parameters ?_tstart and ?_tend; they start at last hour. Individual queries use NOW() and need no runtime parameters. Inspect API response for error/warnings and validate each panel, not just HTTP success. Time charts use fixed five-minute buckets, max 10,000 points; shorten long selections.

## Required mappings

| Field | ECS meaning |
| --- | --- |
| @timestamp | request event time |
| event.dataset | recognized access family |
| source.ip | apparent parsed client IP |
| url.path | request path |
| url.original, url.query | original URI or path/query fallback |
| http.response.status_code | numeric or parseable HTTP status |
| user_agent.original | original user agent |
| host.name | reporting host (may be proxy rather than backend) |

Ensure compatible types in mappings; nullification does not resolve type conflicts. Where your pipeline uses client.ip, map or adapt source.ip after confirming semantics. Verify proxy header trust with the ingestion owner. A zero field coverage value means that feature cannot be trusted. When query normalization fails, run coverage first and inspect mapping (field caps) for the exact streams. For NGINX Plus use the ordinary access log stream when it maps to nginx.access or add your actual dataset and scope deliberately. The optional protocol inventory requires http.version; Plus API/version/patch status and WAF mapping remain local tasks.

Optional queries live in queries/optional/ and are not loaded by either dashboard. Windows integration streams and mapping names depend on installed integration; inspect winlog.provider_name, winlog.event_data.TargetFilename and event.code, adapt to your actual Windows application/Sysmon data streams. Elastic Defend needs enrolled endpoints and permission. For network IOC matching, use the provided query only after replacing the reserved IP and deliberately removing the false predicate; for production, implement an appropriately mapped lookup index and locally maintained IOC matching with expiry/provenance. No example is an indicator of harm.

## References

- https://www.elastic.co/docs/api/kibana/group/endpoint-dashboards
- https://www.elastic.co/docs/api/kibana/operation/operation-create-dashboard
- https://www.elastic.co/docs/reference/query-languages/esql/commands/stats-by
- https://www.elastic.co/docs/reference/query-languages/esql/esql-null-values
- https://www.elastic.co/docs/reference/ecs
