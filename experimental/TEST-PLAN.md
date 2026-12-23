# Runtime acceptance checklist (not yet executed)

Run only in an authorized test environment. No active scanning or exploit reproduction is required: ingest synthetic representative test events or use approved existing telemetry.

1. Confirm relevant stream/table exists, timestamp range, correct permissions, and source/field coverage. Check only intended web sources appear. No-source and missing-optional-data cases must be tested separately; missing mandatory tables/streams may need onboarding.
2. Test with only IIS, only NGINX (or an ASIM/custom adapter), and both. Confirm query results do not depend on Windows, WAF, firewall or CSV lookup being present. Confirm unknown fields are reported as missing or documented mapping errors, never interpreted as secure.
3. Compare candidate counts, field coverage, status distribution, and request time buckets with independent source counts for an identical short time range, accounting for deduplication and permission scope.
4. Ingest benign synthetic web records with ordinary user agents, a documentation-labelled tool user agent, repeated paths, and distinct paths. Confirm first does not match fingerprint; labelled event receives high strength, and 2xx is just a response label. Marker in path alone receives medium strength. Check that the same request is not counted twice within a strength distribution.
5. Check rate threshold boundaries with synthetic event sets: 49 vs 50 distinct 4xx paths; 19 vs 20 auth-like errors; 119 vs 120 requests with 60 distinct paths; 59 vs 60 requests with four distinct non-empty user agents. Test unknown clients/paths, empty user agents, legitimate automation, proxy aggregation and minute-boundary effects. Distinct estimates/caps may shift counts near thresholds; investigate before alert deployment.
6. Confirm a reserved example IOC returns no match by default, even if a test event contains it. For local enablement tests use only authorized dummy indicators, reset to disabled afterward.
7. For Kibana, POST each JSON to a disposable space and review all tables, charts and time picker. For Sentinel, paste both selected profiles separately into a new workbook, select the intended workspace and verify time context, panel execution, chart display and saving. For Defender run individual AH queries; confirm expected tables and fields.
8. Test optional queries individually against appropriate data. Compare endpoint evidence and SIEM events manually. Confirm no secrets, full URI query strings, raw command lines or tenant-specific configuration are shipped.
9. Record engine versions, loaded integrations, data schema, results/known gaps, and test date. Keep any environment details and logs private; only publish a sanitized test status.

Passing offline validation does **not** demonstrate engine compilation, UI rendering or detection quality.
