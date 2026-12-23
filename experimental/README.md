# Multi-platform Threat Hunting — v1 (experimental)

Defensive translations of the **sanitized Splunk v1** Web Server Threat Hunting and AI-Assisted Web Attack Hunting dashboards:
https://github.com/J3ff-R3y/Splunk-Threat-Hunting-Dashboards

**UNTESTED ON PRODUCT ENGINES.** This is a separate preview, not a production release; only local structural checks were run. No organization-specific configuration, production logs, live IOCs, API keys, tenant or workspace IDs are included. No alert deployment, response automation or external lookups are enabled. The source Splunk dashboards are unchanged.

## Pick a platform

| Platform | Quick Start | Optional data |
| --- | --- | --- |
| [Elastic](elastic/README.md) | Two Kibana 9.5+ Dashboard API JSON payloads; ES\|QL queries for manual use | NGINX protocol/error logs, Windows application/.NET, Elastic Defend process/network, Sysmon |
| [Microsoft Sentinel](sentinel/README.md) | Two IIS workbooks and two alternative ASIM Web Session workbooks; reusable KQL | Custom normalized HTTP source, Windows/.NET, Sysmon, NGINX Syslog, CEF firewall IOC |
| [Microsoft Defender XDR](defender/README.md) | Endpoint Advanced Hunting KQL query pack | Device process, file and network telemetry; optional local IOC |

Choose a short time range; validate event coverage, fields and representative records before interpreting any detections. No telemetry / no heuristic matches is **not** evidence of absence of compromise. A 2xx response does not imply exploit success. User agents, URL labels and filenames can be spoofed; they do not prove use of AI or a named tool. Reverse proxies, NAT, monitoring, authorized scanners and legitimate automation affect client counts; apparent source IPs are not necessarily end-user IPs. No untrusted X-Forwarded-For parsing is added.

## Coverage and intentional differences

| Original detection family | Elastic | Sentinel | Defender XDR |
| --- | --- | --- | --- |
| Candidate web telemetry, field coverage, request counts & trends | Core | Core | Endpoint inventory only |
| IIS/NGINX/Apache suspicious URI signals, HTTP status, repeated errors | Core where ECS fields available | IIS or ASIM/custom access | No |
| Tool fingerprint strength and associated 2xx counts | Core | Core | Process-name signals only |
| Minute-based rate and distinct-path/agent behavior | Core | Core | No HTTP access log |
| NGINX HTTP-version & error inventory | Optional | IIS HTTP version; NGINX errors optional | No |
| Windows/.NET application errors | Optional | Optional | No raw application log |
| Web-server child process, Sysmon filename signals | Optional | Optional | Endpoint analogues |
| Network IOC matching | Optional, disabled | Optional, disabled | Optional, disabled |
| WAF-specific logic, NGINX Plus API/patch inventory, full 404→2xx chronology, asset egress matching and request-to-process correlation | Not ported | Not ported | Not ported |

These are **functional adaptations, not exact one-to-one translations**. Suspicious URI scoring and named-tool markers are simplified across platforms; weak tool signals appear in the strength distribution only. Grouped counts and distinct cardinality may differ; Elastic COUNT_DISTINCT and Kusto dcount are estimates. Kusto conditional sets are capped at 10,000 per client minute and 100,000 per strength; use tuning for high volumes. Missing user agents are not counted as distinct agents. All rate buckets are per apparent client across selected web servers, using 1-minute buckets. Default thresholds are copied as starting points: 50 distinct 4xx paths, 20 auth-like errors, 120 requests with 60 paths, or 60 requests with 4 user agents. Scope and tune before use.

No automatic client drilldown or origin selector: use manual filters and inspect raw source events under local access controls. Query strings are evaluated inside the request heuristics but not returned in the summary panels; paths and device/client identifiers can still contain sensitive information. Never publish local results.

## Lookups and privacy

CSV examples in lookups/ are inert documentation, not imported by the dashboards. All rows have enabled=0 and use reserved documentation values only. Native IOC examples also contain a disabled reserved address. Replace with locally validated, current intelligence and authorized asset inventory, with an explicit enable step; never upload populated production examples to a public repository. No vendor-specific WAF or network product is required by the core views.

## Validation

Run `python3 tools/validate_package.py` from this folder. This checks JSON layout and embedded-query consistency, reserved sample data, bounds and basic structural invariants, not actual query compilation, workbook rendering or detection effectiveness. Use [TEST-PLAN.md](TEST-PLAN.md) before publishing as tested or using in production.
