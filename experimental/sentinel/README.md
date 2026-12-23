# Microsoft Sentinel — v1 experimental

Two use cases, two alternative workbook profiles each (four JSON files). Pick **one profile per use case**, not both unless comparing the data.

- **IIS Quick Start**: W3CIISLog in the selected Log Analytics workspace. Works only if that table is present and populated; no separate Windows/network table required.
- **ASIM Web Session**: _Im_WebSession unifying parser with EventType == "WebServerSession". For normalized Apache, IIS and NGINX/custom sources where a matching parser is installed and classifies events as WebServerSession. Other web proxy/WAF types are deliberately not included. Do not assume NGINX is normalized without checking the parser; include proxy sessions only after assessing duplicates and event semantics.
- **Custom access profile**: manual KQL queries under queries/custom/. WebAccess_CL is an example of a locally provisioned normalized custom table, NOT a pre-existing standard table. Create/map it via your DCR or replace the projection with your own schema; no scripts install a collector or create tables.

## Import workbook

1. Open the appropriate Sentinel workspace / Azure Monitor Workbooks, with workbook and query permissions.
2. In Logs, run the matching coverage and field_coverage KQL files for the profile. Check for actual telemetry and complete fields. If the table/parser is missing, choose another profile or install/configure the source first.
3. Create a new workbook, Edit -> Advanced Editor (code button), paste the entire corresponding workbooks/*.json, Apply, then select the correct Log Analytics workspace as data source if not inherited from the current Sentinel context. Save under a local name. JSON is the workbook advanced editor format, not a deployable ARM template. Templates deliberately contain no resource IDs.
4. The workbook time selector starts at 1h. Queries use workbook time context; standalone queries use ago(1h). Run each panel, compare totals and time picker changes, and adapt as required. If a visualization or context fails in the UI, the standalone query is available in queries/[profile]/[dashboard]/. KQL query validity and actual UI rendering are unverified.

## Mapping

| Normalized | IIS | ASIM |
| --- | --- | --- |
| TimeGenerated | TimeGenerated | TimeGenerated |
| Dataset | constant iis.access | EventVendor/EventProduct |
| Server | Computer | DstHostname if available |
| Client | cIP | SrcIpAddr |
| Path | csUriStem | Url before ? |
| Uri | csUriStem + csUriQuery | Url |
| UA | csUserAgent | HttpUserAgent if available |
| Status | scStatus | EventResultDetails (HTTP status alias) |

ASIM Url may be absolute; if necessary normalize to a path with your local parser before using path cardinality. IIS cIP and ASIM SrcIpAddr may represent proxies, not individual end clients. Custom WebAccess_CL must contain TimeGenerated (datetime), Dataset, Server, Client, Path, Uri, UserAgent (string), and Status (numeric or parseable string). Only insert one event per request; if a WAF, proxy and server all log it, deduplicate or separate vantage points before interpreting thresholds. Never indiscriminately union all tables.

Optional queries independently use Event (Windows Application), WindowsEvent (Sysmon), Syslog (NGINX), W3CIISLog (HTTP version), CommonSecurityLog (CEF/firewall IOC). Missing tables are not part of core workbook dispatch. NGINX Syslog needs a configured collector and exact process name; NGINX access log support is via ASIM/custom profile, not automatic Syslog access parsing. Check EventData normalization, EventID and Provider before use. IOC matching uses a KQL datatable with reserved disabled example. For a production list, configure a local Sentinel watchlist and KQL join after mapping and reviewing the actual source/direction. No scheduled detection, incident creation or response is deployed.

## References
- https://learn.microsoft.com/en-us/azure/azure-monitor/reference/tables/w3ciislog
- https://learn.microsoft.com/en-us/azure/sentinel/normalization-schema-web
- https://learn.microsoft.com/en-us/azure/sentinel/normalization-about-parsers
- https://learn.microsoft.com/en-us/azure/azure-monitor/visualize/workbooks-overview
- https://github.com/Azure/Azure-Sentinel/tree/master/Workbooks
