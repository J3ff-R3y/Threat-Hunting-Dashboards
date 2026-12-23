# Splunk Dashboard Studio — Web Threat Hunting

Two defensive hunting dashboards intended for Splunk Enterprise / Splunk Cloud Platform Dashboard Studio, including use from Splunk Enterprise Security (ES). ES-specific data models, macros, correlation searches and notable events are **not** required. The supplied SPL works with mapped raw events; this is not a CIM-only implementation or a certified Splunk app.

| Dashboard | Purpose |
| --- | --- |
| `dashboards/web-server-threat-hunting.json` | IIS/.NET suspicious request patterns, response codes, client activity, network IOC matching, optional egress/WAF/process telemetry, ASP.NET errors and NGINX protocol/error/version inventory. |
| `dashboards/ai-assisted-web-attack-hunting.json` | ARTEX-like and other tool fingerprints, high-rate errors, client drilldown, optional network IOC matching, Sysmon file-name heuristics and web log coverage. |

## Installation

1. In an appropriate Splunk app, open Dashboards and create a **Dashboard Studio** dashboard with an absolute layout.
2. Open the dashboard's source editor, replace the definition with the contents of one JSON file, and save. Repeat for the other file.
3. Edit each dashboard's `defaults.tokens.default` configuration to match your local indexes and sourcetypes. The example names are not assumed to exist. The searches deliberately do not use `index=*`.
4. Install the two CSV files from `lookups/` as lookup table files in the same Splunk app (Settings → Lookups → Lookup table files), ensure that the dashboard users have permission to read them, and retain the exact filenames. No lookup definition is necessary for the CSV-filename form of the `lookup` command. The sample entries are disabled and use reserved documentation values; replace or supplement them locally with verified information. Do not commit populated local lookups back into a public repository.
5. Run representative searches against a short time range, verify field mappings and event counts, and check that all panels and the IP drilldown work on your Splunk version before enabling broader use.

No live Splunk instance is included. The JSON, layout references, token references and lookup dependencies were checked statically; the SPL, visual rendering and compatibility across Splunk versions must be tested on your instance.

## Configuration

In the JSON source editor, defaults use the Dashboard Studio token structure, for example:

```json
"tokens": {
  "default": {
    "web_index": { "value": "web" },
    "iis_sourcetype": { "value": "iis" },
    "trust_xff": { "value": "0" }
  }
}
```

This is an excerpt of `defaults`, not a replacement for the full object. Keep the existing data-source time defaults. Change token values only as an administrator or authorized dashboard editor. Index and sourcetype tokens accept a single value; if you need multiple indexes or different log families, adapt the appropriate search predicates.

### Shared mappings

| Token | Example default | Notes |
| --- | --- | --- |
| `web_index` | `web` | Index containing IIS and, for the AI dashboard, NGINX access events. |
| `iis_sourcetype` | `iis` | IIS W3C-style events. |
| `nginx_access_sourcetype`, `nginx_plus_access_sourcetype` | `nginx:access`, `nginx:plus:access` | NGINX / NGINX Plus access logs. |
| `network_index` | `network` | Index containing firewall/network events. |
| `network_sourcetype` | `fgt_traffic` | Example FortiGate-compatible mapping; change to the sourcetype you ingest. |
| `windows_index` | `windows` | Windows application, security and Sysmon events. |
| `sysmon_source` | `*Sysmon/Operational` | Source pattern for Sysmon events. |
| `scanner_regex` | `(?!)` | Regex matching locally approved scanner client addresses; matches nothing by default. Use anchored patterns and document exclusions internally. |
| `trust_xff` | `0` | Direct peer by default. Set to `1` only if every relevant source is behind a trusted proxy that overwrites/sanitizes X-Forwarded-For and you have verified which address in the chain is authoritative. The example selects the first entry. Otherwise leave off and adapt the parser to your architecture. |

### IIS/.NET and NGINX dashboard

| Token | Example default | Notes |
| --- | --- | --- |
| `nginx_index` | `web` | NGINX inventory and error events. |
| `nginx_error_sourcetype`, `nginx_plus_error_sourcetype` | `nginx:error`, `nginx:plus:error` | NGINX error logs. |
| `nginx_api_sourcetype` | `nginx:plus:api` | NGINX Plus API inventory data. |
| `waf_index`, `waf_sourcetype` | `waf`, `akamaisiem` | Optional WAF example using Akamai SIEM JSON and common aliases. Other WAF products may need different extractions. |
| `application_sourcetype` | `WinEventLog` | ASP.NET application errors; adapt to XML/other formats as needed. |
| `security_source` | `*WinEventLog:Security` | Windows Security 4688 process creation events. |
| `minimum_score` | `3` | Minimum sum of request indicator weights. Tune using clean and synthetic test traffic. |
| `egress_exclusion_regex` | `(?!)` | Optional local destination IP exclusion; matches nothing by default. |

The origin selection applies to IIS request panels and ASP.NET error results. WAF, network, NGINX and process correlation examine their own configured sources and are not origin-filtered. NGINX protocol and Plus API inventories use the last four hours; remaining panels use the global range except the process correlation, which has its own selector. The default process window is one second and its results are suppressed when Off (a minimal search may still dispatch). Process correlation requires identical normalized host values across IIS and Windows logs and matches evidence within the same minute, not a causal or ordered sequence.

### AI-assisted web attack dashboard

| Token | Example default | Notes |
| --- | --- | --- |
| `scan_paths_per_minute` | `50` | Distinct paths returning HTTP 4xx per apparent client per minute. |
| `auth_errors_per_minute` | `20` | HTTP 401/403/429 on authentication-like paths per apparent client per minute. |

The origin filter affects the behavioral section only. Tool fingerprints use the selected time range across origins. Sysmon file creation evidence uses the last 24 hours; telemetry coverage uses the last 15 minutes. A drilldown or typed IP updates the request details table. The default drilldown value is a reserved example address, not a real observation.

## Expected telemetry and field normalization

The examples normalize common field aliases using `coalesce`; they are not universal field extractors. Confirm the following, and adapt source-specific searches when necessary:

* **Web access:** HTTP status (`sc_status`, `status`, `http_status`), path (`cs_uri_stem`, `uri_path`, `uri`), query string (`cs_uri_query`), client (`c_ip`, `src_ip`, `clientip`, `remote_addr`) and user agent (`cs_User_Agent`, `http_user_agent`, `user_agent`). A common NGINX combined-log regex provides a fallback; verify it against the actual log format. IIS extraction must preserve encoded request text for signature matching.
* **Network:** source and destination IP (`src`, `src_ip`, `srcip`, `source_ip`; `dest`, `dest_ip`, `dstip`, `destination_ip`), destination port, sent-byte counter, firewall action and optionally destination domain (`dest_host`, `dest_hostname`, `destination_hostname`, `query`). Adapt aliases and validate byte-counter semantics, DNS fields, address family, and event action. A firewall log event is not necessarily a permitted connection, unique session, or successful transfer.
* **Windows:** Sysmon 1 and 11 / Security 4688 / Application 1309. Verify `EventCode` or `EventID`, `Image`, `ParentImage`, `TargetFilename` and equivalent fields for your event format. Text-based ASP.NET extractions may require localization-specific changes.
* **WAF:** Akamai-style `attackData.*` and `httpMessage.*`, or common field aliases. Adapt JSON paths, action and target semantics to your WAF.
* **NGINX Plus API:** `nginx.build`, `nginx.version`, `nginx.load_timestamp`; access/error telemetry does not establish version or patch status.

Private/local origin is a heuristic based on common RFC 1918, loopback, link-local and IPv6 unique-local ranges. External/other is not guaranteed to be public Internet traffic; add routing context and handle CGNAT, VPNs and other special ranges as required. Missing/invalid addresses are labeled unknown. Do not treat geolocation or apparent source IP as attribution.

## Local IOC and asset lookups

`public_dashboard_iocs.csv`:

- `indicator`: exact source/destination IP or normalized lowercase destination hostname (without trailing dot).
- `feed`: human-readable, non-sensitive source label. Use a single row per indicator; retain provenance/expiry in your internal intelligence workflow.
- `enabled`: `1` activates an indicator; `0` disables it.

The lookup matches structured source IP, destination IP and destination hostname exactly, not arbitrary raw text, URLs, wildcard domains or CIDR networks. Each matched event is counted once; the matched field(s) are shown. Maintain the lookup yourself and remove expired indicators. Do not use a populated public fork as an authoritative feed. If the lookup is absent, dependent panels can error; if disabled/empty, they have no IOC matches regardless of live activity.

`public_dashboard_web_assets.csv`:

- `ip`: exact source IP as seen by the network sensor (consider NAT and IPv6 normalization).
- `enabled`: `1` activates the asset; `0` disables it.

This is required only for the egress panel. The sample is disabled. Populate locally to examine external/other destination candidates for web servers; rare does not necessarily mean malicious. The panel groups network events rather than assuming unique sessions or successful connections.

## Detection boundaries and maintenance

- The original campaign-style patterns are retained as **heuristics**. No public threat intelligence feed, current CVE list, advisory date, or patch-version ranges are bundled. Confirm tool signatures, campaign associations and current affected/fixed versions against trusted published research and vendor advisories before using them operationally.
- HTTP 200/2xx, HTTP errors, tool names, unusual file names and process co-occurrence do not demonstrate successful exploitation, compromise or AI involvement. Review endpoint, application, network and asset evidence together. A neutral zero/no-signals state is not assurance of safety.
- The AI dashboard counts each fingerprint-matching request once even when several labels match; the trend uses maximum per-event strength. Counts by client are based on apparent addresses, which can be shared or change over time.
- Large raw-event base searches and chained searches can be expensive or subject to Splunk result limits. Begin with a short window; monitor the search jobs and move to appropriate accelerated data models, summary indexes or scheduled searches after testing at scale. There is deliberately no broad all-index search. Some fixed-window panels still search when the global range changes.
- Request detail panels show paths rather than query strings, and process correlation does not display full command lines. Paths, host names, user agents, file names and IP addresses may nevertheless be sensitive at runtime. Never publish populated screenshots, exports or local lookup data without separate review.
- These are dashboard hunting views, not production alert rules. Establish local baselines and tune thresholds before relying on them for triage.

## References for Dashboard Studio configuration

- [Tokens and token filters](https://help.splunk.com/en/splunk-cloud-platform/create-dashboards-and-reports/dashboard-studio/10.9/make-dashboards-dynamic-and-interactive/tokens)
- [Defaults for tokens](https://help.splunk.com/en/splunk-enterprise/create-dashboards-and-reports/dashboard-studio/10.0/define-default-properties/set-defaults/defaults-for-tokens)
- [Chain searches](https://help.splunk.com/en/splunk-enterprise/create-dashboards-and-reports/dashboard-studio/10.2/use-data-sources/chain-searches-together-with-a-base-search-and-chain-searches)
- [Search data sources](https://help.splunk.com/en/splunk-enterprise/create-dashboards-and-reports/dashboard-studio/10.6/use-data-sources/create-search-based-visualizations-with-ds.search)

## Contributing and publishing

Before committing, scan the final files for secrets, internal addresses, index names, local allowlists, employee/organization names, telemetry samples and proprietary intelligence. Select an appropriate license separately if you are authorized to distribute this work. No license is assumed or assigned by this package.
