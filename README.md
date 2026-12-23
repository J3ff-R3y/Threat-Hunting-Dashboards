# Splunk Threat Hunting Dashboards — v1

Two reusable defensive hunting views for **Splunk Dashboard Studio** (Enterprise, Cloud Platform, and Enterprise Security). The default JSON definitions are intended for a **Quick Start**: generic sourcetype patterns, `index=*`, a 60-minute initial time range, and no required macros, CIM acceleration, or CSV lookups. ES itself is not a dependency. These are not certified Splunk apps or production alert rules.

| Dashboard | Purpose |
| --- | --- |
| [`dashboards/web-server-threat-hunting.json`](dashboards/web-server-threat-hunting.json) | IIS/.NET request indicators, response-code chronology, clients and hosts, optional WAF/network analysis, independent IIS child processes and optional request-to-process correlation, NGINX protocol/error/version inventory, and IIS field coverage. |
| [`dashboards/ai-assisted-web-attack-hunting.json`](dashboards/ai-assisted-web-attack-hunting.json) | ARTEX-like and other tool fingerprints, high-rate behavior, client drilldown, optional network IOC matching, Sysmon file-name heuristics, and telemetry coverage. |

## Platform status (v1)

**Splunk is the tested reference implementation.** Both dashboards have been smoke-tested in a real Splunk environment by the maintainer; results and field mappings still require local verification. This is not a certification or a production readiness guarantee.

The additional platforms are **experimental and untested on their native engines**. Only offline structural checks have been performed. Query compilation, dashboard/workbook rendering, field mappings and detection effectiveness have not been verified in Elastic, Sentinel or Defender.

| Platform | Location | Validation status |
| --- | --- | --- |
| Splunk Dashboard Studio | [dashboards/](dashboards/) | Maintainer smoke-tested in Splunk |
| Elastic / Kibana | [experimental/elastic/](experimental/elastic/) | Experimental — not runtime-tested |
| Microsoft Sentinel | [experimental/sentinel/](experimental/sentinel/) | Experimental — not runtime-tested |
| Microsoft Defender XDR | [experimental/defender/](experimental/defender/) | Experimental — not runtime-tested (endpoint hunting queries, not a full HTTP access dashboard) |

See the [multi-platform overview](experimental/README.md) and [runtime acceptance checklist](experimental/TEST-PLAN.md). Community testing and sanitized feedback are welcome. Never publish environment-specific data or populated IOC/asset lists. All experimental examples are disabled by default where applicable.

The original Splunk Quick Start and file paths below remain unchanged.

## Quick Start

1. In a suitable Splunk app, create a **Dashboard Studio** dashboard with an absolute layout (not a Classic Dashboard).
2. Open the dashboard source editor, replace the definition with the contents of either JSON file, and save. Repeat for the other file.
3. Check **Quick Start — web access sources** (AI) or **Quick Start — web server sources** (IIS/NGINX) near the top. The table lists only candidate web index/sourcetype combinations used by the main web searches, grouped by log family. Optional network, WAF and Windows/Sysmon sources are not included in this inventory. Check the web-log availability indicator and the field-coverage table before interpreting empty detection panels.
4. Confirm the search account can access relevant indexes. Select a short time range and check job performance, field names, and representative events. Broaden the time range only once performance is understood.
5. Tune the search scopes, parsing, thresholds and approved-scanner exclusions for your own environment.

For basic compatibility, search configuration uses literal values rather than hidden default tokens or token filter modifiers (`|s`). Dashboard interaction uses ordinary input tokens for the time range, origin and optional process-correlation window. The AI IP drilldown uses a standard token set by clicking a row; only parsed IP strings or the safe `unknown` label are emitted. No free-text SPL token interpolation is required. The initial drilldown uses an inactive reserved example address. A drilldown requires the selected IP to occur in the raw event. No external lookup files are required for Quick Start. Optional IOC and web-asset egress panels explicitly display **NOT CONFIGURED** until enabled.

## Candidate log sources

Search predicates such as `index=* sourcetype=*iis*` search non-internal indexes accessible to the current account. A broad wildcard can match unrelated sourcetypes; names are only heuristics, not universal standards. Use **source discovery** to find exact names. For better performance in production, narrow each raw-event search to the actual index and sourcetype(s).

| Data family | Quick Start candidate scope |
| --- | --- |
| IIS | `index=* sourcetype=*iis*` |
| AI web access | IIS, `sourcetype=*nginx*access*`, `sourcetype=access_combined*`, `sourcetype=apache:access*` |
| NGINX | `*nginx*access*`, `*nginx*error*`, `*nginx*api*` (separate searches) |
| WAF | `*akamai*` or `*waf*`; adapts Akamai-style JSON plus common aliases, not every vendor parser |
| Network (optional) | `fgt_traffic*`, `*fortigate*`, `*pan*traffic*`, `*firewall*` |
| Windows | Common `*wineventlog*`, `*aspnet*`, Application and Security source names; Sysmon source or sourcetype pattern |

Use the source editor to adjust the initial search predicate. For example, change the relevant IIS data-source predicate from `index=* sourcetype=*iis*` to `index="YOUR_WEB_INDEX" sourcetype="YOUR_IIS_SOURCETYPE"`. Change the related coverage and correlation predicates consistently. Where different log families reside in different indexes, use separate scopes for each. Keep the discovery, availability and field-coverage predicates aligned with the actual web search scopes. The web server dashboard reports IIS availability independently of the NGINX inventory. For optional integrations, discover their own relevant source types separately. Source names alone do not guarantee schema compatibility, and fields may need manual extraction.

The global time range starts at 60 minutes; field-coverage panels sample the last 15 minutes; NGINX protocol and Plus API inventory use the last four hours; the Sysmon file-name heuristic uses the last 24 hours. Heavy request-to-process correlation has its own selector and is Off by default (a minimal one-second job may still dispatch). The origin filter starts at All; it affects IIS/ASP.NET panels and the AI behavior section, not all optional sources.

## Optional local configuration helper

The JSON dashboards work without Python. If desired, generate a separate, local copy from this repository with Python 3 (standard library only). For example:

```sh
python tools/configure_dashboard.py web --web-index web --nginx-index web --windows-index windows --output web-local.json
python tools/configure_dashboard.py ai --web-index web --windows-index windows --output ai-local.json
```

This changes index scopes for the corresponding searches, web source discovery and the core availability check, while preserving generic sourcetype predicates. Use `--network-index` and `--waf-index` to narrow those sources. The AI dashboard uses one web index/pattern for all configured web access log families. Existing output files are never overwritten. Review the generated SPL, change local sourcetype/field names where required, and import the generated JSON instead of the default version. **Do not commit local configurations.**

## Discover optional telemetry separately

Optional network/WAF/Sysmon log volumes can overwhelm the core source inventory and are intentionally excluded. For example, identify candidate Sysmon sources in Search & Reporting with:

```spl
| tstats count WHERE index=* (source="*Sysmon/Operational" OR sourcetype=*sysmon*) BY index sourcetype
```

This only identifies candidate source metadata; check the required event IDs and extracted fields before relying on an optional panel. Use a short time range and a specific index where possible.

## Enable optional network panels

Quick Start does not run IOC or asset-inventory searches, so importing without local lookups does not trigger missing-lookup errors. To enable them:

1. Install the appropriate CSV files in Splunk (Settings → Lookups → Lookup table files), retaining the exact filenames. Grant the dashboard's users permission to use them; check lookup sharing and app context. For a CSV-filename `lookup` no lookup definition is necessary.
2. Replace disabled examples with **locally maintained** verified indicators or assets. Leave `enabled=0` for examples. Keep indicator provenance and expiry in your private workflow.
3. Generate an enabled dashboard, for example:

```sh
python tools/configure_dashboard.py web --enable network_ioc --enable web_asset_egress --network-index firewall --output web-with-network.json
python tools/configure_dashboard.py ai --enable network_ioc --network-index firewall --output ai-with-network.json
```

Alternatively, in the source editor replace the matching `dataSources` and `visualizations` entries using the feature objects in [`optional-searches.json`](optional-searches.json). This replaces both the placeholder searches and their visualization settings. Each optional feature has its own object keyed by dashboard filename and feature name. The egress feature is available only in the web dashboard. Test field aliases and firewall action semantics locally before enabling either feature. If the optional CSV files are missing, enabled searches can error; if no rows are enabled, there will be no matches regardless of live activity.

### Lookup formats

`lookups/public_dashboard_iocs.csv`: `indicator` (exact IP or lowercase hostname without trailing dot), `feed` (non-sensitive source label; one row per indicator), `enabled` (`1` to activate, `0` to disable). Matches the structured source address, destination address, or exact normalized destination hostname; no wildcard domains, CIDR matching or arbitrary text matching. Events are counted once and match side is shown, not inferred inbound/outbound direction.

`lookups/public_dashboard_web_assets.csv`: `ip` (source IP as observed by the network sensor, considering NAT and address normalization), `enabled`. Egress candidates are grouped by destination IP and port, with network action values shown when available. They are network events, not necessarily unique sessions or permitted/successful transfers.

The example CSV rows use reserved documentation values and are disabled. The repository has no active campaign IOC feed or organization-owned asset data. Never publish populated local lookups.

## Field mappings and tuning

- **Web access:** status (`sc_status`, `status`, `http_status`), path (`cs_uri_stem`, `uri_path`, `uri`), query string (`cs_uri_query`), client (`c_ip`, `src_ip`, `clientip`, `remote_addr`) and user agent (`cs_User_Agent`, `http_user_agent`, `user_agent`). Common combined log parsing is used as fallback for NGINX/Apache-style logs; check actual log formatting and preserve encoded paths for signature matching.
- **Trusted proxies:** `trust_xff=0` uses the direct peer. Change to `trust_xff=1` in the relevant normalizing searches only behind a trusted proxy that overwrites/sanitizes X-Forwarded-For, after verifying the authoritative hop. A client string that is not a valid, safely formatted IPv4/IPv6 address is labeled `unknown`; it does not contribute to behavioral client-rate aggregation.
- **Approved scanners:** the default `match(coalesce(client,""),"(?!)")` exclusion pattern matches nothing. Edit it with a carefully anchored local pattern if necessary; also document local exclusions privately. Do not copy real ranges into a public fork. Tune egress exclusions in the enabled egress search using the same principle.
- **IIS scoring:** minimum `score>=3` in `ds_base`. Indicator combinations and marker weights are heuristic, not validated exploit signatures. The aggregate retains weighted `event_count` values rather than passing all matching raw events to chain searches. Detailed rows are representative hourly groups, not individual requests.
- **AI behavior:** default per-client per-minute criteria in `ds_gd`: at least 50 distinct HTTP 4xx paths; 20 authentication-like errors; 120 parsed requests and 60 distinct paths; or 60 requests and 4 distinct user agents. Modify these conditions after checking clean baselines. 401/403/429 on auth-like paths are not necessarily failed logins. A high-rate client might be a legitimate automated workload or a shared proxy.
- **Windows:** Sysmon Event 1/11, Security 4688 and Application 1309. Verify `EventCode` or `EventID`, `Image`, `ParentImage`, `TargetFilename` and equivalent fields for the event format. The IIS child-process panel is independent of request telemetry; the optional correlation checks for a preceding candidate web request on the same host within 60 seconds. Use identical normalized hosts across logs; a temporal match does not establish cause. Command-line contents are not displayed.
- **WAF:** Akamai-style `attackData.*` and `httpMessage.*`, or common field aliases. Adapt JSON paths, action and target semantics to each vendor. An unknown action is not an allowed request.
- **Network:** source and destination IP (`src`, `src_ip`, `srcip`, `source_ip`; `dest`, `dest_ip`, `dstip`, `destination_ip`), destination port, sent-byte counter, firewall action and destination domain fields. Validate byte-counter semantics, DNS fields, address family, and event action before use.
- **NGINX Plus API:** `nginx.build`, `nginx.version`, `nginx.load_timestamp`; access/error telemetry does not establish version or patch status.

Private/local is heuristically classified using common private, loopback, link-local and IPv6 unique-local ranges. External/other does not guarantee public Internet traffic: consider CGNAT, VPNs and your own routing. Apparent source IP and geolocation do not establish attribution.

## Detection boundaries and performance

- A matching indexed source (`DATA FOUND` or `IIS DATA FOUND`) is separate from parsed field coverage and from a detector reporting `NO MATCHES`. No data, missing fields, retention, access permissions and false negatives all affect coverage.
- HTTP 200/2xx, HTTP errors, tool names, unusual file names and process co-occurrence do not demonstrate successful exploitation, compromise or AI involvement. Chronology such as an earlier 404 and later 200 is a clue only. Review endpoint, application, network and asset evidence together.
- Tool fingerprint counts count each matching request once even when several labels match; the trend groups by maximum strength. Unknown addresses are not counted as distinct clients. High-rate behavior aggregates in one-minute buckets; shared addresses and timing boundaries affect detection.
- Web source discovery uses `tstats` on indexed metadata and lists only candidate core web log families, not optional integration sources. Raw searches with leading wildcards across all accessible indexes can still be expensive. Start short, use exact sourcetypes/indexes in production, monitor search jobs, and consider accelerated CIM data models, summary indexes or scheduled searches after testing at scale. Transforming the IIS base search reduces the risk of incomplete non-transforming post-process results, but high-cardinality aggregates and chain searches can still exceed resource limits.
- There is no bundled active threat-intelligence feed, current CVE list or fixed vulnerability-version range. Validate signatures, current affected/fixed versions and campaign associations against trusted published research/vendor advisories. The Defender queries are manual examples; update CVE placeholders from verified advisories.
- Request paths, host names, user agents, file names and IP addresses may be sensitive during live use. Do not publicly share populated screenshots, exports or local configuration without separate review.
- Both definitions are intended as defensive hunting views, not production alert rules. Establish local baselines and tune thresholds before relying on them for triage.

## Validation and compatibility

The repository is kept at **v1**. The Quick Start revision removes advanced token filters to improve compatibility with older Dashboard Studio token parsers. JSON structure, defined token references, optional-search dependencies, and layout bounds can be checked statically; the revised SPL and visual rendering require testing on the target Splunk version. Run `python tools/validate_dashboards.py` to check the default and optional-enabled definitions locally. The code includes no live telemetry, credentials, or organization-specific configuration. The dashboards do not claim universal vendor or version support.

## Splunk documentation

- [Wildcard searches](https://help.splunk.com/en/splunk-enterprise/search/search-manual/10.4/search-primer/wildcards)
- [`tstats`](https://help.splunk.com/en/splunk-enterprise/spl-search-reference/10.4/search-commands/tstats)
- [Chain searches](https://help.splunk.com/en/splunk-enterprise/create-dashboards-and-reports/dashboard-studio/9.4/use-data-sources/chain-searches-together-with-a-base-search-and-chain-searches)
- [Setting tokens on a visualization click (Dashboard Studio 9.3)](https://help.splunk.com/en/splunk-enterprise/create-dashboards-and-reports/dashboard-studio/9.3/add-dashboard-interactions/setting-tokens-on-a-visualization-click)

Before contributing, scan files for secrets, internal addresses, index names, local allowlists, employee/organization names, telemetry samples and proprietary intelligence. Select an appropriate license separately if you are authorized to distribute this work. No license is assumed or assigned by this repository.
