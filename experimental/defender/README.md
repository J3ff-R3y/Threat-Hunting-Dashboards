# Microsoft Defender XDR — v1 experimental

This is **not a full web access dashboard**. Native Advanced Hunting endpoint tables record process, file and network events; they are not IIS/NGINX HTTP access logs. They do not reliably provide HTTP request paths, user-agent headers or response codes for each inbound request. Use Sentinel with collected web logs (or Elastic/Splunk) for path scoring and request-rate analysis. Connecting Sentinel to the Defender portal does not magically create that telemetry.

Open Microsoft Defender -> Hunting -> Advanced Hunting. Paste one queries/*.kql at a time; start with coverage-process.kql. Endpoint onboarding, relevant licenses, table availability, data retention and permissions are prerequisites. Queries use a one-hour time window; adapt only after checking coverage and performance.

- coverage-process: observed server-related process activity; no activity is not a missing-onboarding verdict.
- web-process-children: child processes of apparent web workers.
- web-process-file-activity: creation/change/rename of common server-side files by observed worker processes.
- web-process-network: top remote connections/events by server-related process. These are endpoint network events, **not HTTP request counts**.
- filename-signal: weak filename pattern translated from the Sysmon concept, subject to false positives.
- endpoint-tool-name-signal: tool-name pattern on the observed process filename only; not evidence of AI usage or attribution.
- network-ioc-disabled: local example with Enabled=false. Only replace after obtaining approved current intelligence; do not publish local entries.

Review rows in device timeline and correlate with collected application logs in the SIEM. None of these queries are installed as custom detections. Before enabling detections, validate results and required columns, performance, false positives and alert grouping. No isolation or remediation action is defined. DeviceName/RemoteIP and filenames in runtime output may be sensitive.

## References
- https://learn.microsoft.com/en-us/defender-xdr/advanced-hunting-deviceprocessevents-table
- https://learn.microsoft.com/en-us/defender-xdr/advanced-hunting-devicefileevents-table
- https://learn.microsoft.com/en-us/defender-xdr/advanced-hunting-devicenetworkevents-table
- https://learn.microsoft.com/en-us/defender-xdr/advanced-hunting-schema-tables
