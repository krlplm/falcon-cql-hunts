# Find ARTEX names in Linux process launches

| Field | Value |
|---|---|
| Hunt ID | `CTI-20261220-artex-01` |
| Category | Linux & macOS (`hunts/linux-macos/`) |
| Date added | 2026-12-20 |
| Source | [How to detect and defend against ARTEX AI agent activity in your AWS environment](https://aws.amazon.com/blogs/security/how-to-detect-and-defend-against-artex-ai-agent-activity-in-your-aws-environment/) (AWS Security Blog, 18 Dec 2026) · **CVE:** n/a |
| MITRE ATT&CK | T1059.009 Cloud API, T1078.004 Cloud Accounts (analyst-mapped) |
| CVE | — |
| Type | IOC-based |
| Platform / data source | Platform: Lin · Data sources: `#event_simpleName=ProcessRollup2` |
| Recommended window | 7d |
| Query cost | medium · **Hit confidence:** medium |

## Description

ARTEX tooling running locally on EC2 may expose artex or artx in an executable name, role session argument or resource name.

## Query

```cql
// =====================================================================
// HUNT-ID   : CTI-20261220-artex-01
// TITLE     : Find ARTEX names in Linux process launches
// HYPOTHESIS: ARTEX tooling running locally on EC2 may expose artex or artx in an executable name, role session argument or resource name.
// ATT&CK    : T1059.009, T1078.004
// SOURCE    : https://aws.amazon.com/blogs/security/how-to-detect-and-defend-against-artex-ai-agent-activity-in-your-aws-environment/
// AUTHOR    : krlplm
// =====================================================================
// Inspect sensor-managed EC2 workloads for local process evidence.
#event_simpleName=ProcessRollup2 event_platform=Lin
// Match bounded names and the numeric or hyphenated prefixes reported by AWS.
// A user agent is visible here only if passed literally on the command line.
| (FileName=/^arte?x([-0-9.].*)?$/i OR CommandLine=/(^|[^A-Za-z0-9_])arte?x([^A-Za-z_]|$)/i)
// Keep the newest 10,000 matches and format UTC for cross-log correlation.
// Resolve the latest tenant name without losing unmatched events, then show triage fields.
| tail(10000)
| EventTime := formattime("%Y-%m-%dT%H:%M:%S.%L", field=@timestamp, timezone="UTC")
| join(query={#data_source_name=cid_name | groupBy([cid], function=selectLast(name), limit=max)}, field=[cid], include=[name], mode=left)
| table([EventTime, name, cid, aid, #event_simpleName, ComputerName, UserName, DomainName, CommandLine, FileName, ImageFileName, ParentBaseFileName, SHA256HashData, MD5HashData, TargetProcessId, ParentProcessId], limit=10000)
```

## Tuning / false positives

- Check internal project names, test automation and commands searching for the indicators themselves.

## Validation

- Check captured CLI arguments on an EC2 host. Compare name matching against the reported artx864-durable-admin and artex-i8831-verify examples.

## Triage / next pivots

- Compare the launch identity and time with CloudTrail AssumeRole sessions, resource creation and GuardDuty findings. Check application logs for artex/1.0 or ARTEX-worker/1.0.

## Notes / limitations

- Process telemetry carries no HTTP headers. Remote API calls may leave no process on the instance. AWS provides network indicators in a separate post.

---

Hunting lead, not a tuned detection. Validate in your Falcon tenant before alerting.
