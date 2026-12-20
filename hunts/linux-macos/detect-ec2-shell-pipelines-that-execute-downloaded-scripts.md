# Detect EC2 shell pipelines that execute downloaded scripts

| Field | Value |
|---|---|
| Hunt ID | `CTI-20261220-artex-02` |
| Category | Linux & macOS (`hunts/linux-macos/`) |
| Date added | 2026-12-20 |
| Source | [How to detect and defend against ARTEX AI agent activity in your AWS environment](https://aws.amazon.com/blogs/security/how-to-detect-and-defend-against-artex-ai-agent-activity-in-your-aws-environment/) (AWS Security Blog, 18 Dec 2026) · **CVE:** n/a |
| MITRE ATT&CK | T1105 Ingress Tool Transfer, T1059.004 Unix Shell, T1059.006 Python (analyst-mapped) |
| CVE | — |
| Type | behavioral |
| Platform / data source | Platform: Lin · Data sources: `#event_simpleName=ProcessRollup2` |
| Recommended window | 24h |
| Query cost | low · **Hit confidence:** medium |

## Description

The script download activity described by AWS may appear as a curl or wget command piped directly into a shell or Python interpreter on Linux EC2.

## Query

```cql
// =====================================================================
// HUNT-ID   : CTI-20261220-artex-02
// TITLE     : Detect EC2 shell pipelines that execute downloaded scripts
// HYPOTHESIS: The script download activity described by AWS may appear as a curl or wget command piped directly into a shell or Python interpreter on Linux EC2.
// ATT&CK    : T1105, T1059.004, T1059.006
// SOURCE    : https://aws.amazon.com/blogs/security/how-to-detect-and-defend-against-artex-ai-agent-activity-in-your-aws-environment/
// AUTHOR    : krlplm
// =====================================================================
// Scope to Linux EC2 process starts. Tool names are behavioral, not report IOCs.
#event_simpleName=ProcessRollup2 event_platform=Lin
// The launching shell retains the pipe syntax that separate child arguments usually omit.
| in(field=FileName, values=["sh","bash","dash","ash","zsh","ksh"], ignoreCase=true)
// Require a downloader token before the pipe and an interpreter immediately downstream.
| regex(regex="(^|[^A-Za-z0-9_])(curl|wget)[ ][^|]*[|][ ]*([^ |]*[^A-Za-z0-9| ])?(sh|bash|dash|ash|zsh|ksh|python[0-9.]*)([^A-Za-z0-9_]|$)", field=CommandLine, flags="i")
// Keep the newest 10,000 matches and format UTC for cross-log correlation.
// Resolve the latest tenant name without losing unmatched events, then show triage fields.
| tail(10000)
| EventTime := formattime("%Y-%m-%dT%H:%M:%S.%L", field=@timestamp, timezone="UTC")
| join(query={#data_source_name=cid_name | groupBy([cid], function=selectLast(name), limit=max)}, field=[cid], include=[name], mode=left)
| table([EventTime, name, cid, aid, #event_simpleName, ComputerName, UserName, DomainName, CommandLine, FileName, ImageFileName, ParentBaseFileName, SHA256HashData, MD5HashData, TargetProcessId, ParentProcessId], limit=10000)
```

## Tuning / false positives

- Compare first-boot installers and configuration management with the approved image build and parent process.

## Validation

- Review existing shell events for intact pipeline text. A standalone curl download should fail the interpreter condition.

## Triage / next pivots

- Trace the downloader child to its remote peer. Check interpreter descendants for credential access, SSH key changes or rclone transfers and correlate with GuardDuty Runtime Monitoring.

## Notes / limitations

- Interactive input, saved scripts executed later and inline Python without a pipe can escape this pattern. A pipeline alone cannot identify ARTEX.

---

Hunting lead, not a tuned detection. Validate in your Falcon tenant before alerting.
