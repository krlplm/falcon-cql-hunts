# Find destructive VM power operations in ESXi shell logs

| Field | Value |
|---|---|
| Hunt ID | `CTI-20261114-securelist-esxi-05` |
| Category | Network & edge (`hunts/network-edge/`) |
| Date added | 2026-11-14 |
| Report / topic | Securelist — BlackNevas-related virtualization intrusion |
| Source | [Ransomware at the hypervisor layer: how attackers use ESXi and vCenter features for malicious purposes](https://securelist.com/esxi-ransomware/121959/) (publication date not stated) · **CVE:** n/a |
| MITRE ATT&CK | T1486 Data Encrypted for Impact; T1489 Service Stop (analyst-mapped) |
| CVE | — |
| Type | Behavioral |
| Platform / data source | Platform: ESXi (external logs) · Data sources: ESXi `shell.log` via remote syslog; parser mapping required |
| Recommended window | 7d |
| Query cost | low |
| Hit confidence | medium |

## Description

If an operator prepares ESXi VMs for destructive datastore operations using native utilities, we expect world-kill or VM power-off commands in retained shell logs.

## Query

```cql
// =====================================================================
// HUNT-ID   : CTI-20261114-securelist-esxi-05
// TITLE     : Find destructive VM power operations in ESXi shell logs
// HYPOTHESIS: If an operator prepares ESXi VMs for destructive datastore operations using native utilities, we expect world-kill or VM power-off commands in retained shell logs.
// ATT&CK    : T1486 Data Encrypted for Impact; T1489 Service Stop (analyst-mapped)
// SOURCE    : https://securelist.com/esxi-ransomware/121959/
// AUTHOR    : krlplm
// =====================================================================
// VERIFY FIELD: #type†="syslog" is a proposed tag; replace with the actual ESXi parser tag.
// TELEMETRY: native ESXi command logging, not ProcessRollup2 on ESXi.
#type="syslog"
// VERIFY FIELD: log.file.path†, process.command_line†, host.name† must be mapped by the parser.
// Restrict to the native shell command log before regex matching.
| log.file.path=/\/shell\.log$/i
// Generic native command patterns described by Securelist, not incident-specific IOCs.
| process.command_line=/(\besxcli\s+vm\s+process\s+kill\b|\bvim-cmd\s+vmsvc\/power\.off\b)/i
// VERIFY FIELD: aid† and ComputerName† require optional asset enrichment, never presence filters.
// Keep individual operations for rapid multi-VM timeline reconstruction.
| table([@timestamp, host.name, aid, ComputerName, log.file.path, process.command_line], limit=1000)
```

## Tuning / false positives

- Maintenance and recovery drills use these commands. Prioritize rapid operations across multiple VMs, unauthorized accounts and unapproved change windows.

## Validation

- Test syntax in Falcon over 1h. Remove the match/behavior stages, retain event/platform scope, and run `fieldset()` to confirm every referenced field and telemetry availability. Verify a known historical positive or an authorized lab reproduction, then review volume and truncation warnings. These checks have not been run here.

## Triage / next pivots

- Correlate native host timeline with auth.log client/source, SFTP staging, vCenter Host Profile/TSM-SSH changes, hostd.log VM tasks and backup disruption. Preserve shell.log, vpxa.log and vobd.log externally.

## Notes / limitations

- These are contextual command families from the article, not the established VM-stop method in this intrusion. ESXi normally has no Falcon sensor; map the parser and remotely retain shell.log. Incident-specific follow-up pivots: /tmp/esx64 staging, chmod +x, /selftest, then /p /vmfs/ /depth 5 /wipe /allsys /detach /-showvolumes. A VM-stop hit does not establish these later actions.

---

Hunting lead, not a tuned detection. Validate in your Falcon tenant before alerting.
