# Detect rundll32 invoking a remote .camp payload

| Field | Value |
|---|---|
| Hunt ID | `CTI-20270101-etherhiding-04` |
| Category | Windows (`hunts/windows/`) |
| Date added | 2027-01-01 |
| Source | [Smart Contracts, Smarter Malware: Unmasking On-Chain Command-and-Control Campaigns](https://unit42.paloaltonetworks.com/etherhiding-blockchain-c2-threat-hunting/) (Unit 42) · **CVE:** n/a |
| MITRE ATT&CK | T1218.011 Rundll32, T1204.004 Malicious Copy and Paste (analyst-mapped) |
| CVE | — |
| Type | behavioral |
| Platform / data source | Platform: Win · Data sources: `ProcessRollup2` |
| Recommended window | 7d |
| Query cost | low · **Hit confidence:** medium |

## Description

After a ClearFake Run-dialog lure, rundll32.exe may receive a remote path ending in .camp as its DLL argument.

## Query

```cql
// =====================================================================
// HUNT-ID   : CTI-20270101-etherhiding-04
// TITLE     : Detect rundll32 invoking a remote .camp payload
// HYPOTHESIS: After a ClearFake Run-dialog lure, rundll32.exe may receive a remote path ending in .camp as its DLL argument.
// ATT&CK    : T1218.011, T1204.004
// SOURCE    : https://unit42.paloaltonetworks.com/etherhiding-blockchain-c2-threat-hunting/
// AUTHOR : krlplm
// =====================================================================
// [1] Restrict argument inspection to the loader named by Unit 42.
#event_simpleName=ProcessRollup2 event_platform=Win
| FileName=/^rundll32[.]exe$/i
// [2] Look for a URL or a doubled network path separator and bound the disguised suffix.
| regex(regex="(https?://|\\\\\\\\[A-Za-z0-9_.-]+(?:@[A-Za-z0-9@.-]+)?\\\\)[^ ,]+[.]camp([^A-Za-z0-9_.-]|$)", field=CommandLine, flags="i")
// Keep the latest 10,000 hits and render UTC time for cross-log review.
// Preserve events without a tenant name and display the evidence and process identifiers.
| tail(10000)
| EventTime := formattime("%Y-%m-%dT%H:%M:%S.%L", field=@timestamp, timezone="UTC")
| join(query={#data_source_name=cid_name | groupBy([cid], function=selectLast(name), limit=max)}, field=[cid], include=[name], mode=left)
| table([EventTime, name, cid, aid, #event_simpleName, ComputerName, UserName, DomainName, CommandLine, FileName, ImageFileName, ParentBaseFileName, TargetProcessId, ParentProcessId, SHA256HashData], limit=10000)
```

## Tuning / false positives

- Check approved remote library loading and simulations. Review the actual argument before excluding any parent.

## Validation

- Remove [2] to verify loader command lines. Test remote .camp arguments with an export name and reject longer extensions.

## Triage / next pivots

- Check the parent and interactive logon, then pivot to ImageHash and DNS by TargetProcessId. Look for browser injection evidence in endpoint detections.

## Notes / limitations

- Remote syntax is inferred. A command line cannot prove clipboard use, successful loading or injection. In-memory retrieval may hide the path.

---

Hunting lead, not a tuned detection. Validate in your Falcon tenant before alerting.
