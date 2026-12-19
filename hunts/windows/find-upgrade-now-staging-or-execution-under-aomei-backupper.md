# Find upgrade-now staging or execution under AOMEI Backupper

| Field | Value |
|---|---|
| Hunt ID | `CTI-20261020-malwarebytes-02` |
| Category | Windows (`hunts/windows/`) |
| Date added | 2026-10-20 |
| Report / topic | Malwarebytes — AOMEI Backupper update infrastructure compromise |
| Source | [AOMEI Backupper update servers hijacked to push malware: Check your PC](https://www.malwarebytes.com/blog/news/2026/10/aomei-backupper-update-servers-hijacked-to-push-malware-check-your-pc) (Malwarebytes, October 2026 (URL month; publication day unspecified)) · **CVE:** n/a |
| MITRE ATT&CK | T1195.002 Compromise Software Supply Chain; T1105 Ingress Tool Transfer (analyst-mapped) |
| CVE | — |
| Type | IOC-based |
| Platform / data source | Platform: Win · Data sources: `ProcessRollup2`, `NewExecutableWritten`, `PeFileWritten`, `ZipFileWritten`† |
| Recommended window | 7d initially; retained April–July history in chunks |
| Query cost | medium |
| Hit confidence | medium |

## Description

If the malicious update staged or ran its downloader, we expect upgrade-now.exe execution or upgrade-now.exe/zip writes beneath the installation tree.

## Query

```cql
// =====================================================================
// HUNT-ID   : CTI-20261020-malwarebytes-02
// TITLE     : Find upgrade-now staging or execution under AOMEI Backupper
// HYPOTHESIS: If the malicious update staged or ran its downloader, we expect upgrade-now.exe execution or upgrade-now.exe/zip writes beneath the installation tree.
// ATT&CK    : T1195.002 Compromise Software Supply Chain; T1105 Ingress Tool Transfer (analyst-mapped)
// SOURCE    : https://www.malwarebytes.com/blog/news/2026/10/aomei-backupper-update-servers-hijacked-to-push-malware-check-your-pc
// AUTHOR    : krlplm
// =====================================================================
// [1] Historical writes can survive in telemetry after the downloader self-deletes.
// VERIFY FIELD: ZipFileWritten† event and TargetFileName availability in Event Data Dictionary.
// TELEMETRY: archive and executable-write collection depends on sensor version/policy.
#event_simpleName=/^(ProcessRollup2|NewExecutableWritten|PeFileWritten|ZipFileWritten)$/ event_platform=Win
// [2] Keep the reported artifact names and normalize path/process keys across execution and writes.
| case {
    #event_simpleName=ProcessRollup2 FileName=/^upgrade-now\.exe$/i | artifactPath := ImageFileName | falconPID := TargetProcessId;
    #event_simpleName=/^(NewExecutableWritten|PeFileWritten|ZipFileWritten)$/ TargetFileName=/\\upgrade-now\.(exe|zip)$/i | artifactPath := TargetFileName | falconPID := ContextProcessId;
    *;
  }
// [3] Keep tagged artifacts; artifactPath and falconPID are derived aliases, not sensor fields.
| artifactPath=*
// [4] VERIFY: install-path regex† is an analyst approximation, NOT a reported exact path IOC.
// It permits version-specific descendants, including html/Tmphtml, without assuming a drive letter.
| artifactPath=/\\[^\\]*AOMEI[^\\]*Backupper[^\\]*\\.*upgrade-now\.(exe|zip)$/i
// [5] Keep execution context and observed hashes for signature/tree triage.
| table([@timestamp, aid, ComputerName, UserName, #event_simpleName, artifactPath, FileName, ParentBaseFileName, CommandLine, falconPID, TargetProcessId, ParentProcessId, ContextProcessId, SHA256HashData], limit=1000)
```

## Tuning / false positives

- Verify actual installation directory names and adapt stage [4]. Compare legitimate updater versions, deployment history, and signatures; do not exclude solely on filename.

## Validation

- Run tag/platform-only controls and `fieldset()` for each event. Test the path regex against actual device paths, version-specific html/Tmphtml locations, and unrelated directories. Verify archive event support before interpreting missing ZIP hits.

## Triage / next pivots

- For execution, pivot aid + TargetProcessId to parent and children; for writes, resolve aid + ContextProcessId to writer PR2.TargetProcessId. Inspect signatures, sibling artifacts, DNS/IP activity, task creation and logons ±1h. For AOMEI child-process behavior, identify a real parent PR2 under the verified install path, then find child.ParentProcessId = parent.TargetProcessId on the same aid; no parent binary name is assumed.

## Notes / limitations

- Unsigned status is prioritized in triage, not filtered through an unconfirmed signature field. SHA256HashData is an observed pivot, not a supplied IOC. The path approximation can miss custom install names; remove it in a separate filename-only sweep if needed. Self-deletion makes absence inconclusive.

---

Hunting lead, not a tuned detection. Validate in your Falcon tenant before alerting.
