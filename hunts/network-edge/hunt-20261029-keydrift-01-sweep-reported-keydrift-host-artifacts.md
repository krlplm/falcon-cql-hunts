# Sweep reported KeyDrift host artifacts

| Field | Value |
|---|---|
| Hunt ID | `CTI-20261029-keydrift-01` |
| Category | Network & edge (`hunts/network-edge/`) |
| Date added | 2026-10-29 |
| Report / topic | Cisco Talos — KeyDrift / UAT-11473 |
| Source | [Cisco Talos — Inside KeyDrift: Analyzing historical UAT-11473 activity on Cisco SD-WAN](https://blog.talosintelligence.com/uat-11473-keydrift/) (2026-10-28) · **CVE:** CVE-2026-20127 |
| MITRE ATT&CK | T1037 Boot or Logon Initialization Scripts; T1543 Create or Modify System Process; T1036.004 Masquerade Task or Service (source mappings; artifact leads, not proof of installation). |
| CVE | CVE-2026-20127 |
| Type | IOC-based |
| Platform / data source | Platform: Lin · Data sources: `#event_simpleName=ProcessRollup2`, `NewExecutableWritten`, `NewScriptWritten`, `PeFileWritten`, `FileCreateInfo`† |
| Recommended window | 30d, then retained controller history |
| Query cost | medium |
| Hit confidence | medium |

## Description

If KeyDrift is staged or executed on monitored Linux hosts, reported basenames or service/staging paths may appear in file or process telemetry.

## Query

```cql
// =====================================================================
// HUNT-ID   : CTI-20261029-keydrift-01
// TITLE     : Sweep reported KeyDrift host artifacts
// HYPOTHESIS: If KeyDrift is staged or executed on monitored Linux hosts, reported basenames or service/staging paths may appear in file or process telemetry.
// ATT&CK    : T1037 Boot or Logon Initialization Scripts; T1543 Create or Modify System Process; T1036.004 Masquerade Task or Service (source mappings; artifact leads, not proof of installation).
// SOURCE    : https://blog.talosintelligence.com/uat-11473-keydrift/
// AUTHOR    : krlplm
// =====================================================================
// VERIFY FIELD: FileCreateInfo† and its TargetFileName/ContextProcessId schema in Event Data Dictionary.
// TELEMETRY: Optional generic creation event covers files missed by typed writes; verify Linux policy support.
#event_simpleName=/^(ProcessRollup2|NewExecutableWritten|NewScriptWritten|PeFileWritten|FileCreateInfo)$/ event_platform=Lin
// Normalize the appropriate path so writes are not mistaken for execution.
| case {
    #event_simpleName=ProcessRollup2 | artifactPath := ImageFileName;
    * | artifactPath := TargetFileName;
  }
// Only report basenames, exact staging paths and the two reported service subtrees.
| case {
    artifactPath=/(^|\/)(libdssl\.so|libcommon\.so|rsshd|conf_sshd|aaamgrd)$/i | artifact := "reported basename";
    artifactPath=/\/(tmp\/system-vdaemon|var\/tmp\/vdaemon\.(bin|conf))$/i | artifact := "reported staging path";
    artifactPath=/\/etc\/sv\/(sshd|aaamgr)\/.+$/i | artifact := "reported service subtree";
    #event_simpleName=ProcessRollup2 FileName=/^(libdssl\.so|libcommon\.so|rsshd|conf_sshd|aaamgrd)$/i | artifact := "reported process basename";
    *;
  }
// Keep matched report artifacts only; unmatched events pass through untagged above.
| artifact=*
// Preserve execution and writer IDs separately for correct process pivots.
| table([@timestamp, aid, ComputerName, UserName, #event_simpleName, artifact, artifactPath, FileName, CommandLine, TargetProcessId, ParentProcessId, ContextProcessId], limit=1000)
```

## Tuning / false positives

- Legitimate service maintenance can touch these service paths; libcommon.so is potentially generic. Lab samples, backups and forensic copies also match. Confirm provenance before exclusions; scope hosts by aid.

## Validation

- Offline review only; Falcon execution pending. Retain event/platform scope over 1h, inspect fieldset() separately for each event, and confirm FileCreateInfo† support. Remove that alternative if unsupported and document the generic-file gap. Validate with harmless lab artifact writes, without executing malware.

## Triage / next pivots

- Resolve executions by aid + TargetProcessId, writes by aid + ContextProcessId to PR2 TargetProcessId. Review launcher contents, parent processes, hashes, DNS/network and logons ±1h; preserve appliance evidence through TAC.

## Notes / limitations

- Typed writes are not a full filesystem audit, especially for .conf/.bin and service scripts. Interpreter-only command-line mentions are outside this image/path sweep. T1190 is initial-access context, not direct exploit coverage; no injection, packing, hooking, sniffing or encryption is inferred from names alone.

---

Hunting lead, not a tuned detection. Validate in your Falcon tenant before alerting.
