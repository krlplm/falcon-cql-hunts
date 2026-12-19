# Find fodhelper registry hijacking

| Field | Value |
|---|---|
| Hunt ID | `CTI-20261030-nik-c2-02` |
| Category | Windows (`hunts/windows/`) |
| Date added | 2026-10-30 |
| Report / topic | Cisco Talos — NIK C2: The new AI-enabled command-and-control framework |
| Source | [NIK C2: The new AI-enabled command-and-control framework](https://blog.talosintelligence.com/nik-c2-new-ai-enabled-framework/) (Cisco Talos, 2026-10-29) · **CVE:** n/a |
| MITRE ATT&CK | T1548.002 Bypass User Account Control (analyst-mapped) |
| CVE | — |
| Type | Behavioral |
| Platform / data source | Platform: Win · Data sources: `RegGenericValueUpdate`, `AsepValueUpdate` |
| Recommended window | 24h–7d |
| Query cost | medium (joins: high at fleet scale) |
| Hit confidence | medium |

## Description

If NIK C2 prepares its UAC bypass, we expect payload-bearing ms-settings open-command registry changes.

## Query

```cql
// =====================================================================
// HUNT-ID   : CTI-20261030-nik-c2-02
// TITLE     : Find fodhelper registry hijacking
// HYPOTHESIS: If NIK C2 prepares its UAC bypass, we expect payload-bearing ms-settings open-command registry changes.
// ATT&CK    : T1548.002 Bypass User Account Control (analyst-mapped)
// SOURCE    : https://blog.talosintelligence.com/nik-c2-new-ai-enabled-framework/
// AUTHOR    : krlplm
// =====================================================================
// Registry preparation may remain visible after rapid cleanup.
#event_simpleName=/^(RegGenericValueUpdate|AsepValueUpdate)$/ event_platform=Win
// Match the source-described location regardless of HKCU SID representation.
| RegObjectName=/\\Software\\Classes\\ms-settings\\Shell\\Open\\command$/i
// Keep payload-bearing modifications.
| RegStringValue=*
// Preserve the writer and payload for execution pivots.
| table([@timestamp, aid, ComputerName, ContextProcessId, RegObjectName, RegValueName, RegStringValue], limit=1000)
```

## Tuning / false positives

- Confirm file provenance, approved deployments and security tests. Names and shared infrastructure can collide with benign activity. Apply exclusions only after validating the process path, signer and parent; narrow the host group and time range before expanding.

## Validation

- Not executed in Falcon. Check syntax over 1h. Remove detection filters/joins, keep each event/platform scope, and run `fieldset()` to verify collection and fields. Confirm a known positive on an authorized lab host; zero rows alone do not establish absence.

## Triage / next pivots

- Build the process tree on aid + TargetProcessId; link ContextProcessId to PR2 TargetProcessId. Inspect parent/children, process DNS/network and file writes, plus host logons ±1h. Preserve raw matching events and inspect the actual artifact.

## Notes / limitations

- Preparation evidence only: pivot to PR2 fodhelper.exe on the same aid within two seconds and inspect children. Source-described mshta screen locking and PowerShell System.Management.Automation.dll/AmsiInitFailed patching are further process-tree pivots; module presence cannot prove memory patching. Application registration/security tests may match; registry visibility is policy-dependent.

---

Hunting lead, not a tuned detection. Validate in your Falcon tenant before alerting.
