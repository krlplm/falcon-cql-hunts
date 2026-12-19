# Find staged script runtimes after Quick Assist starts

| Field | Value |
|---|---|
| Hunt ID | `CTI-20261031-adcs-02` |
| Category | Windows (`hunts/windows/`) |
| Date added | 2026-10-31 |
| Report / topic | Microsoft — Help desk impersonation and AD CS abuse |
| Source | [From help desk impersonation to AD CS abuse: Investigating ESC1 and ESC8 intrusion paths](https://www.microsoft.com/en-us/security/blog/2026/10/30/help-desk-impersonation-ad-cs-abuse-investigating-esc1-esc8-intrusion-paths/) (Microsoft Threat Intelligence, 2026-10-30) · **CVE:** n/a |
| MITRE ATT&CK | T1219 Remote Access Software; T1059.007 JavaScript/JScript; T1036 Masquerading |
| CVE | — |
| Type | Behavioral |
| Platform / data source | Platform: Win · Data sources: ProcessRollup2 |
| Recommended window | 24h initially; widen to 7d after tuning |
| Query cost | high |
| Hit confidence | medium |

## Description

If support impersonation leads to runtime staging, a KB-staged executable running a script should follow Quick Assist startup on the same sensor within one hour.

## Query

```cql
// =====================================================================
// HUNT-ID   : CTI-20261031-adcs-02
// TITLE     : Find staged script runtimes after Quick Assist starts
// HYPOTHESIS: If support impersonation leads to runtime staging, a KB-staged executable running a script should follow Quick Assist startup on the same sensor within one hour.
// ATT&CK    : T1219 Remote Access Software; T1059.007 JavaScript/JScript; T1036 Masquerading
// SOURCE    : https://www.microsoft.com/en-us/security/blog/2026/10/30/help-desk-impersonation-ad-cs-abuse-investigating-esc1-esc8-intrusion-paths/
// AUTHOR    : krlplm
// =====================================================================
// Include renamed executables rather than relying on a Bun basename.
#event_simpleName=ProcessRollup2 event_platform=Win
// Constrain execution to the source staging pattern.
| ImageFileName=/\\AppData\\Roaming\\KB[0-9]+\\.*\.exe$/i
// Require a script operand consistent with Bun, Java or Python variants.
| CommandLine=/\.(js|mjs|cjs|java|py)(["\s]|$)/i
// Preserve runtime startup time for explicit ordering.
| runtimeTime := @timestamp
// Use support-process startup as a session proxy, not a proven session.
| join(query={
    #event_simpleName=ProcessRollup2 event_platform=Win
    // Tool name is behavioral, not an IOC.
    | FileName=/^quickassist\.exe$/i
    // Preserve support-start evidence separately.
    | assistTime := @timestamp
    | assistPID := TargetProcessId
  }, field=aid, key=aid, include=[assistTime, assistPID], mode=inner)
// Enforce an analyst-selected one-hour follow-on window.
| deltaMs := runtimeTime - assistTime
| test(deltaMs >= 0)
| test(deltaMs <= 3600000)
// Expose runtime identity for file analysis and session confirmation.
| table([@timestamp, aid, ComputerName, UserName, FileName, ImageFileName, CommandLine, TargetProcessId, ParentProcessId, assistPID, assistTime, deltaMs], limit=1000)
```

## Tuning / false positives

- Approved support sessions and developer runtimes may match. Validate the operator and archive provenance; narrow the hour window before excluding a specific aid.

## Validation

- Not run against Falcon. Parse over 1h in the console; remove detection filters to confirm scoped events exist, then use `fieldset()` to verify required fields. Confirm a known positive and inspect result/truncation warnings before widening.

## Triage / next pivots

- Pivot on aid plus Falcon process IDs: child ParentProcessId to parent TargetProcessId; event ContextProcessId to PR2 TargetProcessId. Review DNS/network, file writes and logons ±1h. For tasks, resolve the action to PR2 on the same aid. Confirm source-specific evidence in the notes below.

## Notes / limitations

- Quick Assist process startup does not establish remote control or user approval. Already-running Quick Assist and other RMM are missed. Any staged executable is a runtime candidate, including renamed Bun; confirm its metadata through file analysis. No unconfirmed original-filename field is assumed. Join caps apply.

---

Hunting lead, not a tuned detection. Validate in your Falcon tenant before alerting.
