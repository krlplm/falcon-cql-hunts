# Detect AI-themed loaders loading DLLs from writable directories

| Field | Value |
|---|---|
| Hunt ID | `CTI-20261028-yoba-02` |
| Category | Windows (`hunts/windows/`) |
| Date added | 2026-10-28 |
| Report / topic | Check Point — Yoba signed-binary abuse |
| Source | [Tricks from the Past deployed via signed ChatGPT and Claude binaries](https://research.checkpoint.com/2026/tricks-from-the-past-deployed-via-signed-chatgpt-and-claude-binaries/) (Check Point Research, 2026-10-27) · **CVE:** n/a |
| MITRE ATT&CK | T1574.002 DLL Side-Loading (analyst-mapped) |
| CVE | — |
| Type | Behavioral |
| Platform / data source | Platform: Win · Data sources: `ProcessRollup2`, `ImageHash`; module telemetry required |
| Recommended window | 7d; start with 24h |
| Query cost | medium |
| Hit confidence | low |

## Description

If a Yoba-style AI package sideloads a DLL, we expect a relevant DLL load from a writable directory linked to an AI-themed or Setup process.

## Query

```cql
// =====================================================================
// HUNT-ID   : CTI-20261028-yoba-02
// TITLE     : Detect AI-themed loaders loading DLLs from writable directories
// HYPOTHESIS: If a Yoba-style AI package sideloads a DLL, we expect a relevant DLL load from a writable directory linked to an AI-themed or Setup process.
// ATT&CK    : T1574.002 DLL Side-Loading
// SOURCE    : https://research.checkpoint.com/2026/tricks-from-the-past-deployed-via-signed-chatgpt-and-claude-binaries/
// AUTHOR    : krlplm
// =====================================================================
// Build a small loader table; names are behavioral candidates, not report IOCs.
defineTable(name="ai_loaders", start=7d,
    query={
      #event_simpleName=ProcessRollup2 event_platform=Win
      // Setup.exe is the initial host described for both vendor packages.
      | FileName=/^(setup|chatgpt|claude|cursor)\.exe$/i
      // Preserve loader identity separately from the loaded module path.
      | loaderPath := ImageFileName
      | loaderName := FileName
    }, include=[aid, TargetProcessId, ComputerName, UserName, loaderPath, loaderName, CommandLine])
// TELEMETRY: ImageHash module coverage depends on sensor/policy.
| #event_simpleName=ImageHash event_platform=Win
// Focus on article-mentioned DLLs loaded below writable staging directories.
| ImageFileName=/\\(Downloads|AppData|Temp)\\(.*\\)?(winmm|vk_swiftshader|mswsock)\.dll$/i
// Join each load to its actual loader on aid plus Falcon process ID.
| match(table="ai_loaders", field=[aid, ContextProcessId], column=[aid, TargetProcessId], include=[ComputerName, UserName, loaderPath, loaderName, CommandLine], strict=true)
// Keep both module and loader evidence for signature and adjacency review.
| table([@timestamp, aid, ComputerName, UserName, ContextProcessId, loaderName, loaderPath, CommandLine, ImageFileName, SHA256HashData], limit=1000)
```

## Tuning / false positives

- Normal Electron applications load vk_swiftshader.dll in AppData. Prioritize unexpected adjacent winmm.dll and untrusted packages. Allowlist reviewed loader path plus DLL hash combinations.

## Validation

- Not run in Falcon. Paste into Advanced Event Search over 1h to check syntax. Remove detection filters, retaining event/platform scope, and use `fieldset()` to verify telemetry and fields. For correlations, confirm both process and context event coverage; inspect a known benign pair. Review volume before widening the window.

## Triage / next pivots

- Resolve the host by `aid`. Pivot process trees using `TargetProcessId` / `ParentProcessId`; link `ContextProcessId` to PR2 `TargetProcessId` on the same aid. Inspect DNS/network, file writes, and host logons ±1h. Check the full parent image path before attribution.

## Notes / limitations

- This detects candidates, not a verified signer or proven malicious module. Verify signatures and loader/DLL adjacency out of band. ChatGPT/Claude basename alternatives are analyst-derived behavioral selectors; Setup.exe is the actual report host. Renamed loaders and later WMPDMC.exe under ProgramData are missed. Multi-key ad-hoc match support varies; use the guide’s composite aid/process-ID fallback if needed. Match the main time picker to the seven-day table window.

---

Hunting lead, not a tuned detection. Validate in your Falcon tenant before alerting.
