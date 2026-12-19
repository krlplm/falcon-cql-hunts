# Find renamed service hosts loading adjacent DLLs

| Field | Value |
|---|---|
| Hunt ID | `CTI-20261030-vapor-panda-02` |
| Category | Windows (`hunts/windows/`) |
| Date added | 2026-10-30 |
| Report / topic | CrowdStrike — VAPOR PANDA Uses AI-Driven ARTEX to Scale a Global Espionage Campaign |
| Source | [VAPOR PANDA Uses AI-Driven ARTEX to Scale a Global Espionage Campaign](https://www.crowdstrike.com/en-us/blog/vapor-panda-uses-artex-to-scale-global-campaign/) (CrowdStrike, 2026-10-29) · **CVE:** n/a |
| MITRE ATT&CK | T1574.002 DLL Side-Loading (analyst-mapped using guide template; source labels T1574.001); T1036.005 Masquerading (source-stated) |
| CVE | — |
| Type | Behavioral |
| Platform / data source | Platform: Win · Data sources: `ImageHash`, `ProcessRollup2` |
| Recommended window | 24h–7d |
| Query cost | medium (joins: high at fleet scale) |
| Hit confidence | medium |

## Description

If the renamed GameHook loader executes, we expect non-system svchost.exe loading an adjacent DLL.

## Query

```cql
// =====================================================================
// HUNT-ID   : CTI-20261030-vapor-panda-02
// TITLE     : Find renamed service hosts loading adjacent DLLs
// HYPOTHESIS: If the renamed GameHook loader executes, we expect non-system svchost.exe loading an adjacent DLL.
// ATT&CK    : T1574.002 DLL Side-Loading (analyst-mapped using guide template; source labels T1574.001); T1036.005 Masquerading (source-stated)
// SOURCE    : https://www.crowdstrike.com/en-us/blog/vapor-panda-uses-artex-to-scale-global-campaign/
// AUTHOR    : krlplm
// =====================================================================
// Use module loading as execution evidence.
#event_simpleName=ImageHash event_platform=Win
// Capture the module directory for adjacency testing.
| ImageFileName=/^(?<moduleDir>.*\\)[^\\]+\.dll$/i
// Attribute to a non-system service-host image using Falcon IDs.
| join(query={#event_simpleName=ProcessRollup2 event_platform=Win FileName=/^svchost\.exe$/i
    // Exclude legitimate Windows service-host locations.
    | ImageFileName!=/\\Windows\\(System32|SysWOW64)\\svchost\.exe$/i
    // Extract the loader directory.
    | ImageFileName=/^(?<loaderDir>.*\\)svchost\.exe$/i
    // Normalize for case-insensitive field comparison.
    | loaderDir := lower(loaderDir)
    // Preserve both image paths.
    | rename(field=ImageFileName, as=loaderImage)}, field=[aid, ContextProcessId], key=[aid, TargetProcessId], include=[ComputerName, UserName, CommandLine, loaderDir, loaderImage], mode=inner)
// Normalize the module side as well.
| moduleDir := lower(moduleDir)
// Require same-directory DLL loading.
| test(moduleDir == loaderDir)
// Present the loading pair.
| table([@timestamp, aid, ComputerName, UserName, ContextProcessId, loaderImage, ImageFileName, CommandLine, SHA256HashData], limit=1000)
```

## Tuning / false positives

- Confirm file provenance, approved deployments and security tests. Names and shared infrastructure can collide with benign activity. Apply exclusions only after validating the process path, signer and parent; narrow the host group and time range before expanding.

## Validation

- Not executed in Falcon. Check syntax over 1h. Remove detection filters/joins, keep each event/platform scope, and run `fieldset()` to verify collection and fields. Confirm a known positive on an authorized lab host; zero rows alone do not establish absence.

## Triage / next pivots

- Build the process tree on aid + TargetProcessId; link ContextProcessId to PR2 TargetProcessId. Inspect parent/children, process DNS/network and file writes, plus host logons ±1h. Preserve raw matching events and inspect the actual artifact.

## Notes / limitations

- No report hash or malicious DLL name is required. Pivot for graphics-hook-filter64.dll and graphics-hook_config.bin. Legitimate renamed helpers can match. Adjacency does not prove malicious loading or AI use; missing PR2/module records and join caps cause misses.

---

Hunting lead, not a tuned detection. Validate in your Falcon tenant before alerting.
