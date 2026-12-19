# Find the TCLBanker loader DLL

| Field | Value |
|---|---|
| Hunt ID | `CTI-20261202-tclbanker-01` |
| Category | Windows (`hunts/windows/`) |
| Date added | 2026-12-02 |
| Report / topic | Flashpoint — TCLBanker |
| Source | [TCLBanker: Inside a Sophisticated Banking Trojan Targeting Brazilian Financial Institutions](https://flashpoint.io/blog/tclbanker-inside-a-sophisticated-banking-trojan/) (Flashpoint) · **CVE:** n/a |
| MITRE ATT&CK | T1574.001 DLL (side-loading; formerly T1574.002) (analyst-mapped) |
| CVE | — |
| Type | IOC-based |
| Platform / data source | Platform: Win · Data sources: `ImageHash`, `NewExecutableWritten`, `PeFileWritten` |
| Recommended window | 30d |
| Query cost | medium |
| Hit confidence | medium |

## Description

If TCLBanker's loader was side-loaded through the bundled Logitech LogiAI installer, we expect an ImageHash load or PE write of screen_retriever_plugin.dll, ideally loaded by a process outside a genuine Logitech install path.

## Query

```cql
// =====================================================================
// HUNT-ID   : CTI-20261202-tclbanker-01
// TITLE     : Find the TCLBanker loader DLL
// HYPOTHESIS: If TCLBanker's loader was side-loaded through the bundled Logitech LogiAI installer, we expect an ImageHash load or PE write of screen_retriever_plugin.dll, ideally loaded by a process outside a genuine Logitech install path.
// ATT&CK    : T1574.001 DLL (side-loading; formerly T1574.002)
// SOURCE    : https://flashpoint.io/blog/tclbanker-inside-a-sophisticated-banking-trojan/
// AUTHOR    : krlplm
// =====================================================================
// Scope module loads and executable writes; the exact DLL name comes from Flashpoint.
in(field=#event_simpleName, values=["ImageHash","NewExecutableWritten","PeFileWritten"])
| event_platform=Win
// Select the appropriate full-path field for each event.
| case {
    #event_simpleName=ImageHash ImageFileName=/\\screen_retriever_plugin\.dll$/i | artifact := "module load";
    #event_simpleName=/^(NewExecutableWritten|PeFileWritten)$/ TargetFileName=/\\screen_retriever_plugin\.dll$/i | artifact := "file write";
    *;
  }
// Keep matching source artifacts only.
| artifact=*
// Preserve process IDs and paths for loader attribution.
| table([@timestamp, aid, ComputerName, #event_simpleName, artifact, ImageFileName, TargetFileName, ContextProcessId, SHA256HashData], limit=1000)
```

## Tuning / false positives

- Review legitimate Logitech installs, signer and path; do not exclude by name alone.

## Validation

- In Falcon, check syntax over 1h, remove the matching filters to confirm event coverage, and use `fieldset()` to check the fields. Check both load and write telemetry using a known benign DLL.

## Triage / next pivots

- Pivot on `aid` and process IDs to the process tree, related file writes and DNS/network events; review host logons within ±1h and relevant application logs.

## Notes / limitations

- The name may also occur in legitimate installations. ImageHash is a module event, not proof of malicious side-loading; file event coverage is policy dependent. Pivot ContextProcessId to ProcessRollup2 and assess the loader and installation path.

---

Hunting lead, not a tuned detection. Validate in your Falcon tenant before alerting.
