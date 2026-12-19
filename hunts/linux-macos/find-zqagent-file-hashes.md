# Find ZQAgent file hashes

| Field | Value |
|---|---|
| Hunt ID | `CTI-20261124-zqagent-01` |
| Category | Linux & macOS (`hunts/linux-macos/`) |
| Date added | 2026-11-24 |
| Report / topic | NVISO Labs — ARTEX leads to persistent ZQAgent backdoor |
| Source | [ARTEX leads to persistent ZQAgent backdoor](https://blog.nviso.eu/2026/11/23/artex-fog0003-zqagent-backdoor/) (NVISO Labs, 2026-11-23) · **CVE:** n/a |
| MITRE ATT&CK | T1027 Obfuscated Files or Information (analyst-mapped) |
| CVE | — |
| Type | IOC-based |
| Platform / data source | Platform: Lin · Data sources: `ProcessRollup2`, `ImageHash`, `NewExecutableWritten`, `PeFileWritten`, `NewScriptWritten` |
| Recommended window | 30d |
| Query cost | low |
| Hit confidence | high |

## Description

If ZQAgent samples ran, loaded, or were written on a Linux host, their reported SHA-256 or MD5 hashes may appear in endpoint events.

## Query

```cql
// =====================================================================
// HUNT-ID   : CTI-20261124-zqagent-01
// TITLE     : Find ZQAgent file hashes
// HYPOTHESIS: If ZQAgent samples ran, loaded, or were written on a Linux host, their reported SHA-256 or MD5 hashes may appear in endpoint events.
// ATT&CK    : T1027 Obfuscated Files or Information (analyst-mapped)
// SOURCE    : https://blog.nviso.eu/2026/11/23/artex-fog0003-zqagent-backdoor/
// AUTHOR    : krlplm
// =====================================================================
// Scope to file and execution telemetry; availability varies by Linux sensor.
in(field=#event_simpleName, values=["ProcessRollup2","ImageHash","NewExecutableWritten","PeFileWritten","NewScriptWritten"])
| event_platform=Lin
// Match source hashes independently; SHA-1 is not a confirmed guide field.
| case {
    in(field="SHA256HashData", values=["c5d1358ece7dff7834507a29f59fdc35a1a2afa3045ae8d754fb497f6f999296","0319739869e1aadb2d598152a0290215c057c8364257f3a84a42164cf863019f","a49f43d0ae373cb35df2cb7a5542bc58234764dad15a628d28a5c67fc6834357"], ignoreCase=true) | ioc := "sha256";
    in(field="MD5HashData", values=["8211127a7bc385bc784822d22f69c426","e9a03f331f3d737a2dcf479a54b94fd7","97669d76529bc5efd4fa6506de13fb71"], ignoreCase=true) | ioc := "md5";
    *;
  }
// Keep hits and preserve file and process context.
| ioc=*
| table([@timestamp, aid, ComputerName, #event_simpleName, ioc, FileName, ImageFileName, TargetFileName, SHA256HashData, MD5HashData, TargetProcessId, ContextProcessId], limit=1000)
```

## Tuning / false positives

- Known security samples can match; validate the host and file context.

## Validation

- Remove the hash matching stages to check each event type and hash coverage. Check syntax in Falcon over 1h and use `fieldset()` to confirm fields.

## Triage / next pivots

- Pivot from process IDs to the process tree, writes and network activity; review logons ±1h.

## Notes / limitations

- File-write hashes are not always populated; SHA-1 IOCs require a verified tenant field.

---

Hunting lead, not a tuned detection. Validate in your Falcon tenant before alerting.
