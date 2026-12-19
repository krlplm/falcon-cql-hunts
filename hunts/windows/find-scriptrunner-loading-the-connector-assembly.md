# Find ScriptRunner loading the connector assembly

| Field | Value |
|---|---|
| Hunt ID | `CTI-20261030-netamloader-02` |
| Category | Windows (`hunts/windows/`) |
| Date added | 2026-10-30 |
| Report / topic | Kaspersky Securelist — Unknown APT uses NetamLoader to attack a Win10 OS customized for governments in Asia |
| Source | [Unknown APT uses NetamLoader to attack a Win10 OS customized for governments in Asia](https://securelist.com/netamloader/121676/) (Kaspersky Securelist, date not stated in source text) · **CVE:** n/a |
| MITRE ATT&CK | T1574.002 DLL Side-Loading (analyst-mapped using guide template; AppDomainManager assembly-loading proxy) |
| CVE | — |
| Type | Behavioral |
| Platform / data source | Platform: Win · Data sources: `ImageHash`, `ProcessRollup2` |
| Recommended window | 24h–7d |
| Query cost | medium (joins: high at fleet scale) |
| Hit confidence | medium |

## Description

If the described loading chain ran, we expect the update-staged runner to load Microsoft.HostIntegration.Connectors.dll.

## Query

```cql
// =====================================================================
// HUNT-ID   : CTI-20261030-netamloader-02
// TITLE     : Find ScriptRunner loading the connector assembly
// HYPOTHESIS: If the described loading chain ran, we expect the update-staged runner to load Microsoft.HostIntegration.Connectors.dll.
// ATT&CK    : T1574.002 DLL Side-Loading (analyst-mapped using guide template; AppDomainManager assembly-loading proxy)
// SOURCE    : https://securelist.com/netamloader/121676/
// AUTHOR    : krlplm
// =====================================================================
// Use confirmed module evidence rather than an invented ModuleLoad event.
#event_simpleName=ImageHash event_platform=Win
// Use the complete assembly basename literally present in the source.
| ImageFileName=/\\Microsoft\.HostIntegration\.Connectors\.dll$/i
// Attribute to the observed update-staged runner via Falcon IDs.
| join(query={#event_simpleName=ProcessRollup2 event_platform=Win FileName=/^PatchMyPC[–-]ScriptRunner\.exe$/i
    // Tail-anchor for device paths and match typographic dash variants.
    | ImageFileName=/\\Windows\\SoftwareDistribution\\Download\\Install\\PatchMyPC[–-]ScriptRunner\.exe$/i
    // Require the observed update-package switch.
    | CommandLine=/[–-]updatepackage/i
    // Require the application-specific switch as well.
    | CommandLine=/[–-]applicationid=/i
    // Preserve the executable separately from the module.
    | rename(field=ImageFileName, as=runnerImage)}, field=[aid, ContextProcessId], key=[aid, TargetProcessId], include=[ComputerName, UserName, runnerImage, CommandLine], mode=inner)
// Keep the pair for configuration-file inspection.
| table([@timestamp, aid, ComputerName, UserName, ContextProcessId, runnerImage, ImageFileName, SHA256HashData, MD5HashData, CommandLine], limit=1000)
```

## Tuning / false positives

- Confirm file provenance, approved deployments and security tests. Names and shared infrastructure can collide with benign activity. Apply exclusions only after validating the process path, signer and parent; narrow the host group and time range before expanding.

## Validation

- Not executed in Falcon. Check syntax over 1h. Remove detection filters/joins, keep each event/platform scope, and run `fieldset()` to verify collection and fields. Confirm a known positive on an authorized lab host; zero rows alone do not establish absence.

## Triage / next pivots

- Build the process tree on aid + TargetProcessId; link ContextProcessId to PR2 TargetProcessId. Inspect parent/children, process DNS/network and file writes, plus host logons ±1h. Preserve raw matching events and inspect the actual artifact.

## Notes / limitations

- Patch My PC and the assembly are legitimate. Inspect adjacent PatchMyPC-ScriptRunner.exe.config, fabric.config and Resources.resx. This is an AppDomainManager loading proxy, not proof of malicious native DLL loading. The source names Microsoft.HostIntegration.Connectors.dll; bare Connectors.dll is not invented as an IOC. In-memory .NET loads may lack ImageHash coverage; PR2 gaps and join caps cause misses. No CVE or delivery mechanism is inferred.

---

Hunting lead, not a tuned detection. Validate in your Falcon tenant before alerting.
