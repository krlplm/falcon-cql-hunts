# Investigate remote-support processes writing scripts or executables

| Field | Value |
|---|---|
| Hunt ID | `CTI-20261025-espyerx-beyondtrust-01` |
| Category | Network & edge (`hunts/network-edge/`) |
| Date added | 2026-10-25 |
| Report / topic | Medium (espyerx) — BeyondTrust Remote Support CVE-2026-102764 |
| Source | [BeyondTrust CVE-2026-102764: A Critical Remote Support Vulnerability Under Active Exploitation](https://espyerx.medium.com/beyondtrust-cve-2026-102764-a-critical-remote-support-vulnerability-under-active-exploitation-9452f1425179) (Medium / espyerx; publication date not supplied) · **CVE:** CVE-2026-102764 |
| MITRE ATT&CK | T1105 Ingress Tool Transfer, T1505.003 Web Shell, T1090.001 Internal Proxy, T1572 Protocol Tunneling (analyst-mapped) |
| CVE | CVE-2026-102764 |
| Type | Behavioral |
| Platform / data source | Platform: Win / Lin / Mac · Data sources: `NewScriptWritten`, `NewExecutableWritten`, `PeFileWritten` + `ProcessRollup2` / `SyntheticProcessRollup2` |
| Recommended window | 7d |
| Query cost | medium |
| Hit confidence | low; context and independent verification required |

## Description

If remote-support access is abused to stage payloads on managed endpoints, we expect vendor processes to write scripts or executable files.

## Query

```cql
// =====================================================================
// HUNT-ID   : CTI-20261025-espyerx-beyondtrust-01
// TITLE     : Investigate remote-support processes writing scripts or executables
// HYPOTHESIS: If remote-support access is abused to stage payloads on managed endpoints, we expect vendor processes to write scripts or executable files.
// ATT&CK    : T1105 Ingress Tool Transfer, T1505.003 Web Shell, T1090.001 Internal Proxy, T1572 Protocol Tunneling (analyst-mapped)
// SOURCE    : https://espyerx.medium.com/beyondtrust-cve-2026-102764-a-critical-remote-support-vulnerability-under-active-exploitation-9452f1425179
// AUTHOR    : krlplm
// =====================================================================
// [1] Inventory vendor process candidates before attributing activity.
// VERIFY BINARY: bomgar-scc / bomgar-pac / bomgar-rep† are deployment candidates, NOT report IOCs.
// Verify Jump Client / customer-client / representative-console basenames and image paths against local inventory.
defineTable(name="bt_processes", start=7d,
    query={
        // Include synthetic observations for some clients already running at the window start.
        #event_simpleName=/^(ProcessRollup2|SyntheticProcessRollup2)$/
        // Limit supported endpoint platforms before matching vendor candidates.
        | in(field="event_platform", values=["Win","Lin","Mac"])
        // Names alone do not prove vendor identity; verify locally and expand OS variants.
        | FileName=/^bomgar-(scc|pac|rep)(\.exe)?$/i
    }, include=[aid, TargetProcessId, ComputerName, UserName, ImageFileName, CommandLine])
// [2] Select executable/script writes without inventing payload names or paths.
| #event_simpleName=/^(NewScriptWritten|NewExecutableWritten|PeFileWritten)$/
// [3] Align endpoint platform scope with the inventory.
| in(field="event_platform", values=["Win","Lin","Mac"])
// [4] Attribute each write to the exact process on the same host; import host/user context from PR2.
| match(table="bt_processes", field=[aid, ContextProcessId], column=[aid, TargetProcessId], include=[ComputerName, UserName, ImageFileName, CommandLine], strict=true)
// [5] Preserve individual writes for session and payload review.
| table([@timestamp, aid, ComputerName, UserName, event_platform, ContextProcessId, ImageFileName, CommandLine, TargetFileName, SHA256HashData], limit=1000)
```

## Tuning / false positives

- Approved transfers, upgrades and support scripts are expected. Compare tickets and writer/destination paths; place reviewed exclusions after stage [4] using verified writer path plus destination, rather than excluding all vendor writes.

## Validation

- Remove stage [4] to establish file-event coverage. Confirm a harmless authorized script transfer maps to the inventoried writer.
- Run tag/platform-only controls with `| fieldset()` and verify referenced fields in the Event Data Dictionary. Check console syntax over 1h, an authorized safe positive control, runtime and truncation warnings. These tenant checks were not run; review here is offline only.

## Triage / next pivots

- Retrieve PR2 using aid + TargetProcessId = hit ContextProcessId; inspect parent/children, DNS/network/file events using the same Falcon process IDs, and logons ±1h. Correlate appliance operator/session audit logs. Check whether TargetFileName is subsequently executed or loaded.

## Notes / limitations

- Complements the 2026-10-19 hunts. Payload staging is the direct signal; web-shell and proxy/tunneling mappings are conditional triage hypotheses, not conclusions from a write. No filenames/paths are source IOCs. // TELEMETRY: file-write events depend on policy and OS. Appliance file operations and writers absent from the inventory are missed.

---

Hunting lead, not a tuned detection. Validate in your Falcon tenant before alerting.
