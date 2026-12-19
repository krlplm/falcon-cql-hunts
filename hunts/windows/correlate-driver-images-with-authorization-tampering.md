# Correlate driver images with authorization tampering

| Field | Value |
|---|---|
| Hunt ID | `CTI-20261030-defenderkiller-02` |
| Category | Windows (`hunts/windows/`) |
| Date added | 2026-10-30 |
| Report / topic | Flashpoint — DefenderKiller: How Vulnerable Drivers Are Being Abused to Disable Endpoint Security |
| Source | [DefenderKiller: How Vulnerable Drivers Are Being Abused to Disable Endpoint Security](https://flashpoint.io/blog/defenderkiller-how-vulnerable-drivers-are-being-abused-to-disable-endpoint-security/) (Flashpoint, 2026-10-29) · **CVE:** n/a |
| MITRE ATT&CK | T1562.001 Disable or Modify Tools; T1543.003 Windows Service (analyst-mapped) |
| CVE | — |
| Type | Behavioral |
| Platform / data source | Platform: Win · Data sources: `ImageHash`, `RegGenericValueUpdate`, `AsepValueUpdate` |
| Recommended window | 24h–7d |
| Query cost | medium (joins: high at fleet scale) |
| Hit confidence | medium |

## Description

If BYOVD service authorization is manipulated, we expect driver-image evidence near AllowedProcessName changes.

## Query

```cql
// =====================================================================
// HUNT-ID   : CTI-20261030-defenderkiller-02
// TITLE     : Correlate driver images with authorization tampering
// HYPOTHESIS: If BYOVD service authorization is manipulated, we expect driver-image evidence near AllowedProcessName changes.
// ATT&CK    : T1562.001 Disable or Modify Tools; T1543.003 Windows Service (analyst-mapped)
// SOURCE    : https://flashpoint.io/blog/defenderkiller-how-vulnerable-drivers-are-being-abused-to-disable-endpoint-security/
// AUTHOR    : krlplm
// =====================================================================
// Use confirmed image telemetry as candidate driver-load evidence.
#event_simpleName=ImageHash event_platform=Win
// Generic driver suffix is behavioral, not a report filename IOC.
| ImageFileName=/\.sys$/i
// Preserve module context separately from registry context.
| rename(field=ContextProcessId, as=moduleContextProcessId)
// Pair source-described service authorization tampering on the same host.
| join(query={#event_simpleName=/^(RegGenericValueUpdate|AsepValueUpdate)$/ event_platform=Win
    // Restrict to service configuration without a fixed service-name IOC.
    | RegObjectName=/\\SYSTEM\\(CurrentControlSet|ControlSet\d+)\\Services\\[^\\]+$/i
    // Match the source-described authorization bypass value.
    | RegValueName=/^AllowedProcessName$/i
    // Preserve registry chronology.
    | rename(field=@timestamp, as=tamperTime)}, field=aid, key=aid, include=[tamperTime, RegObjectName, RegValueName, RegStringValue, ContextProcessId], mode=inner)
// Configuration may precede or follow image evidence.
| deltaMs := @timestamp - tamperTime
// Bound one side of the ten-minute window.
| test(deltaMs >= -600000)
// Bound the other side separately.
| test(deltaMs <= 600000)
// Preserve both contexts for manual service/driver linkage.
| table([@timestamp, tamperTime, deltaMs, aid, ComputerName, moduleContextProcessId, ContextProcessId, ImageFileName, SHA256HashData, RegObjectName, RegValueName, RegStringValue], limit=1000)
```

## Tuning / false positives

- Confirm file provenance, approved deployments and security tests. Names and shared infrastructure can collide with benign activity. Apply exclusions only after validating the process path, signer and parent; narrow the host group and time range before expanding.

## Validation

- Not executed in Falcon. Check syntax over 1h. Remove detection filters/joins, keep each event/platform scope, and run `fieldset()` to verify collection and fields. Confirm a known positive on an authorized lab host; zero rows alone do not establish absence.

## Triage / next pivots

- Build the process tree on aid + TargetProcessId; link ContextProcessId to PR2 TargetProcessId. Inspect parent/children, process DNS/network and file writes, plus host logons ±1h. Preserve raw matching events and inspect the actual artifact.

## Notes / limitations

- Driver-image plus service tampering is the supported alternative to termination correlation. This is a low-confidence host/time lead: verify service ImagePath resolves to the candidate driver, vulnerable version and chronology. It does not prove IOCTL use or a security-product kill. Installers can match. Validate kernel ImageHash coverage; DriverLoad† and EndOfProcess† are excluded.

---

Hunting lead, not a tuned detection. Validate in your Falcon tenant before alerting.
