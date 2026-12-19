# Find device registration tooling fingerprints

| Field | Value |
|---|---|
| Hunt ID | `CTI-20261204-entra-device-code-02` |
| Category | Identity & cloud (`hunts/identity-cloud/`) |
| Date added | 2026-12-04 |
| Report / topic | Medium — Device Code Phishing to Entra ID Persistence |
| Source | [Medium — Device Code Phishing to Entra ID Persistence](https://medium.com/@espadar.julian/device-code-phishing-to-entra-id-persistence-how-threat-actors-turn-stolen-oauth-sessions-into-22ba6bfb7f81) · **CVE:** n/a |
| MITRE ATT&CK | T1098.005 Device Registration |
| CVE | — |
| Type | Behavioral |
| Platform / data source | Platform: NG-SIEM · Data sources: Entra audit logs† |
| Recommended window | 7d |
| Query cost | medium |
| Hit confidence | low |

## Description

If a rogue device was registered as described, Entra audit events will show a reported device-name pattern or the ROADtools default OS build.

## Query

```cql
// HUNT-ID: CTI-20261204-entra-device-code-02
// TITLE: Find device registration tooling fingerprints
// HYPOTHESIS: If a rogue device was registered as described, Entra audit events will show a reported device-name pattern or the ROADtools default OS build.
// ATT&CK: T1098.005 Device Registration
// SOURCE: https://medium.com/@espadar.julian/device-code-phishing-to-entra-id-persistence-how-threat-actors-turn-stolen-oauth-sessions-into-22ba6bfb7f81
// AUTHOR    : krlplm
// VERIFY FIELD: #repo, #Vendor, event.dataset, event.action†, user.name†, device.name†, device.os.version† and source.ip† are parser-dependent placeholders.
#repo=<entra_repo> #Vendor=<entra_vendor> event.dataset=<entra_audit_dataset>
// Real operation names can contain trailing whitespace.
| event.action=/^(Add device|Register device|Add registered owner to device|Add registered users to device)\s*$/i
// DESKTOP patterns are noisy tooling fingerprints, not proof of compromise (Windows' own default is DESKTOP- + 7 chars; the source gives 8 for ROADtools and 6 hex for Operation B).
| (device.name=/^(MH-[0-9A-F]{16}|DESKTOP-[A-Z0-9]{8}|DESKTOP-[0-9A-F]{6}|Device-[0-9A-Fa-f]{8}|GraphSpy-Device)$/ OR device.os.version=/^10\.0\.19041\.928$/)
// Show device and actor context; missing hardware IDs require parser-specific extraction.
| table([@timestamp, user.name, source.ip, event.action, device.name, device.os.version], limit=1000)
```

## Tuning / false positives

Device properties can be nested in TargetResources; extract them before filtering. DESKTOP names are common.

## Validation

Check event availability and parser mappings with `fieldset()`; remove the most restrictive predicate to confirm baseline telemetry.

## Triage / next pivots

Review matching raw events, actor or process lineage, and related authentication, file and network activity around the hit.

## Notes / limitations

A matching event is a lead, not proof of exploitation; collection, retention, process attribution and parser coverage vary.

---

Hunting lead, not a tuned detection. Validate in your Falcon tenant before alerting.
