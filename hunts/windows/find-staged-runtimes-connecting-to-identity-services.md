# Find staged runtimes connecting to identity services

| Field | Value |
|---|---|
| Hunt ID | `CTI-20261031-adcs-04` |
| Category | Windows (`hunts/windows/`) |
| Date added | 2026-10-31 |
| Report / topic | Microsoft — Help desk impersonation and AD CS abuse |
| Source | [From help desk impersonation to AD CS abuse: Investigating ESC1 and ESC8 intrusion paths](https://www.microsoft.com/en-us/security/blog/2026/10/30/help-desk-impersonation-ad-cs-abuse-investigating-esc1-esc8-intrusion-paths/) (Microsoft Threat Intelligence, 2026-10-30) · **CVE:** n/a |
| MITRE ATT&CK | T1018 Remote System Discovery (analyst-mapped); T1649 Steal or Forge Authentication Certificates (context only) |
| CVE | — |
| Type | Behavioral |
| Platform / data source | Platform: Win · Data sources: ProcessRollup2, NetworkConnectIP4 |
| Recommended window | 24h initially; widen to 7d after tuning |
| Query cost | medium |
| Hit confidence | medium |

## Description

If staged runtimes assess domain infrastructure, their process IDs should initiate Kerberos, SMB or LDAPS connections.

## Query

```cql
// =====================================================================
// HUNT-ID   : CTI-20261031-adcs-04
// TITLE     : Find staged runtimes connecting to identity services
// HYPOTHESIS: If staged runtimes assess domain infrastructure, their process IDs should initiate Kerberos, SMB or LDAPS connections.
// ATT&CK    : T1018 Remote System Discovery (analyst-mapped); T1649 Steal or Forge Authentication Certificates (context only)
// SOURCE    : https://www.microsoft.com/en-us/security/blog/2026/10/30/help-desk-impersonation-ad-cs-abuse-investigating-esc1-esc8-intrusion-paths/
// AUTHOR    : krlplm
// =====================================================================
// Build a narrow process lookup; seven days also catches some already-running runtimes.
defineTable(name="staged_runtimes", start=7d, query={
    #event_simpleName=ProcessRollup2 event_platform=Win
    // Require both the source staging pattern and script execution.
    | ImageFileName=/\\AppData\\Roaming\\KB[0-9]+\\.*\.exe$/i
    | CommandLine=/\.(js|mjs|cjs|java|py)(["\s]|$)/i
    // Composite keys avoid multi-column ad-hoc match variance.
    | processKey := format("%s:%s", field=[aid, TargetProcessId])
  }, include=[processKey, FileName, ImageFileName, CommandLine, UserName, ComputerName])
// Scope confirmed outbound IPv4 events.
| #event_simpleName=NetworkConnectIP4 event_platform=Win
// Quote numeric membership values per the dated correction.
| in(field=RemotePort, values=["88","445","636"])
// Attribute the connection using Falcon process identity.
| processKey := format("%s:%s", field=[aid, ContextProcessId])
// Keep connections from staged runtime candidates only.
| match(table="staged_runtimes", field=processKey, column=processKey, include=[FileName, ImageFileName, CommandLine, UserName, ComputerName], strict=true)
// Do not require ComputerName on network events; aid remains the host key.
| table([@timestamp, aid, ComputerName, UserName, ContextProcessId, FileName, ImageFileName, CommandLine, RemoteAddressIP4, RemotePort, Protocol], limit=1000)
```

## Tuning / false positives

- Check destinations against the enterprise DC/CA inventory and approved applications. Any network host allowlist must use aid, not ComputerName.

## Validation

- Not run against Falcon. Parse over 1h in the console; remove detection filters to confirm scoped events exist, then use `fieldset()` to verify required fields. Confirm a known positive and inspect result/truncation warnings before widening.

## Triage / next pivots

- Pivot on aid plus Falcon process IDs: child ParentProcessId to parent TargetProcessId; event ContextProcessId to PR2 TargetProcessId. Review DNS/network, file writes and logons ±1h. For tasks, resolve the action to PR2 on the same aid. Confirm source-specific evidence in the notes below.

## Notes / limitations

- Ports do not establish ESC1, ESC8, LDAP contents or PKINIT. IPv6 is not covered. Adjust the process lookup window for older runtimes; verify defineTable availability and lookup caps.

---

Hunting lead, not a tuned detection. Validate in your Falcon tenant before alerting.
