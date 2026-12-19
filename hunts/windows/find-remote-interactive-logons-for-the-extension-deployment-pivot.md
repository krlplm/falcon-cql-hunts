# Find remote interactive logons for the extension deployment pivot

| Field | Value |
|---|---|
| Hunt ID | `CTI-20261219-unit42-com-02` |
| Category | Windows (`hunts/windows/`) |
| Date added | 2026-12-19 |
| Source | [The Com's Identity-Centric Extortion Operations Are Using Cloud-Enabled Lateral Movement](https://unit42.paloaltonetworks.com/identity-extortion-cloud-lateral-movement/) (Unit 42) · **CVE:** n/a |
| MITRE ATT&CK | T1021.001 Remote Desktop Protocol, T1078 Valid Accounts (analyst-mapped) |
| CVE | — |
| Type | behavioral |
| Platform / data source | Platform: Win · Data sources: `UserLogon`; subsequent process and file telemetry |
| Recommended window | 7d |
| Query cost | low · **Hit confidence:** low |

## Description

If the Case 2 pattern recurs, a workstation may record an RDP-style remote interactive logon before Edge downloads an extension ZIP into Downloads and the user accesses it through Explorer.

## Query

```cql
// =====================================================================
// HUNT-ID   : CTI-20261219-unit42-com-02
// TITLE     : Find remote interactive logons for the extension deployment pivot
// HYPOTHESIS: An RDP-style logon precedes extension deployment on a second workstation.
// ATT&CK    : T1021.001, T1078 (analyst-mapped)
// SOURCE    : https://unit42.paloaltonetworks.com/identity-extortion-cloud-lateral-movement/
// AUTHOR    : krlplm
// =====================================================================
// Scope to Windows successful logon telemetry.
#event_simpleName=UserLogon event_platform=Win
// RemoteInteractive corresponds to the reported RDP-style session; this is behavioral, not an IOC.
| LogonType=10
// VERIFY FIELD: AuthenticationPackage† in Event Data Dictionary.
// Keep recent candidate logons for the manual sequence pivot.
| tail(10000)
| EventTime := formattime("%Y-%m-%dT%H:%M:%S.%L", field=@timestamp, timezone="UTC")
| join(query={#data_source_name=cid_name | groupBy([cid], function=selectLast(name), limit=max)}, field=[cid], include=[name], mode=left)
| table([EventTime, name, cid, aid, #event_simpleName, ComputerName, UserName, DomainName, LogonDomain, LogonType, RemoteAddressIP4, AuthenticationPackage, LogonTime], limit=10000)
```

## Tuning / false positives

Routine help-desk, administration and remote work generate logons. Scope to workstations and investigate unusual user/source/host combinations; filter approved sources only after baselining.

## Validation

Check `UserLogon` over a short window without the type filter and inspect fields with `fieldset()`; confirm AuthenticationPackage† availability.

## Triage / next pivots

Check logon source and Kerberos authentication, then search the same `aid` for Edge-written ZIP activity in Downloads, Explorer access and Edge DNS/network activity around the session. In the reported case the ZIP write followed authentication by about 11 minutes; use this as context, not a strict threshold. Review RMM activity on the originating host.

## Notes / limitations

This broad candidate hunt does not establish the ZIP sequence, detect Silver Ticket or Overpass-the-Hash, or prove an intrusion. ZIP file event coverage and Explorer access depend on policy and sensor version; `ZipFileWritten`† and `FileCreateInfo`† require verification. AuthenticationPackage† may be absent. Cloud sign-ins, MFA registration, M365 API activity and SharePoint/OneDrive collection require cloud identity and audit logs. Query not run in the tenant.

---

Hunting lead, not a tuned detection. Validate in your Falcon tenant before alerting.
