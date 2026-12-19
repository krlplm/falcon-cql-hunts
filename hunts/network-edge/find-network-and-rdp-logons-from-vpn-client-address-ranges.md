# Find network and RDP logons from VPN client address ranges

| Field | Value |
|---|---|
| Hunt ID | `CTI-20261218-cisco-asa-01` |
| Category | Network & edge (`hunts/network-edge/`) |
| Date added | 2026-12-18 |
| Source | [Tenable, CVE-2026-131524: Frequently asked questions about the Cisco Secure Firewall ASA and FTD VPN web server RCE vulnerability](https://www.tenable.com/blog/cve-2026-131524-frequently-asked-questions-about-the-cisco-secure-firewall-asa-and-ftd-vpn-web) (Tenable, 2026-12-17) and [Medium (@aizaai.net), Cisco Firewalls Are Under Attack: A Critical Flaw Could Give Hackers Root Access](https://medium.com/@aizaai.net/cisco-firewalls-are-under-attack-a-critical-flaw-could-give-hackers-root-access-a9d17129142e) · **CVE:** CVE-2026-131524 |
| MITRE ATT&CK | T1190 Exploit Public-Facing Application, T1133 External Remote Services, T1021.001 Remote Desktop Protocol (analyst-mapped) |
| CVE | CVE-2026-131524, CVE-2026-131525, CVE-2026-131527, CVE-2026-131529 |
| Type | behavioral |
| Platform / data source | Platform: Win · Data sources: `UserLogon` |
| Recommended window | 30d (exploitation reported from November 2026) |
| Query cost | low · **Hit confidence:** low |

## Description

If an attacker who gained root on a Cisco ASA/FTD appliance through CVE-2026-131524 uses it to reach internal systems, or abuses VPN access (including the related SSL VPN authentication-bypass and session-hijack flaws CVE-2026-131525, CVE-2026-131527 and CVE-2026-131529), internal Windows hosts may record UserLogon events with LogonType 3 (network) or 10 (RDP) whose RemoteAddressIP4 falls inside the remote-access VPN client address pool.

## Query

```cql
// =====================================================================
// HUNT-ID   : CTI-20261218-cisco-asa-01
// TITLE     : Find network and RDP logons from VPN client address ranges
// HYPOTHESIS: If an attacker who compromised a Cisco ASA/FTD appliance through CVE-2026-131524, or abused VPN access, reaches internal systems, internal Windows hosts may record UserLogon (LogonType 3 or 10) from the remote-access VPN client address pool.
// ATT&CK    : T1190 Exploit Public-Facing Application, T1133 External Remote Services, T1021.001 Remote Desktop Protocol (analyst-mapped)
// SOURCE    : https://www.tenable.com/blog/cve-2026-131524-frequently-asked-questions-about-the-cisco-secure-firewall-asa-and-ftd-vpn-web ; https://medium.com/@aizaai.net/cisco-firewalls-are-under-attack-a-critical-flaw-could-give-hackers-root-access-a9d17129142e
// AUTHOR    : krlplm
// =====================================================================
// Scope: Windows logons.
#event_simpleName=UserLogon event_platform=Win
// Network (3) and RemoteInteractive/RDP (10) logons; raw codes, quoted as strings.
| in(field="LogonType", values=["3","10"])
// PLACEHOLDER: replace <VPN_CLIENT_SUBNET> with your remote-access VPN client pool(s) (e.g. the ASA/FTD VPN address pool).
// The sources do not give any address range; this value is only a stand-in and is not an IOC.
| cidr(RemoteAddressIP4, subnet=["<VPN_CLIENT_SUBNET>"])
// Preserve event fields for triage and cap returned rows.
| tail(10000)
| EventTime := formattime("%Y-%m-%dT%H:%M:%S.%L", field=@timestamp, timezone="UTC")
| join(query={#data_source_name=cid_name | groupBy([cid], function=selectLast(name), limit=max)}, field=[cid], include=[name], mode=left)
| table([EventTime, name, cid, aid, #event_simpleName, ComputerName, UserName, DomainName, LogonType, LogonDomain, RemoteAddressIP4, UserSid], limit=10000)
```

## Tuning / false positives

Legitimate VPN users produce most of these logons. Look for accounts that never use VPN, logons outside working hours, one VPN address touching many hosts or sensitive servers (domain controllers, backup, file servers), and activity after unexpected appliance crashes or reloads.

## Validation

Replace the placeholder subnet, drop the `cidr()` stage and confirm `UserLogon` events carry `RemoteAddressIP4`; check with `fieldset()`.

## Triage / next pivots

Map the VPN client address and time to the appliance's VPN session logs (user, source IP, session start), then pivot on `aid` to process starts and outbound connections around the logon.

## Notes / limitations

The exploit itself runs on the ASA/FTD appliance, which has no Falcon sensor; it is visible only in appliance, VPN and firewall logs (NG-SIEM if ingested; field names depend on the parser). `RemoteAddressIP4` on `UserLogon` may be empty for some logon paths. The sources list no IOCs. This query has not been executed in your tenant.

---

Hunting lead, not a tuned detection. Validate in your Falcon tenant before alerting.
