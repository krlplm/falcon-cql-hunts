# Find remote-execution tooling on internal Windows hosts

| Field | Value |
|---|---|
| Hunt ID | `CTI-20261218-cisco-asa-02` |
| Category | Network & edge (`hunts/network-edge/`) |
| Date added | 2026-12-18 |
| Source | [Tenable, CVE-2026-131524: Frequently asked questions about the Cisco Secure Firewall ASA and FTD VPN web server RCE vulnerability](https://www.tenable.com/blog/cve-2026-131524-frequently-asked-questions-about-the-cisco-secure-firewall-asa-and-ftd-vpn-web) (Tenable, 2026-12-17) and [Medium (@aizaai.net), Cisco Firewalls Are Under Attack: A Critical Flaw Could Give Hackers Root Access](https://medium.com/@aizaai.net/cisco-firewalls-are-under-attack-a-critical-flaw-could-give-hackers-root-access-a9d17129142e) · **CVE:** CVE-2026-131524 |
| MITRE ATT&CK | T1021.002 SMB/Windows Admin Shares, T1021.006 Windows Remote Management, T1047 Windows Management Instrumentation, T1569.002 Service Execution (analyst-mapped) |
| CVE | CVE-2026-131524 |
| Type | behavioral |
| Platform / data source | Platform: Win · Data sources: `ProcessRollup2` |
| Recommended window | 30d (exploitation reported from November 2026) |
| Query cost | medium · **Hit confidence:** low |

## Description

If an attacker pivots from a compromised Cisco ASA/FTD VPN appliance into the internal network, internal Windows hosts may show remote-execution artifacts: PsExec-style services (psexesvc.exe and children), shells or LOLBins spawned by wmiprvse.exe or wsmprovhost.exe, wmic.exe with a remote `node:` target, PowerShell remoting (Invoke-Command / Enter-PSSession / New-PSSession with -ComputerName), or PsExec client binaries.

## Query

```cql
// =====================================================================
// HUNT-ID   : CTI-20261218-cisco-asa-02
// TITLE     : Find remote-execution tooling on internal Windows hosts
// HYPOTHESIS: If an attacker pivots from a compromised Cisco ASA/FTD VPN appliance into the internal network, internal Windows hosts may show PsExec-style services, WMI/WinRM-spawned shells, remote wmic, PowerShell remoting or PsExec clients.
// ATT&CK    : T1021.002 SMB/Windows Admin Shares, T1021.006 Windows Remote Management, T1047 Windows Management Instrumentation, T1569.002 Service Execution (analyst-mapped)
// SOURCE    : https://www.tenable.com/blog/cve-2026-131524-frequently-asked-questions-about-the-cisco-secure-firewall-asa-and-ftd-vpn-web ; https://medium.com/@aizaai.net/cisco-firewalls-are-under-attack-a-critical-flaw-could-give-hackers-root-access-a9d17129142e
// AUTHOR    : krlplm
// =====================================================================
// Scope: Windows process starts.
#event_simpleName=ProcessRollup2 event_platform=Win
// Generic remote-execution behavior (behavioral, not report IOCs; neither source describes post-exploitation tooling).
| case {
    // Target side: PsExec-style remote service and its children.
    FileName=/^(psexesvc|paexec.*|remcomsvc|csexecsvc)[.]exe$/i | LateralTool := "T1569.002 remote service";
    ParentBaseFileName=/^(psexesvc|paexec.*|remcomsvc|csexecsvc)[.]exe$/i | LateralTool := "T1569.002 remote service child";
    // Target side: WMI / WinRM provider hosts spawning shells or LOLBins.
    ParentBaseFileName=/^(wmiprvse|wsmprovhost)[.]exe$/i FileName=/^(cmd|powershell|pwsh|rundll32|regsvr32|mshta|certutil)[.]exe$/i | LateralTool := "T1047/T1021.006 remote execution child";
    // Source side: remote tooling.
    FileName=/^wmic[.]exe$/i CommandLine=/node:/i | LateralTool := "T1047 wmic remote";
    FileName=/^(powershell|pwsh)[.]exe$/i CommandLine=/(Invoke-Command|Enter-PSSession|New-PSSession)/i CommandLine=/-ComputerName/i | LateralTool := "T1021.006 PS remoting";
    FileName=/^(psexec|psexec64|paexec)[.]exe$/i | LateralTool := "T1569.002 psexec client";
    *;
  }
// Keep only rows tagged by a branch above.
| LateralTool=*
// Preserve event fields for triage and cap returned rows.
| tail(10000)
| EventTime := formattime("%Y-%m-%dT%H:%M:%S.%L", field=@timestamp, timezone="UTC")
| join(query={#data_source_name=cid_name | groupBy([cid], function=selectLast(name), limit=max)}, field=[cid], include=[name], mode=left)
| table([EventTime, name, cid, aid, #event_simpleName, ComputerName, UserName, DomainName, LateralTool, ParentBaseFileName, GrandParentBaseFileName, FileName, ImageFileName, CommandLine, SHA256HashData, TargetProcessId, ParentProcessId], limit=10000)
```

## Tuning / false positives

Administration tools (SCCM, monitoring, help-desk remoting, scheduled admin scripts) use the same mechanisms. Baseline known admin hosts and service accounts, then focus on rare `LateralTool`/host/user combinations and on hosts reached from VPN client addresses (Hunt 3).

## Validation

Run each branch on its own over 24h and confirm hits appear; check `ParentBaseFileName` and `GrandParentBaseFileName` population with `fieldset()`.

## Triage / next pivots

Build the process tree on `aid` + `TargetProcessId`, check `UserLogon` events on the same host within minutes for the source address, and map any VPN-pool source to appliance VPN session logs.

## Notes / limitations

This is a post-compromise pivot on Falcon-visible hosts; it cannot see exploitation of the appliance. The sources describe no specific post-exploitation tools and list no IOCs, so the tool list is generic. Attackers using other remote-execution methods or living off the land differently can be missed. This query has not been executed in your tenant.

---

Hunting lead, not a tuned detection. Validate in your Falcon tenant before alerting.
