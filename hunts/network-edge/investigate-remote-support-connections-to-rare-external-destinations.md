# Investigate remote-support connections to rare external destinations

| Field | Value |
|---|---|
| Hunt ID | `CTI-20261025-espyerx-beyondtrust-02` |
| Category | Network & edge (`hunts/network-edge/`) |
| Date added | 2026-10-25 |
| Report / topic | Medium (espyerx) — BeyondTrust Remote Support CVE-2026-102764 |
| Source | [BeyondTrust CVE-2026-102764: A Critical Remote Support Vulnerability Under Active Exploitation](https://espyerx.medium.com/beyondtrust-cve-2026-102764-a-critical-remote-support-vulnerability-under-active-exploitation-9452f1425179) (Medium / espyerx; publication date not supplied) · **CVE:** CVE-2026-102764 |
| MITRE ATT&CK | T1219 Remote Access Software, T1090.001 Internal Proxy, T1572 Protocol Tunneling (analyst-mapped) |
| CVE | CVE-2026-102764 |
| Type | Behavioral |
| Platform / data source | Platform: Win / Lin / Mac · Data sources: `NetworkConnectIP4` + `ProcessRollup2` / `SyntheticProcessRollup2` |
| Recommended window | 7d |
| Query cost | medium |
| Hit confidence | low; context and independent verification required |

## Description

If remote-support processes are redirected to unexpected external infrastructure, we expect destinations used by few managed remote-support hosts.

## Query

```cql
// =====================================================================
// HUNT-ID   : CTI-20261025-espyerx-beyondtrust-02
// TITLE     : Investigate remote-support connections to rare external destinations
// HYPOTHESIS: If remote-support processes are redirected to unexpected external infrastructure, we expect destinations used by few managed remote-support hosts.
// ATT&CK    : T1219 Remote Access Software, T1090.001 Internal Proxy, T1572 Protocol Tunneling (analyst-mapped)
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
// [2] Scope outbound endpoint IPv4 connections.
| #event_simpleName=NetworkConnectIP4
// [3] Align platform scope without requiring ComputerName on network events.
| in(field="event_platform", values=["Win","Lin","Mac"])
// [4] Require a destination before excluding local/non-public ranges.
| RemoteAddressIP4=*
// [5] Generic network scoping, NOT report IOCs; remove common special-purpose ranges.
| !cidr(RemoteAddressIP4, subnet=["10.0.0.0/8","172.16.0.0/12","192.168.0.0/16","127.0.0.0/8","169.254.0.0/16","100.64.0.0/10","224.0.0.0/4","0.0.0.0/8","240.0.0.0/4"])
// [6] Attribute by aid plus Falcon process ID; import hostname/user from PR2.
| match(table="bt_processes", field=[aid, ContextProcessId], column=[aid, TargetProcessId], include=[ComputerName, UserName, ImageFileName, CommandLine], strict=true)
// [7] Measure destination prevalence across matched remote-support hosts; retain bounded host/process evidence.
| groupBy([RemoteAddressIP4, RemotePort], function=[count(aid, distinct=true, as=hosts), count(as=connections), collect([aid, ComputerName, UserName, ContextProcessId, ImageFileName, CommandLine], limit=30, separator=" | ")], limit=max)
// [8] Prioritize destinations used by at most two cohort hosts; tune to fleet size.
| hosts <= 2
// [9] Present stable destination and host-evidence columns.
| table([RemoteAddressIP4, RemotePort, hosts, connections, aid, ComputerName, UserName, ContextProcessId, ImageFileName, CommandLine], limit=1000)
```

## Tuning / false positives

- Customer appliances, relays, updates and CDNs can be rare. Compare approved relay configuration and prior history; tune hosts <= 2. Add any reviewed host allowlist by aid after stage [6], never by requiring ComputerName on raw network events.

## Validation

- Remove stage [8] to establish the cohort baseline. Verify a known authorized session maps to its exact process and destination.
- Run tag/platform-only controls with `| fieldset()` and verify referenced fields in the Event Data Dictionary. Check console syntax over 1h, an authorized safe positive control, runtime and truncation warnings. These tenant checks were not run; review here is offline only.

## Triage / next pivots

- Retrieve PR2 using aid + TargetProcessId = hit ContextProcessId; inspect parent/children, DNS/network/file events using the same Falcon process IDs, and logons ±1h. Correlate appliance operator/session audit logs. Compare DNS, firewall/NAT evidence and prior destination history.

## Notes / limitations

- Complements the 2026-10-19 hunts. Rarity is within matched vendor processes during this window, not fleet-wide novelty. Tunneling/proxy use needs corroboration; port alone does not establish protocol. IPv6 and connections from child processes are missed. No source destination IOCs exist.

---

Hunting lead, not a tuned detection. Validate in your Falcon tenant before alerting.
