# Investigate network and RDP logons from the appliance

| Field | Value |
|---|---|
| Hunt ID | `CTI-20261019-socfortress-unc5221-02` |
| Category | Network & edge (`hunts/network-edge/`) |
| Date added | 2026-10-19 |
| Report / topic | SOCFortress — Armory Castle (UNC5221) Exploitation of BeyondTrust Remote Support (CVE-2026–102764) |
| Source | [Armory Castle (UNC5221) Exploitation of BeyondTrust Remote Support (CVE-2026–102764)](https://socfortress.medium.com/armory-castle-unc5221-exploitation-of-beyondtrust-remote-support-cve-2026-102764-42aac9912577) (SOCFortress, 2026-10-18 UTC) · **CVE:** CVE-2026-102764 |
| MITRE ATT&CK | T1078 Valid Accounts, T1021 Remote Services, T1021.001 Remote Desktop Protocol (analyst-mapped) |
| CVE | CVE-2026-102764 |
| Type | Behavioral |
| Platform / data source | Platform: Win · Data sources: `#event_simpleName=UserLogon`; sensor coverage and fields must be confirmed. |
| Recommended window | 24h–7d initially; repeat across retained history from August 29, 2026 |
| Query cost | low |
| Hit confidence | low; context and baseline review required |

## Description

If UNC5221 moved from the appliance into Windows endpoints using stored credentials, we expect network or RDP logons sourced from the appliance address.

## Query

```cql
// =====================================================================
// HUNT-ID   : CTI-20261019-socfortress-unc5221-02
// TITLE     : Investigate network and RDP logons from the appliance
// HYPOTHESIS: If UNC5221 moved from the appliance into Windows endpoints using stored credentials, we expect network or RDP logons sourced from the appliance address.
// ATT&CK    : T1078 Valid Accounts, T1021 Remote Services, T1021.001 Remote Desktop Protocol (analyst-mapped)
// SOURCE    : https://socfortress.medium.com/armory-castle-unc5221-exploitation-of-beyondtrust-remote-support-cve-2026-102764-42aac9912577
// AUTHOR    : krlplm
// =====================================================================
// [1] Scope to successful Windows authentication events.
#event_simpleName=UserLogon event_platform=Win
// [2] Keep raw network (3) and RDP (10) codes before enrichment.
| in(field="LogonType", values=["3","10"])
// PLACEHOLDER: replace with the appliance source IPv4 observed at endpoints; NOT an IOC.
// [3] Tie authentication to the locally identified appliance.
| RemoteAddressIP4="REPLACE_WITH_APPLIANCE_SOURCE_IPV4"
// [4] Summarize each host/account/source combination without losing aid.
| groupBy([aid, ComputerName, UserName, LogonDomain, RemoteAddressIP4, LogonType], function=[count(as=logons), min(@timestamp, as=firstSeen), max(@timestamp, as=lastSeen)], limit=max)
// [5] Make the start of observed activity readable in UTC.
| firstSeenUTC := formatTime("%Y-%m-%d %H:%M:%S", field=firstSeen, timezone="UTC")
// [6] Make the end of observed activity readable in UTC.
| lastSeenUTC := formatTime("%Y-%m-%d %H:%M:%S", field=lastSeen, timezone="UTC")
// [7] Prioritize repeated access while bounding output.
| sort(logons, order=desc, limit=500)
// [8] Preserve stable host/account columns and the observed interval.
| select([aid, ComputerName, UserName, LogonDomain, RemoteAddressIP4, LogonType, logons, firstSeenUTC, lastSeenUTC])
```

## Tuning / false positives

- Legitimate administration can originate from the appliance. Compare accounts, destination hosts and times with approved sessions and a pre-exposure baseline. Review unusual one-off logons too; no fan-out threshold is imposed.

## Validation

- Replace the IP placeholder. Remove stage [3] for a control. Confirm a known authorized appliance-originated logon records the expected address and raw logon type.
- Run the tag/platform-only control with `| fieldset()` and verify every referenced field in the Event Data Dictionary. Paste into Falcon over 1h to check syntax, then confirm a positive control and inspect runtime/cap warnings. These tenant checks were not run; this file received offline review only.

## Triage / next pivots

- Inspect raw UserLogon and UserLogonFailed2 events on each aid ±1h, then process trees and process-linked DNS/network/file activity. Compare destinations across the account. Confirm appliance origin with firewall/NAT and session audit records.

## Notes / limitations

- Type 10 supports the RDP mapping; type 3 does not establish a specific remote protocol. IPv4-only coverage misses IPv6. NAT, relays, delegation and endpoint-initiated support sessions may obscure appliance origin. A matching logon alone does not prove credential theft.
- Missing sensors, field population or policy-dependent telemetry can yield zero hits without excluding compromise. Enrich ComputerName from a verified tenant inventory lookup if absent.

---

Hunting lead, not a tuned detection. Validate in your Falcon tenant before alerting.
