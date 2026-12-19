# Find remote logons with reported computer names

| Field | Value |
|---|---|
| Hunt ID | `CTI-20261201-cyberav3ngers-02` |
| Category | Network & edge (`hunts/network-edge/`) |
| Date added | 2026-12-01 |
| Report / topic | Unit 42 — The Evolution of CyberAv3ngers Water and Wastewater Systems Targeting |
| Source | [The Evolution of CyberAv3ngers Water and Wastewater Systems Targeting](https://unit42.paloaltonetworks.com/cyberav3ngers-ics-attacks/) (Unit 42, 2026-11-30) · **CVE:** n/a |
| MITRE ATT&CK | T1021.001 Remote Desktop Protocol (analyst-mapped) |
| CVE | — |
| Type | IOC-based |
| Platform / data source | Platform: Win · Data sources: `#event_simpleName=UserLogon`, `UserLogonFailed2`; workstation field availability varies |
| Recommended window | 30d |
| Query cost | medium |
| Hit confidence | low |

## Description

If a reported TGR-STA-1128 computer name is supplied as a source workstation during remote authentication, a successful or failed Windows remote logon may record that name.

## Query

```cql
// =====================================================================
// HUNT-ID   : CTI-20261201-cyberav3ngers-02
// TITLE     : Find remote logons with reported computer names
// HYPOTHESIS: A reported actor name appears as the source workstation on a remote logon.
// ATT&CK    : T1021.001
// SOURCE    : https://unit42.paloaltonetworks.com/cyberav3ngers-ics-attacks/
// AUTHOR    : krlplm
// =====================================================================
// [1] Include successful and failed Windows authentication events.
in(field=#event_simpleName, values=["UserLogon","UserLogonFailed2"]) event_platform=Win
// [2] Focus on network and remote-interactive logons; type 3 is not proof of RDP.
| in(field="LogonType", values=["3","10"])
// VERIFY FIELD: WorkstationName† in Event Data Dictionary for both event types; source workstation population is tenant-dependent.
// [3] Compare reported computer names case-insensitively as a tentative pivot.
| in(field="WorkstationName", values=["DESKTOP-BOE5MUC","WIN-UIFT12B70G4","WIN-BB892MB2CEH","WIN-H1H07MIVESP"], ignoreCase=true)
// [4] Retain outcome, source and target context for verification.
| table([@timestamp, aid, ComputerName, #event_simpleName, UserName, LogonType, RemoteAddressIP4, WorkstationName, Status, SubStatus], limit=1000)
```

## Tuning / false positives

- Names are reusable and can be spoofed; confirm with source address, authentication logs and timing. Type 3 includes non-RDP activity.

## Validation

- Run each event-only control with `fieldset()` and confirm `WorkstationName`† and `LogonType` are populated; test with an authorized remote logon. The query has not been run in a tenant.

## Triage / next pivots

- Inspect Windows security or identity logs for the source workstation and remote IP, then review target logons and process activity around the event.

## Notes / limitations

- `WorkstationName`† is unconfirmed in these Falcon events. The source primarily reports server certificate, SMB and industrial identity names; the operator name came from a lock screen, not a demonstrated logon to a victim. A missing name or field yields no match.

---

Hunting lead, not a tuned detection. Validate in your Falcon tenant before alerting.
