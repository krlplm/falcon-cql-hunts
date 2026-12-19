# Detect updater-like processes connecting on reported ports (behavioral)

| Field | Value |
|---|---|
| Hunt ID | `CTI-20261215-netresec-04` |
| Category | Windows (`hunts/windows/`) |
| Date added | 2026-12-15 |
| Report / topic | NETRESEC — Detecting SilabRAT / SnappyClient C2 Traffic |
| Source | [Detecting SilabRAT / SnappyClient C2 Traffic](https://www.netresec.com/?page=Blog&month=2026-12&post=Detecting-SilabRAT-SnappyClient-C2-Traffic) (NETRESEC, 2026-12-14) · **CVE:** n/a |
| MITRE ATT&CK | T1095 Non-Application Layer Protocol; T1571 Non-Standard Port (analyst-mapped) |
| CVE | — |
| Type | Behavioral |
| Platform / data source | Platform: Win · Data sources: `#event_simpleName=NetworkConnectIP4`, `#event_simpleName=ProcessRollup2` |
| Recommended window | 24h initially |
| Query cost | high |
| Hit confidence | low |

## Description

If a SnappyClient-related updater-like executable runs from a user-writable location and connects externally on a reported control or data port, linked process and network events may reveal it.

## Query

```cql
// =====================================================================
// HUNT-ID   : CTI-20261215-netresec-04
// TITLE     : Detect updater-like processes connecting on reported ports (behavioral)
// HYPOTHESIS: A user-writable updater-like process connects externally on a reported TCP port.
// ATT&CK    : T1095, T1571 (analyst-mapped)
// SOURCE    : https://www.netresec.com/?page=Blog&month=2026-12&post=Detecting-SilabRAT-SnappyClient-C2-Traffic
// AUTHOR    : krlplm
// =====================================================================
// [1] Restrict to outbound TCP and ports described for control or data sessions.
#event_simpleName=NetworkConnectIP4 event_platform=Win Protocol=6
| in(field=RemotePort, values=["3333", "3334", "80", "443"])
// [2] Remove common non-public destinations; this is behavioral logic, not report IOCs.
| !cidr(RemoteAddressIP4, subnet=["10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16", "127.0.0.0/8", "169.254.0.0/16", "100.64.0.0/10", "224.0.0.0/4"])
// [3] Attribute to a process with a sample-inspired name and a generic user-writable path.
| join(query={#event_simpleName=ProcessRollup2 event_platform=Win | FileName=/^(updater[.]exe|setup_version[^.]*([.][^.]+)*[.]exe)$/i | regex(regex="[^A-Za-z0-9](Users[^A-Za-z0-9].*[^A-Za-z0-9](AppData|Downloads|Desktop)|Users[^A-Za-z0-9]Public|ProgramData|Windows[^A-Za-z0-9]Temp)[^A-Za-z0-9]", field=ImageFileName, flags="i") | tail(10000)}, field=[aid, ContextProcessId], key=[aid, TargetProcessId], include=[FileName, ImageFileName, CommandLine, ParentBaseFileName, TargetProcessId, SHA256HashData], mode=inner)
// [4] Retain recent connections and enrich the tenant label.
| tail(10000)
| EventTime := formattime("%Y-%m-%dT%H:%M:%S.%L", field=@timestamp, timezone="UTC")
| join(query={#data_source_name=cid_name | groupBy([cid], function=selectLast(name), limit=max)}, field=[cid], include=[name], mode=left)
| table([EventTime, name, cid, aid, #event_simpleName, ComputerName, UserName, DomainName, RemoteAddressIP4, RemotePort, LocalAddressIP4, LocalPort, Protocol, ContextProcessId, FileName, ImageFileName, CommandLine, ParentBaseFileName, TargetProcessId, SHA256HashData], limit=10000)
```

## Tuning / false positives

- Common updaters use ports 80 and 443; prioritize 3333/3334 and review known deployment tools, process path, signer and destination before adding narrowly scoped exclusions. This does not measure port rarity.

## Validation

- Check syntax in Falcon over 1h; run network and process event-only controls and inspect fields with `fieldset()`. Test correlation with an authorized updater-like process on a test host if available.

## Triage / next pivots

- Inspect the process tree and signature, then pivot on `aid` and `ContextProcessId` to DNS, other network connections and file writes; review nearby logons.

## Notes / limitations

- The names are sample-inspired behavioral patterns and paths are generic, not additional report IOCs. The report does not claim the sample was unsigned or ran from these paths. Inner joins miss processes without a matching process event in the search window; subquery and result caps can truncate matches. Host and user fields may be absent on network events. Zero results can reflect missing telemetry.

---

Hunting lead, not a tuned detection. Validate in your Falcon tenant before alerting.
