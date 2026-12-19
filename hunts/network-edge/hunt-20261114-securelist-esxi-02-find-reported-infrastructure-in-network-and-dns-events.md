# Find reported infrastructure in network and DNS events

| Field | Value |
|---|---|
| Hunt ID | `CTI-20261114-securelist-esxi-02` |
| Category | Network & edge (`hunts/network-edge/`) |
| Date added | 2026-11-14 |
| Report / topic | Securelist — BlackNevas-related virtualization intrusion |
| Source | [Ransomware at the hypervisor layer: how attackers use ESXi and vCenter features for malicious purposes](https://securelist.com/esxi-ransomware/121959/) (publication date not stated) · **CVE:** n/a |
| MITRE ATT&CK | T1572 Protocol Tunneling; T1090.001 Proxy: Internal Proxy (analyst-mapped) |
| CVE | — |
| Type | IOC-based |
| Platform / data source | Platform: Win / Mac / Lin · Data sources: `#event_simpleName=DnsRequest / NetworkConnectIP4` |
| Recommended window | 30d |
| Query cost | low |
| Hit confidence | medium |

## Description

If a monitored host resolves the reported Ligolo-ng domain or connects to incident infrastructure, we expect DNS or IPv4 matches.

## Query

```cql
// =====================================================================
// HUNT-ID   : CTI-20261114-securelist-esxi-02
// TITLE     : Find reported infrastructure in network and DNS events
// HYPOTHESIS: If a monitored host resolves the reported Ligolo-ng domain or connects to incident infrastructure, we expect DNS or IPv4 matches.
// ATT&CK    : T1572 Protocol Tunneling; T1090.001 Proxy: Internal Proxy (analyst-mapped)
// SOURCE    : https://securelist.com/esxi-ransomware/121959/
// AUTHOR    : krlplm
// =====================================================================
// Separate DNS and connection indicators within a scoped event sweep.
#event_simpleName=/^(DnsRequest|NetworkConnectIP4)$/
// Match the source domain and all four source addresses.
| case {
    DomainName=/^api\.cloudvflare\.com\.?$/i | hit := "ligolo-domain";
    in(field=RemoteAddressIP4, values=["45.149.154.135","91.92.242.121","31.41.33.212","188.240.57.94"]) | hit := "ipv4";
    *;
  }
// Keep only IOC matches without a ComputerName presence requirement.
| hit=*
// Retain process context for endpoint attribution.
| table([@timestamp, aid, ComputerName, #event_simpleName, ContextProcessId, hit, DomainName, RemoteAddressIP4, RemotePort], limit=1000)
```

## Tuning / false positives

- Validate timing and ownership of potentially reassigned IP infrastructure. Tune only after process attribution.

## Validation

- Test syntax in Falcon over 1h. Remove the match/behavior stages, retain event/platform scope, and run `fieldset()` to confirm every referenced field and telemetry availability. Verify a known historical positive or an authorized lab reproduction, then review volume and truncation warnings. These checks have not been run here.

## Triage / next pivots

- Resolve process ancestry on aid + TargetProcessId; link ContextProcessId to TargetProcessId on the same aid. Review DNS, connections, file writes and logons ±1h, then confirm user and authorization.

## Notes / limitations

- 45.149.154.135 is remote-agent C2; the other three IPs were portal-access sources, so outbound endpoint coverage may miss their primary role. Search ingress portal/SSO/authentication logs too. Unsensored VCSA tunnel activity requires external flow/DNS/proxy logs.

---

Hunting lead, not a tuned detection. Validate in your Falcon tenant before alerting.
