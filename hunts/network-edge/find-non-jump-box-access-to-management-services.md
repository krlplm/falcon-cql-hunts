# Find non-jump-box access to management services

| Field | Value |
|---|---|
| Hunt ID | `CTI-20261020-systemweakness-02` |
| Category | Network & edge (`hunts/network-edge/`) |
| Date added | 2026-10-20 |
| Report / topic | System Weakness — PAN-OS authenticated code injection |
| Source | [CVE-2026–0322: The PAN-OS Zero-Day That Turns an Admin Login Into Root on the Firewall](https://systemweakness.com/cve-2026-0322-the-pan-os-zero-day-that-turns-an-admin-login-into-root-on-the-firewall-bc732f4bc81a) (System Weakness / Sohan Kanna, information as of 2026-10-15) · **CVE:** CVE-2026-0322 |
| MITRE ATT&CK | T1078 Valid Accounts; T1021.004 Remote Services: SSH (analyst-mapped) |
| CVE | CVE-2026-0322 |
| Type | Behavioral |
| Platform / data source | Platform: Win / Mac / Lin · Data sources: `NetworkConnectIP4` |
| Recommended window | 7d |
| Query cost | low |
| Hit confidence | medium for policy deviation; low for malicious activity |

## Description

If a managed host bypassed the approved jump-box access policy, we expect TCP 443 or 22 connections to a management IP from another host.

## Query

```cql
// =====================================================================
// HUNT-ID   : CTI-20261020-systemweakness-02
// TITLE     : Find non-jump-box access to management services
// HYPOTHESIS: If a managed host bypassed the approved jump-box access policy, we expect TCP 443 or 22 connections to a management IP from another host.
// ATT&CK    : T1078 Valid Accounts; T1021.004 Remote Services: SSH (analyst-mapped)
// SOURCE    : https://systemweakness.com/cve-2026-0322-the-pan-os-zero-day-that-turns-an-admin-login-into-root-on-the-firewall-bc732f4bc81a
// AUTHOR    : krlplm
// =====================================================================
// [1] Source-side endpoint evidence of management-plane access.
#event_simpleName=NetworkConnectIP4
// [2] ANALYST-FILL PLACEHOLDERS, NOT IOCs: replace with actual management IPv4 addresses.
| in(field=RemoteAddressIP4, values=["<PLACEHOLDER_FIREWALL_MGMT_IPV4>","<PLACEHOLDER_PANORAMA_MGMT_IPV4>"])
// [3] Standard HTTPS/SSH service ports are behavioral logic, not report IOCs.
| in(field=RemotePort, values=["443","22"])
// [4] Keep TCP to avoid unrelated protocols on those port numbers.
| Protocol=6
// [5] ANALYST-FILL PLACEHOLDER, NOT IOC: replace with the approved jump box aid(s).
// Allowlist by aid (always present) rather than ComputerName, which may be unpopulated on network events.
| !in(field=aid, values=["<PLACEHOLDER_APPROVED_JUMPBOX_AID>"])
// [6] Retain host and process linkage for identity and authentication pivots.
| table([@timestamp, aid, ComputerName, event_platform, LocalAddressIP4, LocalPort, RemoteAddressIP4, RemotePort, ContextProcessId], limit=1000)
```

## Tuning / false positives

- Fill all placeholders before running. Extend the explicit aid allowlist for approved automation or additional jump boxes after review; adjust ports if management services use alternatives.

## Validation

- Run tag-only controls and `fieldset()`. After filling IPs, remove stage [5] temporarily and verify known jump-box activity; compare a known authorized test connection from another managed host.

## Triage / next pivots

- Resolve process/user through aid + ContextProcessId → PR2.TargetProcessId. Inspect parent tree and logons ±1h; correlate appliance authentication using the source IP seen by the firewall, accounting for NAT.

## Notes / limitations

- A connection establishes no successful login or credential abuse. ATT&CK IDs are hypotheses. The jump box is allowlisted by aid; resolve hostnames afterwards through a tenant-verified aid inventory. PAN-OS system/config logs are not endpoint telemetry.

---

Hunting lead, not a tuned detection. Validate in your Falcon tenant before alerting.
