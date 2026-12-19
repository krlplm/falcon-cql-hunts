# Review Check Point management operations

| Field | Value |
|---|---|
| Hunt ID | `CTI-20261204-rejetto-hfs-03` |
| Category | Network & edge (`hunts/network-edge/`) |
| Date added | 2026-12-04 |
| Report / topic | Medium — Hackers Exploit Rejetto HFS Vulnerability |
| Source | [Medium — Hackers Exploit Rejetto HFS Vulnerability](https://aladeloye.medium.com/hackers-exploit-rejetto-hfs-vulnerability-to-target-firewall-management-systems-across-22-fcbad12407e4) · **CVE:** CVE-2026-61500, CVE-2026-16232 |
| MITRE ATT&CK | T1190 Exploit Public-Facing Application; T1562.004 Disable or Modify System Firewall (analyst-mapped) |
| CVE | CVE-2026-16232, CVE-2026-61500 |
| Type | Behavioral |
| Platform / data source | Platform: NG-SIEM · Data sources: Check Point management audit logs† |
| Recommended window | 7d |
| Query cost | medium |
| Hit confidence | low |

## Description

If the reported SmartConsole bypass was used against a management server, audit logs may show an unexpected administrator login, database copy, certificate creation or policy removal.

## Query

```cql
// HUNT-ID: CTI-20261204-rejetto-hfs-03
// TITLE: Review Check Point management operations
// HYPOTHESIS: If the reported SmartConsole bypass was used against a management server, audit logs may show an unexpected administrator login, database copy, certificate creation or policy removal.
// ATT&CK: T1190 Exploit Public-Facing Application; T1562.004 Disable or Modify System Firewall (analyst-mapped)
// SOURCE: https://aladeloye.medium.com/hackers-exploit-rejetto-hfs-vulnerability-to-target-firewall-management-systems-across-22-fcbad12407e4
// AUTHOR    : krlplm
// VERIFY FIELD: #repo, #Vendor, event.dataset, event.action†, user.name†, source.ip†, event.outcome† and message† are placeholders; map actual Check Point audit action values.
#repo=<checkpoint_repo> #Vendor=<checkpoint_vendor> event.dataset=<checkpoint_management_dataset>
// Generic operation keywords require local mapping and allowlisting of approved sources.
| event.action=/(login|logon|database.{0,30}cop|certificate.{0,30}creat|polic.{0,30}(remov|delet))/i
// Review fix: drop known admin workstations/jump hosts so logins from unexpected sources stand out (placeholder CIDRs).
| !cidr(source.ip, subnet=["<admin_cidr_1>", "<admin_cidr_2>"])
| table([@timestamp, user.name, source.ip, event.action, event.outcome, message], limit=1000)
```

## Tuning / false positives

Action names vary; this is an investigative candidate query, not proof of authentication bypass.

## Validation

Check event availability and parser mappings with `fieldset()`; remove the most restrictive predicate to confirm baseline telemetry.

## Triage / next pivots

Review matching raw events, actor or process lineage, and related authentication, file and network activity around the hit.

## Notes / limitations

A matching event is a lead, not proof of exploitation; collection, retention, process attribution and parser coverage vary.

---

Hunting lead, not a tuned detection. Validate in your Falcon tenant before alerting.
