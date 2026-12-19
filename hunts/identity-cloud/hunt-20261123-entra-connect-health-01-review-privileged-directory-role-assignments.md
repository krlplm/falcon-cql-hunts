# Review privileged directory role assignments

| Field | Value |
|---|---|
| Hunt ID | `CTI-20261123-entra-connect-health-01` |
| Category | Identity & cloud (`hunts/identity-cloud/`) |
| Date added | 2026-11-23 |
| Report / topic | Lalatendu Keshari Swain — Attackers Exploit Microsoft Entra Connect Health Flaw To Access Tenant Data |
| Source | [Attackers Exploit Microsoft Entra Connect Health Flaw To Access Tenant Data](https://lalatenduswain.medium.com/attackers-exploit-microsoft-entra-connect-health-flaw-to-access-tenant-data-9a547964df33) (Medium, 2026-11-23) · **CVE:** n/a |
| MITRE ATT&CK | T1098.003 Additional Cloud Roles (analyst-mapped) |
| CVE | — |
| Type | Behavioral |
| Platform / data source | Platform: Entra ID · Data sources: NG-SIEM Entra directory audit logs; `#Vendor`†, `#repo`† and parser fields† |
| Recommended window | 2026-07-23 onward, in chunks |
| Query cost | medium |
| Hit confidence | low |

## Description

If someone abuses intelligence about exposed administrators to gain privileges, Entra audit logs may show an unexpected assignment of a privileged directory role to an account.

## Query

```cql
// =====================================================================
// HUNT-ID   : CTI-20261123-entra-connect-health-01
// TITLE     : Review privileged directory role assignments
// HYPOTHESIS: Unexpected privileged role assignments may follow targeting of exposed administrators.
// ATT&CK    : T1098.003
// SOURCE    : https://lalatenduswain.medium.com/attackers-exploit-microsoft-entra-connect-health-flaw-to-access-tenant-data-9a547964df33
// AUTHOR    : krlplm
// =====================================================================
// VERIFY FIELD: #Vendor, #repo, event.dataset, event.action, event.outcome, user.name, target.user.name, target.role.name, source.ip †; replace with actual tenant parser tags and fields.
// [1] Scope to the tenant's Entra audit feed; set the historical interval in the UI.
// VERIFY FIELD: #repo/event.dataset values below are placeholders †
#Vendor="microsoft" #repo="entra" event.dataset="entra.audit"
// [2] Select successful role additions; verify operation and outcome values in the feed.
// Entra operation names: 'Add member to role', 'Add eligible member to role', PIM 'Add member to role completed (PIM activation)' - verify in the feed.
| event.action=/add (eligible )?member to role/i
| event.outcome=/^success$/i
// [3] Focus on high-impact roles; expand the list for the tenant.
| target.role.name=/^(Global Administrator|Company Administrator|Privileged Role Administrator|Hybrid Identity Administrator|Privileged Authentication Administrator|Security Administrator)$/i
// [4] Group the actor and recipient with the role for review.
| groupBy([user.name, target.user.name, target.role.name], function=[count(as=events), min(@timestamp, as=firstSeen), max(@timestamp, as=lastSeen), collect([source.ip, event.action], limit=20, separator=" | ")], limit=max)
// [5] Present the grouped evidence.
| table([user.name, target.user.name, target.role.name, events, firstSeen, lastSeen, source.ip, event.action], limit=1000)
```

## Tuning / false positives

- Approved provisioning and privileged identity management activations can be legitimate; compare with approval records and expand role names to match local terminology.

## Validation

- In NG-SIEM, test syntax over one hour, remove behavioral filters and use `fieldset()` to verify the feed and fields. Validate with an authorized test assignment.

## Triage / next pivots

- Review initiator sign-ins, recipient privilege history, approval records and subsequent directory changes around the event.

## Notes / limitations

- † Parser fields, operation values and tags must be verified; nested or multi-target records may require parser-specific extraction. Cloud events need no endpoint `aid` or `ComputerName`. First and last times are epoch milliseconds.

---

Hunting lead, not a tuned detection. Validate in your Falcon tenant before alerting.
