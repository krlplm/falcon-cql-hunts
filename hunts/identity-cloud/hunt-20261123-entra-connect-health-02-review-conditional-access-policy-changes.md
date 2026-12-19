# Review conditional access policy changes

| Field | Value |
|---|---|
| Hunt ID | `CTI-20261123-entra-connect-health-02` |
| Category | Identity & cloud (`hunts/identity-cloud/`) |
| Date added | 2026-11-23 |
| Report / topic | Lalatendu Keshari Swain — Attackers Exploit Microsoft Entra Connect Health Flaw To Access Tenant Data |
| Source | [Attackers Exploit Microsoft Entra Connect Health Flaw To Access Tenant Data](https://lalatenduswain.medium.com/attackers-exploit-microsoft-entra-connect-health-flaw-to-access-tenant-data-9a547964df33) (Medium, 2026-11-23) · **CVE:** n/a |
| MITRE ATT&CK | T1556 Modify Authentication Process, T1484 Domain or Tenant Policy Modification (analyst-mapped) |
| CVE | — |
| Type | Behavioral |
| Platform / data source | Platform: Entra ID · Data sources: NG-SIEM Entra directory audit logs; `#Vendor`†, `#repo`† and parser fields† |
| Recommended window | 2026-07-23 onward, in chunks |
| Query cost | medium |
| Hit confidence | low |

## Description

If an adversary uses a compromised administrator after targeted phishing, Entra audit logs may show an unexpected conditional access policy creation, update or deletion.

## Query

```cql
// =====================================================================
// HUNT-ID   : CTI-20261123-entra-connect-health-02
// TITLE     : Review conditional access policy changes
// HYPOTHESIS: Compromised administrators may create, update or delete conditional access policies.
// ATT&CK    : T1556, T1484
// SOURCE    : https://lalatenduswain.medium.com/attackers-exploit-microsoft-entra-connect-health-flaw-to-access-tenant-data-9a547964df33
// AUTHOR    : krlplm
// =====================================================================
// VERIFY FIELD: #Vendor, #repo, event.dataset, event.action, event.outcome, user.name, target.policy.name, source.ip †; replace with actual tenant parser tags and fields.
// [1] Restrict the scan to the Entra audit feed and set the interval in the UI.
// VERIFY FIELD: #repo/event.dataset values below are placeholders †
#Vendor="microsoft" #repo="entra" event.dataset="entra.audit"
// [2] Find successful policy creation, modification and deletion operations.
// Entra operation names: 'Add/Update/Delete conditional access policy' - verify in the feed.
| event.action=/(add|create|update|delete|remove) conditional access policy/i
| event.outcome=/^success$/i
// [3] Group each initiator and target policy for change review.
| groupBy([user.name, target.policy.name, event.action], function=[count(as=events), min(@timestamp, as=firstSeen), max(@timestamp, as=lastSeen), collect([source.ip], limit=20, separator=" | ")], limit=max)
// [4] Present the actor, policy and observed times.
| table([user.name, target.policy.name, event.action, events, firstSeen, lastSeen, source.ip], limit=1000)
```

## Tuning / false positives

- Scheduled policy maintenance and automation are common; compare the initiator and policy changes with approved change records.

## Validation

- Test syntax, remove behavioral filters and use `fieldset()` to confirm the feed and fields; validate with an authorized test policy change.

## Triage / next pivots

- Inspect before-and-after policy values in the original audit event, related admin sign-ins and role assignments.

## Notes / limitations

- † Tags, fields and operation values vary by parser; extract the target policy from the original event if necessary. This identifies changes, not whether a policy was weakened. Times are epoch milliseconds.

---

Hunting lead, not a tuned detection. Validate in your Falcon tenant before alerting.
