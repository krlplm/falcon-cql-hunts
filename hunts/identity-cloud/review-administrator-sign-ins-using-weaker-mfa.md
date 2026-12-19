# Review administrator sign-ins using weaker MFA

| Field | Value |
|---|---|
| Hunt ID | `CTI-20261123-entra-connect-health-03` |
| Category | Identity & cloud (`hunts/identity-cloud/`) |
| Date added | 2026-11-23 |
| Report / topic | Lalatendu Keshari Swain — Attackers Exploit Microsoft Entra Connect Health Flaw To Access Tenant Data |
| Source | [Attackers Exploit Microsoft Entra Connect Health Flaw To Access Tenant Data](https://lalatenduswain.medium.com/attackers-exploit-microsoft-entra-connect-health-flaw-to-access-tenant-data-9a547964df33) (Medium, 2026-11-23) · **CVE:** n/a |
| MITRE ATT&CK | T1078.004 Cloud Accounts, T1557 Adversary-in-the-Middle, T1111 Multi-Factor Authentication Interception (analyst-mapped) |
| CVE | — |
| Type | Behavioral |
| Platform / data source | Platform: Entra ID · Data sources: NG-SIEM Entra sign-in logs; `#Vendor`†, `#repo`† and parser fields†; privileged and technical-contact account inventory |
| Recommended window | 2026-07-23 onward, in chunks |
| Query cost | medium |
| Hit confidence | low |

## Description

If a reverse-proxy phishing lure succeeds against an exposed administrator, successful sign-ins may use phone, SMS or push authentication and appear from an unfamiliar location (this query stacks the phishable-method sign-ins; compare country/ASN against each admin's pre-2026-07-23 baseline by hand).

## Query

```cql
// =====================================================================
// HUNT-ID   : CTI-20261123-entra-connect-health-03
// TITLE     : Review administrator sign-ins using weaker MFA
// HYPOTHESIS: Targeted administrators may successfully sign in using phishable MFA from unfamiliar locations.
// ATT&CK    : T1078.004, T1557, T1111
// SOURCE    : https://lalatenduswain.medium.com/attackers-exploit-microsoft-entra-connect-health-flaw-to-access-tenant-data-9a547964df33
// AUTHOR    : krlplm
// =====================================================================
// VERIFY FIELD: #Vendor, #repo, event.dataset, event.outcome, user.name, source.ip, source.geo.country_name, source.as.number, authentication.method †; replace with actual tenant parser tags and fields.
// [1] Restrict to sign-in data; set the historical interval in the UI.
// VERIFY FIELD: #repo/event.dataset values below are placeholders †
#Vendor="microsoft" #repo="entra" event.dataset="entra.signin"
// [2] Select successful sign-ins with methods described as phishable in the article.
| event.outcome=/^success$/i
| authentication.method=/(sms|text message|phone call|voice call|push)/i
// [3] Stack by account, location, network and method for comparison with the account inventory and baseline.
| groupBy([user.name, source.geo.country_name, source.as.number, authentication.method], function=[count(as=events), min(@timestamp, as=firstSeen), max(@timestamp, as=lastSeen), collect([source.ip], limit=20, separator=" | ")], limit=max)
// [4] Present candidates for manual account and baseline review.
| table([user.name, source.geo.country_name, source.as.number, authentication.method, events, firstSeen, lastSeen, source.ip], limit=1000)
```

## Tuning / false positives

- Restrict results to historical privileged and exposed contact accounts using the authoritative inventory. Compare country and ASN with a prior per-user baseline; travel, VPNs and mobile networks can be legitimate.

## Validation

- Test syntax and use `fieldset()` on the unfiltered feed. Check known successful sign-ins and the parser's authentication-method values and array handling.

## Triage / next pivots

- Inspect original sign-in details, IP history, authentication steps and subsequent audit changes; investigate suspicious sessions in identity tooling.

## Notes / limitations

- † Tags and all third-party fields require verification. This query does not establish novelty, token reuse, interception or compromise, and misses unfamiliar sign-ins using other methods. Authentication methods may be nested or absent. Times are epoch milliseconds.

---

Hunting lead, not a tuned detection. Validate in your Falcon tenant before alerting.
