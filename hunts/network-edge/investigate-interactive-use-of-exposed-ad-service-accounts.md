# Investigate interactive use of exposed AD service accounts

| Field | Value |
|---|---|
| Hunt ID | `CTI-20261019-socfortress-unc5221-03` |
| Category | Network & edge (`hunts/network-edge/`) |
| Date added | 2026-10-19 |
| Report / topic | SOCFortress — Armory Castle (UNC5221) Exploitation of BeyondTrust Remote Support (CVE-2026–102764) |
| Source | [Armory Castle (UNC5221) Exploitation of BeyondTrust Remote Support (CVE-2026–102764)](https://socfortress.medium.com/armory-castle-unc5221-exploitation-of-beyondtrust-remote-support-cve-2026-102764-42aac9912577) (SOCFortress, 2026-10-18 UTC) · **CVE:** CVE-2026-102764 |
| MITRE ATT&CK | T1078.002 Domain Accounts, T1021.001 Remote Desktop Protocol (analyst-mapped) |
| CVE | CVE-2026-102764 |
| Type | Behavioral |
| Platform / data source | Platform: Win · Data sources: `#event_simpleName=UserLogon`; sensor coverage and fields must be confirmed. |
| Recommended window | 24h–7d initially; repeat across retained history from August 29, 2026 |
| Query cost | low |
| Hit confidence | low; context and baseline review required |

## Description

If UNC5221 reused exposed AD service-account credentials, we expect unexpected interactive or RDP logons by those accounts after the exposure window began.

## Query

```cql
// =====================================================================
// HUNT-ID   : CTI-20261019-socfortress-unc5221-03
// TITLE     : Investigate interactive use of exposed AD service accounts
// HYPOTHESIS: If UNC5221 reused exposed AD service-account credentials, we expect unexpected interactive or RDP logons by those accounts after the exposure window began.
// ATT&CK    : T1078.002 Domain Accounts, T1021.001 Remote Desktop Protocol (analyst-mapped)
// SOURCE    : https://socfortress.medium.com/armory-castle-unc5221-exploitation-of-beyondtrust-remote-support-cve-2026-102764-42aac9912577
// AUTHOR    : krlplm
// =====================================================================
// [1] Scope to successful Windows logons; use bounded UI intervals from the exposure date.
#event_simpleName=UserLogon event_platform=Win
// [2] Select interactive (2), RDP (10), and cached interactive (11), atypical for many service accounts.
| in(field="LogonType", values=["2","10","11"])
// PLACEHOLDERS: populate from the actual exposed credential inventory; these are NOT IOCs.
// [3] Match observed username forms case-insensitively; expand for every exposed account.
| in(field="UserName", values=["REPLACE_WITH_EXPOSED_SAM_NAME","REPLACE_WITH_EXPOSED_DOMAIN_QUALIFIED_NAME","REPLACE_WITH_EXPOSED_UPN"], ignoreCase=true)
// [4] Display UTC for comparison with support sessions and credential rotation.
| timeUTC := formatTime("%Y-%m-%d %H:%M:%S", field=@timestamp, timezone="UTC")
// [5] Preserve individual events because even one unexpected session warrants review.
| table([@timestamp, timeUTC, aid, ComputerName, UserName, UserSid, LogonDomain, LogonType, RemoteAddressIP4], limit=1000)
```

## Tuning / false positives

- Some service accounts legitimately support maintenance sessions. Compare permitted logon types, sources and change tickets. Validate LogonDomain/UserSid against exposed domain accounts to distinguish similarly named local accounts. Do not assume a svc naming convention.

## Validation

- Populate the inventory-based account list with actual observed forms. Remove stages [2]–[3] for a control, then remove only [2] to confirm baseline account activity. Validate against an existing authorized maintenance logon.
- Run the tag/platform-only control with `| fieldset()` and verify every referenced field in the Event Data Dictionary. Paste into Falcon over 1h to check syntax, then confirm a positive control and inspect runtime/cap warnings. These tenant checks were not run; this file received offline review only.

## Triage / next pivots

- Review the account across hosts, including type 3 and failed logons. Compare pre-August-29 activity with post-exposure behavior and rotation times. Inspect PR2 activity on hit hosts ±1h and pivot through aid plus Falcon process IDs to DNS/network/file events. Correlate with DC authentication and identity logs.

## Notes / limitations

- Review retained history from August 29, 2026, not just public disclosure on October 16. This selects unexpected logon types; novelty requires baseline comparison. It misses network-only abuse, application access-key use and events outside retention. RDP mapping applies only to type 10.
- Missing sensors, field population or policy-dependent telemetry can yield zero hits without excluding compromise. Enrich ComputerName from a verified tenant inventory lookup if absent.

---

Hunting lead, not a tuned detection. Validate in your Falcon tenant before alerting.
