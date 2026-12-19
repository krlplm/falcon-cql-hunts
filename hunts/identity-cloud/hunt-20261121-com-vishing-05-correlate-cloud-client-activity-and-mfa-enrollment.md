# Correlate cloud client activity and MFA enrollment

| Field | Value |
|---|---|
| Hunt ID | `CTI-20261121-com-vishing-05` |
| Category | Identity & cloud (`hunts/identity-cloud/`) |
| Date added | 2026-11-21 |
| Report / topic | Unit 42 — Dialing for Data: Inside the Com’s High-Profile Heists |
| Source | [Unit 42 — Dialing for Data: Inside the Com’s High-Profile Heists](https://unit42.paloaltonetworks.com/com-affiliate-vishing-attacks/) · **CVE:** n/a |
| MITRE ATT&CK | T1556.006, T1098.005, T1078.004 (analyst-mapped) |
| CVE | — |
| Type | Behavioral |
| Platform / data source | Platform: NG-SIEM · Data sources: `Identity and M365 audit logs†` |
| Recommended window | 7d |
| Query cost | medium |
| Hit confidence | low |

## Description

If a Com-affiliated actor used stolen sessions, identity logs will show the reported scripted Graph/python User-Agents and an MFA method registration (e.g. a Pixel 10a) for the same user in a short window.

## Query

```cql
// HUNT-ID: CTI-20261121-com-vishing-05
// TITLE: Correlate cloud client activity and MFA enrollment
// HYPOTHESIS: If a Com-affiliated actor used stolen sessions, identity logs will show the reported scripted Graph/python User-Agents and an MFA method registration (e.g. a Pixel 10a) for the same user in a short window.
// ATT&CK: T1556.006, T1098.005, T1078.004
// SOURCE: https://unit42.paloaltonetworks.com/com-affiliate-vishing-attacks/
// AUTHOR    : krlplm
// Scope and filter relevant telemetry, then present investigation pivots.
// VERIFY FIELD: #repo†, #Vendor†, event.action†, user.name†, user_agent.original†, device.name† and @timestamp in your parser.
// Replace both placeholder tags and action values with your actual identity/M365 schema.
#repo="IDENTITY_REPO" #Vendor="IDENTITY_VENDOR"
| user.name=*
// Fixed buckets are candidates, not proof that registration followed sign-in.
| window := @timestamp - (@timestamp % 1800000)
| case {
    user_agent.original=/(kiota-dotnet\/1\.17\.1|Microsoft\.Graph\.Client\/6\.2\.0|python-requests\/2\.34\.2|python-httpx)/i | kind := "client";
    event.action=/register.*(authentication|mfa|method)/i device.name=/^Pixel (10a|9 Pro XL)$/i | kind := "registration";
    *;
  }
| kind=*
| groupBy([user.name, window], function=[count(kind, distinct=true, as=kinds), collect([kind, event.action, user_agent.original, device.name, @timestamp], limit=50, separator=" | ")], limit=max)
| kinds=2
| table([user.name, window, kinds, kind, event.action, user_agent.original, device.name], limit=1000)
```

## Tuning / false positives

- Baseline the relevant systems, expected tools and traffic; refine exclusions by verified process and host identity.

## Validation

- Run a short-window telemetry control with filters removed and `fieldset()`; validate syntax and, where safe, a positive test in the tenant.

## Triage / next pivots

- Review the process tree by `aid` and Falcon process ID, associated DNS/network and file activity, and relevant account activity around the event.

## Notes / limitations

- Device names are low-fidelity context, not standalone IOCs. Check actual ordering and timestamps, including adjacent buckets; normalized aggregate output names vary.

---

Hunting lead, not a tuned detection. Validate in your Falcon tenant before alerting.
