# Review affected OAuth apps — NG-SIEM

| Field | Value |
|---|---|
| Hunt ID | `CTI-20261022-artex-02` |
| Category | Identity & cloud (`hunts/identity-cloud/`) |
| Date added | 2026-10-22 |
| Report / topic | Microsoft — Storm-0940 / ARTEX |
| Source | [Microsoft — AI-driven, large-scale nation-state campaign using ARTEX enables supply chain compromise](https://www.microsoft.com/en-us/security/blog/2026/10/21/storm-0940-uses-artex-agentic-ai-connectwise-supply-chain-compromise/) (2026-10-21) · **CVE:** n/a |
| MITRE ATT&CK | T1078.004 Valid Accounts: Cloud Accounts, T1195 Supply Chain Compromise |
| CVE | — |
| Type | IOC-based |
| Platform / data source | Platform: Cloud / NG-SIEM; endpoint platform n/a · Data sources: Entra service-principal sign-ins and Microsoft Graph audit logs† |
| Recommended window | October 1 onward; prioritize October 15 onward |
| Query cost | medium |
| Hit confidence | low |

## Description

If compromised application identities are used, sign-in or Graph records should reference a listed app ID.

## Query

```cql
// HUNT-ID: CTI-20261022-artex-02
// TITLE: Review affected OAuth apps — NG-SIEM
// HYPOTHESIS: If compromised application identities are used, sign-in or Graph records should reference a listed app ID.
// ATT&CK: T1078.004, T1195
// SOURCE: https://www.microsoft.com/en-us/security/blog/2026/10/21/storm-0940-uses-artex-agentic-ai-connectwise-supply-chain-compromise/
// AUTHOR    : krlplm
// VERIFY FIELD: #Vendor† and microsoft value in parser; scope correct repos.
#Vendor=microsoft
// VERIFY FIELD: AppId† must normalize app ID across sign-in/Graph records.
| in(field=AppId, values=["506e08f9-6e9a-4da4-942b-a099a03644ae","24205314-2b89-4e07-a2a4-579e898a5640","0de14c77-b9b0-4137-9360-34878a929827","c921256f-04a7-44e8-9b2a-69c33929ba19"], ignoreCase=true)
// VERIFY FIELD: @timestamp†, IPAddress†, ServicePrincipalId†, OperationName†, ResultType†.
// Keep successes and failures; app presence alone does not establish abuse.
| table([@timestamp, AppId, ServicePrincipalId, IPAddress, OperationName, ResultType], limit=1000)
```

## Tuning / false positives

- Authorized integrations will match. Compare source IPs with hunt 1 and expected vendor infrastructure; review outcomes separately. Do not restrict all review to known IPs.

## Validation

- Adapt every † field to the tenant parser, scope the correct repos, inspect `fieldset()`, and validate against known authorized application activity. Not executed against Falcon; static offline review only.

## Triage / next pivots

- Correlate tenant-specific application/service-principal IDs and time with Graph operations, new credentials, owners, consent, app-role assignments, privileged roles and mail/file access.

## Notes / limitations

- One intentionally cloud-only hunt: aid/ComputerName do not apply. IDs are from Microsoft’s four-app queries, not malicious application IDs by themselves. Adapt aliases before running; AppId may be ApplicationId. Every field is parser-dependent and marked †. Authentication does not prove data access/exfiltration.

---

Hunting lead, not a tuned detection. Validate in your Falcon tenant before alerting.
