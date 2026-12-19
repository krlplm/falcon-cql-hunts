# Review administrator credential and MFA changes

| Field | Value |
|---|---|
| Hunt ID | `CTI-20261123-entra-connect-health-04` |
| Category | Identity & cloud (`hunts/identity-cloud/`) |
| Date added | 2026-11-23 |
| Report / topic | Lalatendu Keshari Swain — Attackers Exploit Microsoft Entra Connect Health Flaw To Access Tenant Data |
| Source | [Attackers Exploit Microsoft Entra Connect Health Flaw To Access Tenant Data](https://lalatenduswain.medium.com/attackers-exploit-microsoft-entra-connect-health-flaw-to-access-tenant-data-9a547964df33) (Medium, 2026-11-23) · **CVE:** n/a |
| MITRE ATT&CK | T1098 Account Manipulation, T1098.005 Device Registration, T1656 Impersonation (analyst-mapped) |
| CVE | — |
| Type | Behavioral |
| Platform / data source | Platform: Entra ID · Data sources: NG-SIEM Entra directory audit logs; `#Vendor`†, `#repo`† and parser fields†; admin inventory and helpdesk records |
| Recommended window | 2026-07-23 onward, in chunks |
| Query cost | medium |
| Hit confidence | low |

## Description

If an attacker convinces helpdesk staff to reset an exposed administrator's credentials, audit logs may show a password reset or MFA method change for that administrator near the helpdesk interaction.

## Query

```cql
// =====================================================================
// HUNT-ID   : CTI-20261123-entra-connect-health-04
// TITLE     : Review administrator credential and MFA changes
// HYPOTHESIS: A helpdesk pretext may precede an administrator password reset or MFA method change.
// ATT&CK    : T1098, T1098.005, T1656
// SOURCE    : https://lalatenduswain.medium.com/attackers-exploit-microsoft-entra-connect-health-flaw-to-access-tenant-data-9a547964df33
// AUTHOR    : krlplm
// =====================================================================
// VERIFY FIELD: #Vendor, #repo, event.dataset, event.action, event.outcome, user.name, target.user.name, source.ip †; replace with actual tenant parser tags and fields.
// [1] Restrict to directory audit data; set the historical interval in the UI.
// VERIFY FIELD: #repo/event.dataset values below are placeholders †
#Vendor="microsoft" #repo="entra" event.dataset="entra.audit"
// [2] Select successful password resets and authentication-method registration changes.
// Entra operation names include 'Reset user password', 'Reset password (by admin)', 'Change user password', 'User/Admin registered security info', 'User/Admin deleted security info', 'Update user' (StrongAuthenticationMethod) - verify in the feed.
| event.action=/(reset (user )?password|change user password|password reset|(registered|deleted|updated|changed) security info|(add|register|update|delete|remove) (an )?authentication method)/i
| event.outcome=/^success$/i
// [3] Preserve individual event times for comparison with helpdesk records and IP history.
| table([@timestamp, user.name, target.user.name, event.action, source.ip], limit=1000)
```

## Tuning / false positives

- Restrict targets to the historical administrator inventory; routine self-service resets and approved enrollment are expected. Compare the timestamp with helpdesk tickets and the source IP with prior activity.

## Validation

- Test syntax and `fieldset()` on the unfiltered feed; verify operation labels with an authorized test reset and method change.

## Triage / next pivots

- Verify the request with the account owner and helpdesk, then review preceding sign-ins, source IP history and subsequent privileged changes.

## Notes / limitations

- † Tags and fields are parser-dependent. The query does not correlate helpdesk interactions or establish that an IP is unfamiliar. T1098.005 applies to relevant device-registration changes, not every password reset or MFA method change; T1656 requires evidence of impersonation.

---

Hunting lead, not a tuned detection. Validate in your Falcon tenant before alerting.
