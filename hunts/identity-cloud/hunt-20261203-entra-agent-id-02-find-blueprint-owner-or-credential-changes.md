# Find Blueprint owner or credential changes

| Field | Value |
|---|---|
| Hunt ID | `CTI-20261203-entra-agent-id-02` |
| Category | Identity & cloud (`hunts/identity-cloud/`) |
| Date added | 2026-12-03 |
| Report / topic | Qualys — Blueprint Inheritance Abuse in Entra Agent ID: A Hidden Attack Surface |
| Source | [Blueprint Inheritance Abuse in Entra Agent ID: A Hidden Attack Surface](https://blog.qualys.com/qualys-insights/2026/12/01/blueprint-inheritance-abuse-in-entra-agent-id-a-hidden-attack-surface) (Qualys, date not specified in supplied text) · **CVE:** n/a |
| MITRE ATT&CK | T1098.001, T1098.003 (analyst-mapped) |
| CVE | — |
| Type | Behavioral |
| Platform / data source | Platform: NG-SIEM · Data sources: NG-SIEM Entra audit logs |
| Recommended window | 7d |
| Query cost | medium |
| Hit confidence | medium |

## Description

An owner or credential added to an agentIdentityBlueprint or its principal can give control over its children.

## Query

```cql
// HUNT-ID: CTI-20261203-entra-agent-id-02
// TITLE: Find Blueprint owner or credential changes
// HYPOTHESIS: An owner or credential added to an agentIdentityBlueprint or its principal can give control over its children.
// ATT&CK: T1098.001, T1098.003 (analyst-mapped)
// SOURCE: https://blog.qualys.com/qualys-insights/2026/12/01/blueprint-inheritance-abuse-in-entra-agent-id-a-hidden-attack-surface
// AUTHOR    : krlplm
// VERIFY FIELD: #repo, #Vendor, event.dataset are placeholders; replace with tenant tags.
// VERIFY FIELD: event.action, target.type, target.id, modified_properties, user.name and source.ip† depend on the parser.
#repo=REPLACE_REPO #Vendor=REPLACE_VENDOR event.dataset=REPLACE_ENTRA_AUDIT_DATASET
// These Entra operation names are candidates; verify exact spelling and subtype representation in the tenant.
// Review fix: Entra logs "Update application – Certificates and secrets management " with a trailing space; allow \s* and add SP credentials.
| event.action=/^(Add owner to application|Add owner to service principal|Update application [–-] Certificates and secrets management|Add service principal credentials)\s*$/i
| target.type=/^agentIdentityBlueprint(Principal)?$/i
// Keep changes with enough context to investigate the actor and object.
| table([@timestamp, event.action, target.type, target.id, modified_properties, user.name, source.ip], limit=1000)
```

## Tuning / false positives

Review approved owner and credential changes and existing access.

## Validation

Use fieldset() and compare with controlled owner and credential additions.

## Triage / next pivots

Review the actor, request and object history and resolve the child-to-Blueprint relationship.

## Notes / limitations

Candidate operation names and object subtype fields† require verification; other credential operations may be missed.

---

Hunting lead, not a tuned detection. Validate in your Falcon tenant before alerting.
