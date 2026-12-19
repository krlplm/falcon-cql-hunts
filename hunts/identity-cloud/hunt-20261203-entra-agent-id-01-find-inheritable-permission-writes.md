# Find inheritable permission writes

| Field | Value |
|---|---|
| Hunt ID | `CTI-20261203-entra-agent-id-01` |
| Category | Identity & cloud (`hunts/identity-cloud/`) |
| Date added | 2026-12-03 |
| Report / topic | Qualys — Blueprint Inheritance Abuse in Entra Agent ID: A Hidden Attack Surface |
| Source | [Blueprint Inheritance Abuse in Entra Agent ID: A Hidden Attack Surface](https://blog.qualys.com/qualys-insights/2026/12/01/blueprint-inheritance-abuse-in-entra-agent-id-a-hidden-attack-surface) (Qualys, date not specified in supplied text) · **CVE:** n/a |
| MITRE ATT&CK | T1098.003 (analyst-mapped) |
| CVE | — |
| Type | Behavioral |
| Platform / data source | Platform: NG-SIEM · Data sources: NG-SIEM Graph activity and Entra audit logs |
| Recommended window | 7d |
| Query cost | medium |
| Hit confidence | medium |

## Description

A Graph write to a Blueprint’s inheritablePermissions endpoint or an audit modification of that property may declare permissions for its children.

## Query

```cql
// HUNT-ID: CTI-20261203-entra-agent-id-01
// TITLE: Find inheritable permission writes
// HYPOTHESIS: A Graph write to a Blueprint’s inheritablePermissions endpoint or an audit modification of that property may declare permissions for its children.
// ATT&CK: T1098.003 (analyst-mapped)
// SOURCE: https://blog.qualys.com/qualys-insights/2026/12/01/blueprint-inheritance-abuse-in-entra-agent-id-a-hidden-attack-surface
// AUTHOR    : krlplm
// VERIFY FIELD: #repo, #Vendor, event.dataset are placeholders; replace with actual tags.
// VERIFY FIELD: http.request.method, url.path, target.type, modified_properties, event.action, user.name and source.ip† depend on the parser.
#repo=REPLACE_REPO #Vendor=REPLACE_VENDOR event.dataset=/^(REPLACE_GRAPH_DATASET|REPLACE_ENTRA_AUDIT_DATASET)$/
// Graph writes and audit property changes are alternative telemetry paths.
| case {
    http.request.method=/^(POST|PATCH|PUT)$/i url.path=/\/microsoft\.graph\.agentIdentityBlueprint\/inheritablePermissions(\/|$)/i | hit := "Graph write";
    target.type=/agentIdentityBlueprint/i modified_properties=/inheritablePermissions/i | hit := "audit property";
    *;
  }
// Keep candidate policy changes for review.
| hit=*
| table([@timestamp, event.dataset, event.action, http.request.method, url.path, target.type, modified_properties, user.name, source.ip, hit], limit=1000)
```

## Tuning / false positives

Review authorized permission changes and inspect added scopes.

## Validation

Map fields with fieldset() and compare to a controlled Blueprint policy change.

## Triage / next pivots

Review the actor, request and object history and resolve the child-to-Blueprint relationship.

## Notes / limitations

Exact Agent ID audit operation names are not supplied by the source; audit property and Graph URI availability are parser-dependent.

---

Hunting lead, not a tuned detection. Validate in your Falcon tenant before alerting.
