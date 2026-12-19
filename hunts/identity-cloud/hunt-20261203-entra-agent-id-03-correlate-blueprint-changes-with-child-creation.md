# Correlate Blueprint changes with child creation

| Field | Value |
|---|---|
| Hunt ID | `CTI-20261203-entra-agent-id-03` |
| Category | Identity & cloud (`hunts/identity-cloud/`) |
| Date added | 2026-12-03 |
| Report / topic | Qualys — Blueprint Inheritance Abuse in Entra Agent ID: A Hidden Attack Surface |
| Source | [Blueprint Inheritance Abuse in Entra Agent ID: A Hidden Attack Surface](https://blog.qualys.com/qualys-insights/2026/12/01/blueprint-inheritance-abuse-in-entra-agent-id-a-hidden-attack-surface) (Qualys, date not specified in supplied text) · **CVE:** n/a |
| MITRE ATT&CK | T1098.001, T1098.003, T1078.004 (analyst-mapped) |
| CVE | — |
| Type | Behavioral |
| Platform / data source | Platform: NG-SIEM · Data sources: NG-SIEM Entra audit and Graph activity logs |
| Recommended window | 7d |
| Query cost | high |
| Hit confidence | medium |

## Description

A Blueprint owner, credential or inheritable-permission change followed by a child agent creation under that Blueprint may indicate the attack path described by Qualys.

## Query

```cql
// HUNT-ID: CTI-20261203-entra-agent-id-03
// TITLE: Correlate Blueprint changes with child creation
// HYPOTHESIS: A Blueprint owner, credential or inheritable-permission change followed by a child agent creation under that Blueprint may indicate the attack path described by Qualys.
// ATT&CK: T1098.001, T1098.003, T1078.004 (analyst-mapped)
// SOURCE: https://blog.qualys.com/qualys-insights/2026/12/01/blueprint-inheritance-abuse-in-entra-agent-id-a-hidden-attack-surface
// AUTHOR    : krlplm
// VERIFY FIELD: #repo, #Vendor, event.dataset are placeholders; replace with tenant tags.
// VERIFY FIELD: event.action, target.type, target.id, parent_blueprint_id, modified_properties, http.request.method, url.path and user.name† require parser mapping.
// parent_blueprint_id must be normalized to the SAME Blueprint identifier as target.id for changes, including Graph writes.
#repo=REPLACE_REPO #Vendor=REPLACE_VENDOR event.dataset=/^(REPLACE_GRAPH_DATASET|REPLACE_ENTRA_AUDIT_DATASET)$/
// Tag candidate changes and child creations using tenant-verified action names.
| case {
    target.type=/^agentIdentityBlueprint(Principal)?$/i event.action=/^(Add owner to application|Add owner to service principal|Update application [–-] Certificates and secrets management|Add service principal credentials)\s*$/i | kind := "change" | blueprint := target.id | changeTime := @timestamp;
    target.type=/agentIdentityBlueprint/i modified_properties=/inheritablePermissions/i | kind := "change" | blueprint := target.id | changeTime := @timestamp;
    // Review fix: for Graph writes the Blueprint id is the {id} in /applications/{id}/..., not a parent field.
    http.request.method=/^(POST|PATCH|PUT)$/i url.path=/\/applications\/(?<bpid>[^\/]{1,64})\/microsoft\.graph\.agentIdentityBlueprint\/inheritablePermissions(\/|$)/i | kind := "change" | blueprint := bpid | changeTime := @timestamp;
    target.type=/^agentIdentity$/i event.action=/^(Add|Create) /i | kind := "child" | blueprint := parent_blueprint_id | childTime := @timestamp;
    *;
  }
// Require a mapped parent ID and a shared six-hour fixed bucket.
| kind=* blueprint=*
| interval := @timestamp - (@timestamp % 21600000)
| groupBy([blueprint, interval], function=[count(kind, distinct=true, as=kinds), min(changeTime, as=firstChange), max(childTime, as=lastChild), collect([kind, event.action, target.id, user.name], limit=30, separator=" | ")], limit=max)
// Require both kinds and a change preceding at least one child in the bucket.
| kinds=2
| test(lastChild >= firstChange)
| table([blueprint, interval, firstChange, lastChild, kind, event.action, target.id, user.name], limit=1000)
```

## Tuning / false positives

Tune the window and corroborate the actor, exact parent-child relationship and change authorization.

## Validation

Map a controlled change and child creation to a common Blueprint ID and check timestamps.

## Triage / next pivots

Review the actor, request and object history and resolve the child-to-Blueprint relationship.

## Notes / limitations

Child creation action† is a candidate, not supplied by the report; fixed buckets miss boundary crossings, and IDs must be normalized across principal and Blueprint objects.

---

Hunting lead, not a tuned detection. Validate in your Falcon tenant before alerting.
