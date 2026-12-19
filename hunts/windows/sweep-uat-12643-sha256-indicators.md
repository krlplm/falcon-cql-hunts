# Sweep UAT-12643 SHA256 indicators

| Field | Value |
|---|---|
| Hunt ID | `CTI-20261119-uat12643-01` |
| Category | Windows (`hunts/windows/`) |
| Date added | 2026-11-19 |
| Report / topic | Cisco Talos — UAT-12643 |
| Source | [Cisco Talos UAT-12643](https://blog.talosintelligence.com/uat-12643-suspected-north-korea-aligned-actor-blends-blockchain-resilience-with-targeted-infostealing/) · **CVE:** n/a |
| MITRE ATT&CK | T1204.002, T1105 (analyst-mapped) |
| CVE | — |
| Type | IOC-based |
| Platform / data source | Platform: Win · Data sources: ProcessRollup2, ImageHash and file writes |
| Recommended window | 30d |
| Query cost | medium |
| Hit confidence | medium |

## Description

If a reported UAT-12643 sample is observed, this telemetry may reveal it.

## Query

```cql
// =====================================================================
// HUNT-ID   : CTI-20261119-uat12643-01
// TITLE     : Sweep UAT-12643 SHA256 indicators
// HYPOTHESIS: a reported UAT-12643 sample is observed
// ATT&CK    : T1204.002, T1105
// SOURCE    : https://blog.talosintelligence.com/uat-12643-suspected-north-korea-aligned-actor-blends-blockchain-resilience-with-targeted-infostealing/
// AUTHOR    : krlplm
// =====================================================================
// Scope to events that may contain file hashes.
in(field=#event_simpleName, values=["ProcessRollup2","ImageHash","NewExecutableWritten","PeFileWritten","NewScriptWritten"])
// Eleven SHA256 values copied from the supplied Talos IOC list.
| in(field=SHA256HashData, values=["b7dfd524b305f476eebf5fc05c4689ed105df44e66353b0d21212a2192c9c26c","16622bb8df60403217ccf8e326e2e9e718e01c85d7b52fe5c5e1cf44d62d25c8","b0b636f5c7e40af94aacf9ebd9a696dac57debcd628127414248908562380d33","5a52d6773840fd5ab45d781d572d9fbd6a8dacb08dcda65036ce8b28548a5224","f1e5174084bfded283b9dcf081615478e6941d12b652793197556beb72cc7588","f7951b11be06d59a3e8fdd9bde4f19869978de8385c9107129c635b2cdba5082","19ca4e0e8e7dd62d130afbfed49646f1566dce2633cf937b848d990da3e3e9a2","1b268a08e83839f6e89acf0987657776398de2ba5a323b04b1dd3925ce3a5b45","c8f9ce4b58acec3ce5640041cbc6d4802e30b2dded4a88766ee2de2cefde45f7","eb5730784e7d63e1fe38a0bc28be8f2210666662e9a660efcc3282f0489ef870","68786345f67152eb0d52bb198b5904924cfbdbf50c078432e5329e5d02fc6659"], ignoreCase=true)
// Retain event and path for a fleet-wide pivot.
| table([@timestamp, aid, ComputerName, #event_simpleName, FileName, ImageFileName, TargetFileName, SHA256HashData, ContextProcessId, TargetProcessId], limit=1000)
```

## Tuning / false positives

- Confirm file provenance and hash context before attribution.

## Validation

- Verify hash fields are populated on each event type.

## Triage / next pivots

- Review the event and host context; pivot on `aid` and Falcon process IDs to process tree, DNS, network and file activity, and logons ±1h when available.

## Notes / limitations

- The supplied Talos GitHub IOC list contains 11 validated 64-hex SHA256 values; file-write hash coverage varies.

---

Hunting lead, not a tuned detection. Validate in your Falcon tenant before alerting.
