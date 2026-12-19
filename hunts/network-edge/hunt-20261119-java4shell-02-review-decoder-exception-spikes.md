# Review decoder exception spikes

| Field | Value |
|---|---|
| Hunt ID | `CTI-20261119-java4shell-02` |
| Category | Network & edge (`hunts/network-edge/`) |
| Date added | 2026-11-19 |
| Report / topic | LevelBlue and Tenable — Java4Shell |
| Source | [LevelBlue Java4Shell](https://www.levelblue.com/blogs/spiderlabs-blog/critical-vulnerability-in-java-java4shell-cve-2026-114938) · **CVE:** CVE-2026-114938 |
| MITRE ATT&CK | T1190 (analyst-mapped) |
| CVE | CVE-2026-114938 |
| Type | Behavioral |
| Platform / data source | Platform: NG-SIEM · Data sources: NG-SIEM application logs; parser-specific fields† |
| Recommended window | 7d |
| Query cost | medium |
| Hit confidence | low |

## Description

If probing triggers repeated Base64 decoder exceptions, this telemetry may reveal it.

## Query

```cql
// =====================================================================
// HUNT-ID   : CTI-20261119-java4shell-02
// TITLE     : Review decoder exception spikes
// HYPOTHESIS: probing triggers repeated Base64 decoder exceptions
// ATT&CK    : T1190
// SOURCE    : https://www.levelblue.com/blogs/spiderlabs-blog/critical-vulnerability-in-java-java4shell-cve-2026-114938
// AUTHOR    : krlplm
// =====================================================================
// VERIFY FIELD: #repo, #Vendor, host.name, message in the application parser
// Scope to the application log source; replace placeholders.
#repo="<app-repo>" #Vendor="<app-vendor>"
// Both strings must occur in the same event; multiline stack traces may need parsing first.
| message=/IllegalArgumentException/i
| message=/java\.util\.Base64\$Decoder/i
// Bucket by host in fixed 15-minute windows for baseline review.
| interval := @timestamp - (@timestamp % 900000)
| groupBy([host.name, interval], function=count(as=exceptions), limit=max)
// Show spike counts without assuming a universal threshold.
| sort(exceptions, order=desc, limit=1000)
| table([host.name, interval, exceptions], limit=1000)
```

## Tuning / false positives

- Compare each host with its normal error rate; malformed client input can be benign.

## Validation

- Check fieldset() and confirm multiline exceptions are retained together.

## Triage / next pivots

- Review the event and host context; pivot on `aid` and Falcon process IDs to process tree, DNS, network and file activity, and logons ±1h when available.

## Notes / limitations

- host.name and message† are parser-dependent. This is a low-fidelity pre-exploit probing indicator, not proof of exploitation.

---

Hunting lead, not a tuned detection. Validate in your Falcon tenant before alerting.
