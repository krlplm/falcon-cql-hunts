# Find malformed Base64 in Basic authorization

| Field | Value |
|---|---|
| Hunt ID | `CTI-20261119-java4shell-01` |
| Category | Network & edge (`hunts/network-edge/`) |
| Date added | 2026-11-19 |
| Report / topic | LevelBlue and Tenable — Java4Shell |
| Source | [LevelBlue Java4Shell](https://www.levelblue.com/blogs/spiderlabs-blog/critical-vulnerability-in-java-java4shell-cve-2026-114938) · **CVE:** CVE-2026-114938 |
| MITRE ATT&CK | T1190 (analyst-mapped) |
| CVE | CVE-2026-114938 |
| Type | Behavioral |
| Platform / data source | Platform: NG-SIEM · Data sources: NG-SIEM WAF/reverse proxy logs; parser-specific fields† |
| Recommended window | 7d |
| Query cost | high |
| Hit confidence | low |

## Description

If a vulnerable application receives malformed Base64 in HTTP Basic credentials, this telemetry may reveal it.

## Query

```cql
// =====================================================================
// HUNT-ID   : CTI-20261119-java4shell-01
// TITLE     : Find malformed Base64 in Basic authorization
// HYPOTHESIS: a vulnerable application receives malformed Base64 in HTTP Basic credentials
// ATT&CK    : T1190
// SOURCE    : https://www.levelblue.com/blogs/spiderlabs-blog/critical-vulnerability-in-java-java4shell-cve-2026-114938
// AUTHOR    : krlplm
// =====================================================================
// VERIFY FIELD: #repo, #Vendor, http.request.headers.authorization, source.ip, destination.ip in your parser
// Scope to the actual WAF repository and vendor before scanning headers; replace placeholders.
#repo="<waf-repo>" #Vendor="<waf-vendor>"
// Extract the complete Basic token after normal parsing; avoid storing credentials unnecessarily.
| http.request.headers.authorization=/^Basic\s+(?<token>[A-Za-z0-9+\/=]+)\s*$/i
// Require a Base64 alphabet token with terminal padding.
| token=/^[A-Za-z0-9+\/]+={1,}$/
// Calculate length and the confirmed arithmetic remainders.
| tokenLen := length(token)
| rem4 := tokenLen % 4
| rem64 := tokenLen % 64
// Keep the broad article condition; narrower condition is tagged separately.
| tokenLen >= 32
| rem4 != 0
| case { tokenLen >= 65 rem64 >= 1 rem64 <= 3 token=/^[A-Za-z0-9+\/]+={1,2}$/ | signal := "narrow"; * | signal := "broad"; }
// Present only metadata, not the credential.
| table([@timestamp, source.ip, destination.ip, tokenLen, rem4, rem64, signal], limit=1000)
```

## Tuning / false positives

- Malformed or truncated logging can match; validate normalization and application decoding. Extend the extraction to other parsed Base64 values in separate runs.

## Validation

- Use fieldset() on the scoped repository and test synthetic tokens of lengths 32, 33, 64, 65, 66 and 67.

## Triage / next pivots

- Review the event and host context; pivot on `aid` and Falcon process IDs to process tree, DNS, network and file activity, and logons ±1h when available.

## Notes / limitations

- Authorization and IP fields† are illustrative parser fields; replace them. Header capture may be disabled or redacted. LevelBlue describes no published IOCs; [Tenable](https://www.tenable.com/blog/java4shell-cve-2026-114938-frequently-asked-questions-about-openjdk-rce-vulnerability) reports no in-the-wild exploitation as of 18 November.

---

Hunting lead, not a tuned detection. Validate in your Falcon tenant before alerting.
