# Find warm-up floods and non-Basic malformed Base64

| Field | Value |
|---|---|
| Hunt ID | `CTI-20261121-java4shell-02` |
| Category | Network & edge (`hunts/network-edge/`) |
| Date added | 2026-11-21 |
| Report / topic | Zscaler — CVE-2026-114938: OpenJDK Base64 Decoder Vulnerable To Pre-Authentication RCE |
| Source | [Zscaler — CVE-2026-114938: OpenJDK Base64 Decoder Vulnerable To Pre-Authentication RCE](https://www.zscaler.com/blogs/security-research/cve-2026-114938-openjdk-base64-decoder-vulnerable-pre-authentication-rce) · **CVE:** CVE-2026-114938 |
| MITRE ATT&CK | T1190, T1005 (analyst-mapped) |
| CVE | CVE-2026-114938 |
| Type | Behavioral |
| Platform / data source | Platform: NG-SIEM · Data sources: `WAF, LB or reverse-proxy logs†` |
| Recommended window | 7d |
| Query cost | medium |
| Hit confidence | low |

## Description

If Java4Shell JIT warm-up, malformed Base64 tails or JavaBleed leaks hit a Java app, WAF/LB logs will show request floods with large responses, or 64/128-char Base64 with an invalid padded tail outside Basic auth.

## Query

```cql
// HUNT-ID: CTI-20261121-java4shell-02
// TITLE: Find warm-up floods and non-Basic malformed Base64
// HYPOTHESIS: If Java4Shell JIT warm-up, malformed Base64 tails or JavaBleed leaks hit a Java app, WAF/LB logs will show request floods with large responses, or 64/128-char Base64 with an invalid padded tail outside Basic auth.
// ATT&CK: T1190, T1005
// SOURCE: https://www.zscaler.com/blogs/security-research/cve-2026-114938-openjdk-base64-decoder-vulnerable-pre-authentication-rce
// AUTHOR    : krlplm
// Scope and filter relevant telemetry, then present investigation pivots.
// VERIFY FIELD: #repo†, #Vendor†, source.ip†, url.path†, http.request.headers.authorization†, http.request.headers.cookie†, http.request.body.content†, http.response.body.bytes† and @timestamp.
// Replace placeholder tags and parser field mappings; request bodies require logging policy support.
#repo="WAF_REPO" #Vendor="WAF_VENDOR"
| source.ip=* url.path=*
| window := @timestamp - (@timestamp % 60000)
// Review fix: Zscaler's X=/X==/XY= tails use X/Y as placeholders for any Base64 character, not literal letters.
| case {
    http.request.headers.cookie=/(^|[^A-Za-z0-9+\/])([A-Za-z0-9+\/]{64}|[A-Za-z0-9+\/]{128})(=|==|===|[A-Za-z0-9+\/]={1,2}|[A-Za-z0-9+\/]{2}=)([^A-Za-z0-9+\/=]|$)/ | malformed := "cookie";
    http.request.headers.authorization=/^Bearer\s+([A-Za-z0-9+\/]{64}|[A-Za-z0-9+\/]{128})(=|==|===|[A-Za-z0-9+\/]={1,2}|[A-Za-z0-9+\/]{2}=)([^A-Za-z0-9+\/=]|$)/i | malformed := "bearer";
    http.request.body.content=/(^|[^A-Za-z0-9+\/])([A-Za-z0-9+\/]{64}|[A-Za-z0-9+\/]{128})(=|==|===|[A-Za-z0-9+\/]={1,2}|[A-Za-z0-9+\/]{2}=)([^A-Za-z0-9+\/=]|$)/ | malformed := "body";
    *;
  }
| groupBy([source.ip, url.path, window], function=[count(as=requests), count(malformed, as=malformedCount), max(http.response.body.bytes, as=maxBytes), collect([malformed], limit=20, separator=" | ")], limit=max)
// Candidate requests and response sizes; review baselines and individual event order.
// Review fix: numeric comparisons inside case{} must use test().
| case { test(requests >= 100) | test(maxBytes >= 1000000) | signal := "flood and large response"; test(malformedCount >= 1) | signal := "malformed token"; *; }
| signal=*
| table([source.ip, url.path, window, requests, maxBytes, malformedCount, signal, malformed], limit=1000)
```

## Tuning / false positives

- Baseline the relevant systems, expected tools and traffic; refine exclusions by verified process and host identity.

## Validation

- Run a short-window telemetry control with filters removed and `fieldset()`; validate syntax and, where safe, a positive test in the tenant.

## Triage / next pivots

- Review the process tree by `aid` and Falcon process ID, associated DNS/network and file activity, and relevant account activity around the event.

## Notes / limitations

- Large responses may be normal and do not prove JavaBleed; compare ordering and endpoint baselines. Malformed tails can overlap normal padding; validate decoder context.

---

Hunting lead, not a tuned detection. Validate in your Falcon tenant before alerting.
