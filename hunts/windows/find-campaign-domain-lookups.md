# Find campaign domain lookups

| Field | Value |
|---|---|
| Hunt ID | `CTI-20261205-roblox-ext-02` |
| Category | Windows (`hunts/windows/`) |
| Date added | 2026-12-05 |
| Report / topic | Check Point Research — Hidden Infostealers in Browser Extensions: A YouTube Campaign Targeting Roblox Players |
| Source | [Hidden Infostealers in Browser Extensions: A YouTube Campaign Targeting Roblox Players](https://research.checkpoint.com/2026/hidden-infostealers-in-browser-extensions-a-youtube-campaign-targeting-roblox-players/) (Check Point Research, 4 December 2026) · **CVE:** n/a |
| MITRE ATT&CK | T1176.001 Browser Extensions, T1105 Ingress Tool Transfer (analyst-mapped) |
| CVE | — |
| Type | IOC-based |
| Platform / data source | Platform: Win · Data sources: `DnsRequest` |
| Recommended window | 30d |
| Query cost | medium |
| Hit confidence | medium |

## Description

If a browser or native payload contacts the reported lure or C2 infrastructure, DNS telemetry may contain a listed domain or subdomain.

## Query

```cql
// =====================================================================
// HUNT-ID   : CTI-20261205-roblox-ext-02
// TITLE     : Find campaign domain lookups
// HYPOTHESIS: If a browser or native payload contacts the reported lure or C2 infrastructure, DNS telemetry may contain a listed domain or subdomain.
// ATT&CK    : T1176.001 Browser Extensions, T1105 Ingress Tool Transfer
// SOURCE    : https://research.checkpoint.com/2026/hidden-infostealers-in-browser-extensions-a-youtube-campaign-targeting-roblox-players/
// AUTHOR    : krlplm
// =====================================================================
#event_simpleName=DnsRequest event_platform=Win // Scope to Windows endpoint DNS.
// Source domains refanged; match whole names and subdomains, including an optional DNS root dot.
| DomainName=/(^|\.)(multiroblox\.cc|multihub\.at|rbxexntesions\.com|rbxdark\.cc|rbxflux\.icu|rbxnexus\.com|multirbx\.at|rbx\.ac|rbxmulti\.at|rbxmultiple\.to|rbxnova\.com|romulti\.to|rbxmulti\.app|rbxmulti\.fun|rbxmulti\.guru|rbxmulti\.me|rbxrash\.cc|rbxswitch\.com|robloxteammate\.com|romulti\.at|bloxshade\.vip|multiroblox\.app|new\.corelabs\.at|new\.corelabs\.vg|rbxnexus\.net|robloxmulti\.pro|gamesec\.live|multiroblox\.at|nobrob\.xyz|rbxss\.cc|multiplay\.at|multiroblox\.net|multiroblox\.xyz|multitools\.to|rbxgame\.biz|rbxmultiple\.pro|rbxnity\.com|roblots\.xyz|roshade\.app|gamecopier\.cc|rbxcode\.info|rbxhub\.pro|rbxtools\.st|robloxmulti\.com|rodeep\.io|zenith\.guide|multiaccsroblox\.icu|multiblox\.pages\.dev|multifrost\.cfd|multirbx\.foo|multirbx\.pro|multirbxaccs\.icu|multirobls\.net|omnirbx\.cc|rbxdash\.net|rbxextension\.com|rbxmod\.st|rbxshader\.com|rbxtwice\.xyz|roblocl\.pro|roblox-kit\.com|romulti\.app|api\.rorun\.org|rbxroblox\.net|rbxlighting\.cc|roshade\.co)\.?$/i
| table([@timestamp, aid, ComputerName, DomainName, ContextProcessId], limit=1000) // Pivot by aid and process ID.
```

## Tuning / false positives

- DNS hits may reflect research, security products, or blocked lookups; a match does not prove a connection or infection. GitHub is shared: inspect the reported BoardCrawler/robloxteammate-loader URL path in proxy logs; Falcon DNS cannot distinguish that path.

## Validation

- In Falcon, check syntax over 1h; remove the matching filters to confirm scoped telemetry and use `fieldset()` to verify fields. Where authorized, validate with representative test activity.

## Triage / next pivots

- Review the process tree using `aid` and process IDs; pivot to DNS, network, file and logon activity around the hit and inspect relevant application logs.

## Notes / limitations

- Telemetry and fields vary by sensor and policy; a zero result does not establish absence. Investigate context before attributing a hit to this report.

---

Hunting lead, not a tuned detection. Validate in your Falcon tenant before alerting.
