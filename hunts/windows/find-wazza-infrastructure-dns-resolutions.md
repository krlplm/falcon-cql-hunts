# Find Wazza infrastructure DNS resolutions

| Field | Value |
|---|---|
| Hunt ID | `CTI-20261021-levelblue-wazza-01` |
| Category | Windows (`hunts/windows/`) |
| Date added | 2026-10-21 |
| Report / topic | LevelBlue SpiderLabs — Inside Wazza |
| Source | [Inside Wazza: A Newly Observed Device Code Phishing Kit Targeting Microsoft 365 Accounts](https://www.levelblue.com/blogs/spiderlabs-blog/inside-wazza-a-newly-observed-device-code-phishing-kit-targeting-microsoft-365-accounts) (LevelBlue SpiderLabs, Cris Tomboc and Kevin Adriano, 2026-10-20) · **CVE:** n/a |
| MITRE ATT&CK | T1566.002 Spearphishing Link, T1528 Steal Application Access Token (analyst-mapped) |
| CVE | — |
| Type | IOC-based |
| Platform / data source | Platform: Win · Data sources: `#event_simpleName=DnsRequest`, `#event_simpleName=ProcessRollup2` |
| Recommended window | 24h initially; expand to 30d in daily chunks |
| Query cost | medium |
| Hit confidence | medium |

## Description

If Wazza infrastructure was accessed in our estate, we expect DNS requests for its published domains.

## Query

```cql
// =====================================================================
// HUNT-ID   : CTI-20261021-levelblue-wazza-01
// TITLE     : Find Wazza infrastructure DNS resolutions
// HYPOTHESIS: If Wazza infrastructure was accessed in our estate, we expect DNS requests for its published domains.
// ATT&CK    : T1566.002 Spearphishing Link, T1528 Steal Application Access Token
// SOURCE    : https://www.levelblue.com/blogs/spiderlabs-blog/inside-wazza-a-newly-observed-device-code-phishing-kit-targeting-microsoft-365-accounts
// AUTHOR    : krlplm
// =====================================================================
// [1] Scope endpoint DNS before IOC matching.
#event_simpleName=DnsRequest event_platform=Win
// [2] Source-only, refanged domain IOCs; match exact names and subdomains (the unhf69e-… final host is covered by its wndws-… parent).
| DomainName=/(^|\.)(beacon-surge-sync\.workers\.dev|beaconoflinenew\.lastfightlink\.workers\.dev|beton-beton\.eu|bike-msca\.eu|bodi-project\.eu|bruoth-family\.eu|cardamomo\.eu|coppietersrecherche\.eu|diabetesnet\.eu|dymowski\.eu|euniverza\.eu|hutspotmaken\.eu|illuminatedminds\.eu|jetcapital\.eu|languagesforwork\.eu|lesbolides\.eu|mdiament\.eu|nbi-training\.eu|nellarmonia\.eu|originalpizza\.eu|polskaprezydencjacsr\.eu|robologic\.eu|safetystock\.eu|electroloys\.com|hacsg\.com|dv0psh-purv3w-azfn-b2c0-msauth3-m365svc-s3ntln-4zrfn3x-cntnrx\.workers\.dev|ssosvc-m365s-kvl-dv0pshb-s3ntln-c0mply-4zrmonx-apimgwx-evnthb\.workers\.dev|wndws-pip3ln-sql3-waf3-purv3-gdprsx-dfn-azfn-appsvc-0ffapx\.workers\.dev|purv3w3-t3ms4pp-certs-intun3-sbussvx-4zredg-siemsv-pip3ln-0ffc3\.workers\.dev|c5id-pc17-fffoub1-bul3-ahv1-r00kubt\.ondrv-pwrbi3-s3ntln-quesvxs-l0gsvx-entr-m365s-cmplncx-ehubn\.workers\.dev|d3m9a-goo2ns-wx0g-jzhuc2-t9r2b9i\.dvps-azbl-fnapp-trc3svc-synpx-quesvxs-purv3-siemsvx-cmplncx\.workers\.dev)\.?$/i
// [3] Preserve unattributed hits while adding browser or other process context.
| join(query={#event_simpleName=ProcessRollup2 event_platform=Win}, field=[aid, ContextProcessId], key=[aid, TargetProcessId], include=[ComputerName, UserName, FileName, ParentBaseFileName, CommandLine], mode=left)
// [4] Keep stable host/process identifiers even if enrichment is missing.
| table([@timestamp, aid, ComputerName, UserName, DomainName, ContextProcessId, FileName, ParentBaseFileName, CommandLine], limit=1000)
```

## Tuning / false positives

- Scanners, sandboxes and decoy visits can resolve these names. Review FileName; retain the left join so missing browser context does not hide hits.

## Validation

- Remove stage [2] over 1h to confirm DNS coverage. Check fields with fieldset(); test exact and nested matches against the source domain list. Console syntax/runtime validation remains required; these queries have not been executed in a tenant.

## Triage / next pivots

- Pivot on aid + ContextProcessId to PR2 TargetProcessId and its parent tree. Review NetworkConnectIP4 from the same process and host logons ±1h. Correlate email, proxy and Entra identity records for the affected user; do not infer authentication success from DNS.

## Notes / limitations

- All 23 unique .eu/.com domains and seven final Workers domains are covered. bodi-project.eu appears once. The table beacon parent beacon-surge-sync.workers.dev covers the full beacon-surge-sync.beacon-surge-sync.workers.dev hostname in the narrative. beaconoflinenew.lastfightlink.workers.dev is explicit. Resolution alone does not establish compromise.

---

Hunting lead, not a tuned detection. Validate in your Falcon tenant before alerting.
