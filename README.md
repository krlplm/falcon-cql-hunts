# falcon-cql-hunts

**Copy-ready CrowdStrike Falcon hunting queries (CQL) built from public threat reports: exploited CVEs, edge-appliance intrusions, identity abuse, and active malware TTPs.**
Every hunt is one hypothesis in one file, with its source report, MITRE ATT&CK mapping, tuning and false-positive notes, and triage steps.

[![Live Hunt Browser](https://img.shields.io/badge/Hunt_browser-live-e01e2b)](https://krlplm.github.io/falcon-cql-hunts/)
[![CrowdStrike Falcon / LogScale](https://img.shields.io/badge/CrowdStrike_Falcon-LogScale_CQL-111827)](docs/CQL-REFERENCE.md)
[![MITRE ATT&CK Mapped](https://img.shields.io/badge/MITRE_ATT%26CK-mapped-1f6feb)](INDEX.md)
[![License: MIT](https://img.shields.io/badge/License-MIT-2ea44f)](LICENSE)
[![PRs Welcome](https://img.shields.io/badge/PRs-welcome-8250df)](CONTRIBUTING.md)

**[Live hunt browser](https://krlplm.github.io/falcon-cql-hunts/)** · **[Hunt index](INDEX.md)** · **[CQL reference](docs/CQL-REFERENCE.md)** · **[Contributing](CONTRIBUTING.md)**

> These are hunting leads, not tuned detections. They are read-only and have not been run in your tenant. Check event and field availability in the Falcon Event Data Dictionary, baseline normal behaviour, and tune before you alert on anything.

## Why this repo?

- **Built from real reporting.** The hunts are derived from public threat-intelligence reports covering exploited CVEs (PHP2Shell, React2Keys, NemesIIS, SAP, Cisco ASA/FTD and others), edge and remote-access appliances, Entra ID abuse, and malware campaigns such as ClickFix, stealers, loaders and ransomware.
- **Every hunt carries its context.** Each file lists the source report, ATT&CK techniques, CVEs, platform and data sources, plus tuning and false-positive guidance, validation steps, triage pivots and known limitations. You can judge a hit without going back to the original article.
- **IOC and behaviour kept apart.** Reported indicators are labelled separately from generic behavioural patterns, so you know whether a hit is a known-bad match or a lead that needs investigation.
- **A CQL reference you can use on its own.** [`docs/CQL-REFERENCE.md`](docs/CQL-REFERENCE.md) covers LogScale/CQL syntax, the Falcon event and field model, query pitfalls and review lessons, whether or not you use the hunts.

## Find a hunt

| I want to... | Use |
|---|---|
| Search by keyword, CVE, ATT&CK technique or text inside the CQL | [Live hunt browser](https://krlplm.github.io/falcon-cql-hunts/) (`docs/index.html`) |
| Browse everything, grouped by category | [`INDEX.md`](INDEX.md) |
| Search from the terminal | `python3 scripts/search.py <term>` |
| Search from an AI agent | MCP server: `mcp/server.py` (see [Use with AI agents](#use-with-ai-agents-mcp)) |
| Look in a folder | [`hunts/`](hunts/) |
| Give an agent a map of the repo | [`llms.txt`](llms.txt) and [`SKILL.md`](SKILL.md) |

**Hunt browser.** Open the [live hunt browser](https://krlplm.github.io/falcon-cql-hunts/) to search titles, CVEs, ATT&CK IDs, descriptions and the CQL itself, filter by category, and copy any query in one click. For offline use, run `python3 -m http.server` from the repo root and visit `/docs/`.

**Command line.** `scripts/search.py` uses only the Python standard library:

```bash
python3 scripts/search.py clickfix
python3 scripts/search.py --category identity-cloud --attack T1528 --show
```

## Categories

| Category | Folder | What it covers |
|---|---|---|
| CVE exploitation | [`hunts/cve/`](hunts/cve/) | Hunts tied to a specific CVE or exploited product vulnerability. |
| Windows | [`hunts/windows/`](hunts/windows/) | Windows endpoint hunts: LOLBins, PowerShell, persistence, credential access, ransomware and logon abuse. |
| Linux & macOS | [`hunts/linux-macos/`](hunts/linux-macos/) | Hunts scoped to Linux and/or macOS: shells, cron, SSH, persistence and containers. |
| Identity & cloud | [`hunts/identity-cloud/`](hunts/identity-cloud/) | Entra ID, OAuth apps, device-code phishing, sign-in and audit telemetry, and identity servers such as Apereo CAS. |
| Network & edge | [`hunts/network-edge/`](hunts/network-edge/) | Firewalls, VPN gateways, remote-support and remote-access appliances, vCenter/ESXi, Exchange/OWA, ICS controllers, and WAF/proxy logs. |
| Malware & TTPs | [`hunts/malware-ttps/`](hunts/malware-ttps/) | Cross-platform hunts for malware families, loaders, stealers, ransomware, phishing campaigns and actor TTPs, including IOC sweeps. |

Each hunt sits in exactly one folder. Identity and edge hunts are filed by telemetry or target first, then CVE hunts, then the platform folders. CVEs and ATT&CK techniques are listed for every hunt, so you can find a hunt by CVE or technique in the [index](INDEX.md) or [hunt browser](https://krlplm.github.io/falcon-cql-hunts/) whichever folder it lives in.

## Featured hunts

| Hunt | Area | Why it's useful |
|---|---|---|
| [Find Node server shells and utilities](hunts/cve/cve-2025-55182-find-node-server-shells-and-utilities.md) | CVE-2025-55182 (React2Keys) | Node or `next-server` spawning shells or download utilities after exploitation of a Next.js server. |
| [Find IIS worker launching the VB compiler](hunts/cve/cve-2026-142748-find-iis-worker-launching-the-vb-compiler.md) | CVE-2026-142748 (NemesIIS) | `w3wp.exe` launching `vbc.exe`, a sign of ASP.NET runtime compilation abuse. |
| [Find the ClickFix downloader or Run dialog history](hunts/windows/find-the-clickfix-downloader-or-run-dialog-history.md) | ClickFix | Pasted PowerShell downloaders and RunMRU history from fake-CAPTCHA "paste this command" lures. |
| [Find recovery inhibition — generic ransomware coverage](hunts/windows/find-recovery-inhibition-generic-ransomware-coverage.md) | Ransomware | Shadow-copy deletion and backup or recovery disabling commands, independent of any one family. |
| [Find LSASS and registry hive dumping commands](hunts/windows/find-lsass-and-registry-hive-dumping-commands.md) | Credential access | `rundll32`/`comsvcs` MiniDump and `reg save` of SAM or SYSTEM hives. |
| [Find non-browser access to browser secret stores](hunts/windows/find-non-browser-access-to-browser-secret-stores.md) | Stealers | Non-browser processes reading browser credential or cookie databases. |
| [Correlate device-code authentication with subsequent activity](hunts/identity-cloud/correlate-device-code-authentication-with-subsequent-activity.md) | Entra ID / device-code phishing | Device-code or broker activity followed within four hours by non-interactive sign-in or device registration. |
| [Review conditional access policy changes](hunts/identity-cloud/review-conditional-access-policy-changes.md) | Entra ID | Unexpected creation, update or deletion of conditional access policies in directory audit logs. |
| [Find network and RDP logons from VPN client address ranges](hunts/network-edge/find-network-and-rdp-logons-from-vpn-client-address-ranges.md) | Cisco ASA/FTD (CVE-2026-131524) | Internal network or RDP logons sourced from the remote-access VPN client pool after appliance compromise. |
| [Find ScreenConnect spawning reported batch files](hunts/network-edge/find-screenconnect-spawning-reported-batch-files.md) | ScreenConnect (CVE-2026-84869) | `cmd.exe` running a pushed `update.bat` as a child of the ScreenConnect client. |
| [Find cron installation by service accounts](hunts/linux-macos/behavioral-find-cron-installation-by-service-accounts.md) | Linux persistence | Web or service identities installing crontabs or writing cron configuration through shells. |

## Quick start

1. Pick a hunt from the [live hunt browser](https://krlplm.github.io/falcon-cql-hunts/), [`INDEX.md`](INDEX.md), or `scripts/search.py`.
2. Copy the `cql` block from the hunt file. The header comments travel with it, so the hunt ID and source stay attached in Falcon.
3. Paste it into **Advanced Event Search** in Falcon Insight or into **Next-Gen SIEM** search.
4. Set the time range to the hunt's *Recommended window*, or use the range given in the query comments.
5. Replace any placeholder such as `<VPN_CLIENT_SUBNET>`, `<BASELINED_AID_1>` or `<EMAIL_VENDOR>` with values from your environment. Placeholders are written in angle brackets and explained in the query comments.
6. Read *Tuning / false positives*, *Validation* and *Triage / next pivots* before acting on hits.

Some hunts end with a left join on the `cid_name` data source, which adds a tenant/customer name column (`name`). Because it is a left join, rows are kept when that lookup is unavailable, but `name` may be empty. Remove that line and the `name` column if your tenant does not provide it.

Markers inside queries: `// VERIFY FIELD:` means a field or event is not confirmed, `// UNVERIFIED:` means syntax is not confirmed, `// TELEMETRY:` means the event depends on sensor policy, and † marks a field or event to check in the Event Data Dictionary.

## CQL reference guide

[`docs/CQL-REFERENCE.md`](docs/CQL-REFERENCE.md) is a standalone guide to writing Falcon hunts in CQL:

- language fundamentals and the functions most useful for hunting;
- the Falcon data model: event names, tags and commonly used fields;
- pivots between process, network, DNS and file telemetry;
- style conventions, performance notes and a validation checklist;
- review lessons: real mistakes found while reviewing these hunts, and how to avoid them.

## Use with AI agents (MCP)

The repository ships a read-only [MCP](https://modelcontextprotocol.io) server, `mcp/server.py`. It uses only the Python standard library, talks JSON-RPC over stdio, and reads `docs/hunts.json`, the hunt files and `docs/CQL-REFERENCE.md` directly, so it always reflects the current hunts. It never writes files or opens network connections.

Add it to your MCP client's configuration (Claude Code, Codex, Cursor, Freehand or any other stdio MCP client):

```json
{
  "mcpServers": {
    "falcon-cql-hunts": {
      "command": "python3",
      "args": ["/path/to/falcon-cql-hunts/mcp/server.py"]
    }
  }
}
```

| Tool | What it does |
|---|---|
| `search_hunts` | Search by text, category, CVE, ATT&CK technique or platform; returns matching hunts with metadata and file path. |
| `get_hunt` | Return a full hunt file by hunt ID or by path under `hunts/`. |
| `list_categories` | List categories with their current hunt counts. |
| `get_cql_reference` | Return the CQL reference table of contents, one section, or lines matching a keyword. |

All four tools are annotated read-only. See [`SKILL.md`](SKILL.md) for how agents should search, adapt placeholders and validate CQL, and [`llms.txt`](llms.txt) for a map of the repository for web and coding agents.

## Repository layout

```text
falcon-cql-hunts/
├── README.md
├── SKILL.md                  # Agent skill: searching, adapting and validating hunts
├── llms.txt                  # Repository map for web/coding agents
├── INDEX.md                  # Full hunt catalog, grouped by category
├── LICENSE                   # MIT
├── CONTRIBUTING.md
├── docs/
│   ├── CQL-REFERENCE.md      # CQL syntax, Falcon data model, review lessons
│   ├── index.html            # Interactive hunt browser (GitHub Pages)
│   ├── hunts.json            # Search index used by the browser, CLI and MCP server
│   └── llms.txt              # Copy of llms.txt served by GitHub Pages
├── mcp/
│   └── server.py             # Read-only stdio MCP server
├── scripts/
│   └── search.py             # Command-line search
└── hunts/
    ├── cve/
    ├── windows/
    ├── linux-macos/
    ├── identity-cloud/
    ├── network-edge/
    └── malware-ttps/
```

## Contributing

Contributions are welcome: new hunts from public reporting, false-positive findings, field or syntax corrections, and improvements to the reference guide. Please read [CONTRIBUTING.md](CONTRIBUTING.md) first. In short, keep one hypothesis per hunt, cite a public source for every IOC, and don't include secrets, personal data or internal infrastructure details.

## License

[MIT](LICENSE) © 2026 krlplm. Indicators and quotations remain attributable to the linked public reports.

## Disclaimer

This project is not affiliated with or endorsed by CrowdStrike. The queries are provided as-is for defensive threat hunting.
