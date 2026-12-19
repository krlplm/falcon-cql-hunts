---
name: falcon-cql-hunts
description: Find, read, adapt and validate CrowdStrike Falcon threat-hunting queries (CQL) from the falcon-cql-hunts collection, using the read-only MCP server, the CLI search or the JSON index, and the CQL reference guide.
---

# falcon-cql-hunts agent skill

Written for coding agents such as Claude Code, Cursor and Freehand, and for any MCP client.

Use this repository when a task asks for CrowdStrike Falcon / LogScale (CQL) hunting queries for a CVE, threat actor, malware family, technique or platform, or asks you to write or review CQL. The hunts are leads built from public reports, not tuned detections.

## Where things are

- `docs/hunts.json`: index of every hunt (id, title, category, date, ATT&CK, CVEs, platform, type, summary, file path, CQL query).
- `hunts/<category>/`: one markdown file per hunt. Categories: `cve`, `windows`, `linux-macos`, `identity-cloud`, `network-edge`, `malware-ttps`.
- `docs/CQL-REFERENCE.md`: CQL syntax, Falcon events and fields, hunting patterns, pitfalls and a validation checklist.
- `INDEX.md`: human-readable catalog.
- Live hunt browser and JSON index: https://krlplm.github.io/falcon-cql-hunts/ and https://krlplm.github.io/falcon-cql-hunts/hunts.json

## Searching

**MCP (preferred for agents).** Start the read-only stdio server with `python3 /path/to/falcon-cql-hunts/mcp/server.py`. Tools:

- `search_hunts`: `query`, `category`, `cve`, `attack`, `platform`, `limit` (default 15, max 50). Returns id, title, category, date, ATT&CK, CVEs, platform, file and summary.
- `get_hunt`: `hunt_id`, either a hunt ID (`CTI-...`) or a path such as `hunts/cve/<file>.md`. Returns the full hunt file.
- `list_categories`: categories with current hunt counts.
- `get_cql_reference`: no arguments returns the table of contents; `section` (for example `2.6` or `joins`) returns one section; `query` finds matching lines.

Search narrowly first (a CVE, an ATT&CK ID or a product name), then open only the hunts you need with `get_hunt`. For the reference, start from the table of contents and fetch single sections rather than the whole document.

**Command line.**

```bash
python3 scripts/search.py clickfix
python3 scripts/search.py --cve CVE-2025-55182
python3 scripts/search.py --category identity-cloud --attack T1528 --show
```

**Without the repo checked out.** Fetch https://krlplm.github.io/falcon-cql-hunts/hunts.json and filter it.

## Adapting a hunt

1. Read the whole hunt file, not just the query: description, tuning / false positives, validation, triage / next pivots and notes / limitations.
2. Replace every placeholder in angle brackets, such as `<VPN_CLIENT_SUBNET>`, `<BASELINED_AID_1>`, `<EMAIL_VENDOR>` or `<entra_repo>`, with values from the target environment. Never leave a placeholder in a query you hand over as ready to run, and never invent values; if the value is unknown, say which placeholder still needs to be filled and what it means (the query comments explain them).
3. Set the time range from the hunt's *Recommended window* or the range in the query comments.
4. Some hunts end with a left join on the `cid_name` data source that adds a tenant name column. Keep it only if the tenant provides that lookup; otherwise remove that line and the `name` column.
5. Keep the header comment block (`HUNT-ID`, `TITLE`, `HYPOTHESIS`, `ATT&CK`, `SOURCE`, `AUTHOR`) so the hunt stays traceable after copy-paste.

## Check uncertainty markers

- `// VERIFY FIELD:`: a field or event is not confirmed. Check it in the Falcon Event Data Dictionary before relying on the hunt.
- `// UNVERIFIED:`: syntax or a function is not confirmed. Validate it against `docs/CQL-REFERENCE.md` or by running the query.
- `// TELEMETRY:`: the event depends on sensor policy or version.
- `†` next to a field or event: check availability in the Event Data Dictionary.

Report any of these markers that remain in a query you return, and what needs checking.

## Keep IOC and behavioral hunts separate

- Each hunt's metadata table has a `Type` (for example IOC-based, Behavioral, Exposure).
- IOC hunts match reported indicators (hashes, domains, IPs, file names). A miss does not mean the activity did not happen, and indicators age quickly.
- Behavioral hunts match patterns and produce more false positives; use their tuning notes.
- When you present results or write new hunts, keep the two kinds separate and label which is which. Never add IOCs that the source report does not state.

## Validate CQL

- Write CQL only, not SPL, KQL or SQL.
- Check functions and syntax against `docs/CQL-REFERENCE.md`: use `get_cql_reference` with a section or keyword, or read the file. Section 2 lists confirmed functions, section 3 the Falcon data model, section 7 common pitfalls and the validation checklist.
- Follow the style conventions in section 6: tag and platform filters first, comments explaining each stage, case-insensitive matching for file names, paths, domains and command lines unless a Unix option is case-sensitive.
- If you change a query, say what changed and why, and keep the original hunt ID in view.

## Safety

Queries are read-only searches. Do not turn hunt results into response actions (containment, process kills, blocking); those are analyst decisions. Do not include secrets, personal data or internal infrastructure details in anything you publish or contribute.
