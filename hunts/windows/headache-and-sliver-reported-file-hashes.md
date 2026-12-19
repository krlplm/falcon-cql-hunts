# HEADACHE and SLIVER reported file hashes

| Field | Value |
|---|---|
| Hunt ID | `CTI-20261214-stormbamboo-02` |
| Category | Windows (`hunts/windows/`) |
| Date added | 2026-12-14 |
| Report / topic | Medium and Volexity – StormBamboo phishing |
| Source | [StormBamboo Phishing Campaign](https://ismailtasdelen.medium.com/stormbamboo-phishing-campaign-how-nepal-tibet-flood-lures-delivered-sliver-malware-481147cce809) (Medium); [StormBamboo Exploits a Disaster in Nepal](https://www.volexity.com/blog/2026/12/10/stormbamboo-exploits-a-disaster-in-nepal-for-targeted-spear-phishing/) (Volexity, primary, 2026-12-10) |
| MITRE ATT&CK | T1566.001 Spearphishing Attachment, T1566.002 Spearphishing Link, T1204.002 Malicious File, T1105 Ingress Tool Transfer (analyst-mapped) |
| CVE | — |
| Type | IOC-based |
| Platform / data source | Platform: Win · Data sources: ProcessRollup2, NewExecutableWritten, PeFileWritten, NewScriptWritten |
| Recommended window | 7d; 30d for IOC sweeps |
| Query cost | medium |
| Hit confidence | medium |

## Description

If the reported flood lure, HEADACHE, SLIVER shellcode or DOCX is written or executed, Falcon may record one of the source SHA-256 or MD5 hashes.

## Query

```cql
// CTI-20261214-stormbamboo-02 — HEADACHE and SLIVER reported file hashes
// AUTHOR    : krlplm
// Hashes are source-provided lowercase hex; file-write hash availability varies.
#event_simpleName=/^(ProcessRollup2|NewExecutableWritten|PeFileWritten|NewScriptWritten)$/ event_platform=Win
| case {
    in(field=SHA256HashData, values=["2de6314cfcee03adadda4ccf2dbda18b8770e679019a84018dcb3daaa726df7e","380b87f8d7e457734b55b2d855355eb720b143e5ae489d64fa40ee15a177a47f","5add737bf1ccfb3c2c44b866fdf00804edf831d3ba6e95e1e0d75993d597d897","ea8eb3af368d307f6ec0a73d39f833f4f1c72ec9daf65a704e91c18517e98334","8d6e11a67e154dbb6cb726879856094b150b01e8eb55bf5bd8bdd3a2b01ed703","c6c58005c9c4652a56de670c1239c919e58c759e26245ba86a044a5e9f5f911f","d1616108289cdee7aa306f2eec5c3d443a277d793abd16776c539f9aaeb08d8b"]) | hit := "sha256";
    in(field=MD5HashData, values=["fe9bf179788c68233c48824ebde0bbc0","ea37e4ffd0a378fdc71fdb31060a4079","fe3f262852a5ccf775b17e9228e1de1c","446d87924e7c55dfd0aaa345e53310f5","a7c5c10693c62d95d09b54ee15fba60d","19ea5364f93abf924b7193b47d6aeab9","527f8d825bb8baf5af50d31f7d6dd554"]) | hit := "md5";
    *;
  }
| hit=*
| tail(10000)
| EventTime := formattime("%Y-%m-%dT%H:%M:%S.%L", field=@timestamp, timezone="UTC")
| join(query={#data_source_name=cid_name | groupBy([cid], function=selectLast(name), limit=max)}, field=[cid], include=[name], mode=left)
| table([EventTime, name, cid, aid, #event_simpleName, ComputerName, UserName, DomainName, FileName, TargetFileName, ImageFileName, CommandLine, SHA256HashData, MD5HashData, ContextProcessId, TargetProcessId], limit=10000)
```

## Tuning / false positives

Exact hashes are high-signal but do not cover variants; validate the file and provenance.

## Validation

Verify hash fields on known process and write events; archives and documents may not produce these event types.

## Triage / next pivots

Pivot to process tree, adjacent file writes and DNS; inspect email or downloaded artifacts.

## Notes / limitations

Event and field availability depends on sensor version and policy; validate in the Event Data Dictionary.

---

Hunting lead, not a tuned detection. Validate in your Falcon tenant before alerting.
