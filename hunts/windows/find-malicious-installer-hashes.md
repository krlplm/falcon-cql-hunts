# Find malicious installer hashes

| Field | Value |
|---|---|
| Hunt ID | `CTI-20261127-softwareok-01` |
| Category | Windows (`hunts/windows/`) |
| Date added | 2026-11-27 |
| Report / topic | ASEC — Software Supply Chain Attack via the Official SoftwareOK Website: Tampering with Q-Dir and DesktopOK Installation Files |
| Source | [Software Supply Chain Attack via the Official SoftwareOK Website: Tampering with Q-Dir and DesktopOK Installation Files](https://asec.ahnlab.com/en/96827/) (ASEC, 2026-11-26) · **CVE:** n/a |
| MITRE ATT&CK | T1195.002 Compromise Software Supply Chain, T1204.002 Malicious File (analyst-mapped) |
| CVE | — |
| Type | IOC-based |
| Platform / data source | Platform: Win · Data sources: ProcessRollup2, NewExecutableWritten, PeFileWritten, NewScriptWritten |
| Recommended window | 30d |
| Query cost | medium |
| Hit confidence | high |

## Description

If a tampered Q-Dir or DesktopOK installer ran or was written, process or file-write telemetry may contain a reported malicious SHA-256 or the reported MD5.

## Query

```cql
// =====================================================================
// HUNT-ID   : CTI-20261127-softwareok-01
// TITLE     : Find malicious installer hashes
// HYPOTHESIS: If a tampered Q-Dir or DesktopOK installer ran or was written, process or file-write telemetry may contain a reported malicious SHA-256 or the reported MD5.
// ATT&CK    : T1195.002 Compromise Software Supply Chain, T1204.002 Malicious File
// SOURCE    : https://asec.ahnlab.com/en/96827/
// AUTHOR    : krlplm
// =====================================================================
// Scope execution and executable/script writes.
in(field=#event_simpleName, values=["ProcessRollup2","NewExecutableWritten","PeFileWritten","NewScriptWritten"])
| event_platform=Win
// VERIFY FIELD: MD5HashData on file-write events; SHA256HashData is present only on some writes.
// TELEMETRY: write events and hash population depend on sensor and policy.
// Tag the source's malicious hashes, ignoring case.
| case {
    in(field="SHA256HashData", values=["434b67dd403c74752b336fbb4fc94ee3a6fb615168e3fd31baea71d1a356ecd8","8ac6901a941788ab9675a9ec9bebdbc00074cb76f19a7d84c2e1b0ddbcee4f48","cf9e2433540d0b8ae8c9f4c9d5f11770343d413c1cfb201c5edae7155f88585a","d1a2cf8882c254156848f4a12b6c6837a3cf0e460f876c6f8b00d32a1560640a","7afa1e77c115eaa7798237039fde67c8a69686e7d9a4034a8df54aff2d1a126d","1b7b7947527a05f0fae268b16894440549c2dd512d421a06960e27b5fb1d5fa0","c41bd9eefd7a63fa329b24144a3483abac012ebc11bd5606b6c8295251d46422","551e5744b24019f016f9ee8dd3a2c00429da587b20321abaef55c18c0a655a5d","7524fcf3ffc44fc2e9a53af761c2a308edac31d02df3dfb1a4b57504243aec48","b45ba4a1d9a25116b94e95ef48d63fffda7d77bd358d17d74c7575ce39986b84","c12651f2988bb5e05afd1f4b1e6bce618111a4703f1aadc006bfacc6ac7e1d90","f96cab94d9f0e0000dfef8b9fce16bcefd23679443cc8ba8f7811a55ea5799ec","8c172c421129bda890b504e89d1bb72af477be9896b22a576920c050442b4a04","5b43284e48edee4acbab49bc5a68eb21d3a369a058d859689b6a5dd2042a5e2a","bdbbe28cde3dee061536e524bc2a14316015db0c958cad83023790d32a4f8d99","393d2f9f05affa88aaa19f29f041d28fe5c3e1fc2fd84c76d1e2f1aa6da74a83","ff4ec1cca4746e33d1205ed434e1e2ac9cee71fec477b032f56d3bde577626d2"], ignoreCase=true) | indicator := "malicious SHA-256";
    in(field="MD5HashData", values=["ae44745919f4ef516581ebfaa97a0b4a"], ignoreCase=true) | indicator := "reported MD5";
    *;
  }
// Keep matches and expose context.
| indicator=*
| table([@timestamp, aid, ComputerName, UserName, #event_simpleName, indicator, FileName, ImageFileName, TargetFileName, CommandLine, SHA256HashData, MD5HashData, TargetProcessId, ContextProcessId], limit=1000)
```

## Tuning / false positives

- Validate provenance; repacked samples evade hash matching.

## Validation

- Paste into Falcon over 1h and check syntax; remove the identifying filters to confirm event coverage. Check `fieldset()` for hash availability on each event type. These queries were not run against a Falcon tenant.

## Triage / next pivots

- Pivot on `aid` and process IDs to the process tree, DNS, connections and file writes; inspect host logons around the event (±1h).

## Notes / limitations

- File writes may lack hashes or not be collected; verify MD5 on writes.

---

Hunting lead, not a tuned detection. Validate in your Falcon tenant before alerting.
