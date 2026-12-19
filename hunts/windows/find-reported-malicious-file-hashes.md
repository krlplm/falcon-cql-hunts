# Find reported malicious file hashes

| Field | Value |
|---|---|
| Hunt ID | `CTI-20261204-softwareok-01` |
| Category | Windows (`hunts/windows/`) |
| Date added | 2026-12-04 |
| Report / topic | Microsoft Threat Intelligence — Unpacking the SoftwareOK attack chain |
| Source | [Microsoft Threat Intelligence — Unpacking the SoftwareOK attack chain](https://www.microsoft.com/en-us/security/blog/2026/12/02/unpacking-the-softwareok-attack-chain-a-python-rat-and-native-backdoor/) (Microsoft Threat Intelligence, published 2 Dec 2026) · **CVE:** n/a |
| MITRE ATT&CK | T1195.002 Compromise Software Supply Chain; T1105 Ingress Tool Transfer |
| CVE | — |
| Type | IOC-based |
| Platform / data source | Platform: Win · Data sources: ProcessRollup2, NewExecutableWritten, PeFileWritten, NewScriptWritten |
| Recommended window | 30d |
| Query cost | medium |
| Hit confidence | medium |

## Description

If a trojanized SoftwareOK utility, Python component or native payload was executed or written, Falcon may record one of Microsoft’s SHA-256 hashes.

## Query

```cql
// HUNT-ID: CTI-20261204-softwareok-01
// TITLE: Find reported malicious file hashes
// HYPOTHESIS: If a trojanized SoftwareOK utility, Python component or native payload was executed or written, Falcon may record one of Microsoft’s SHA-256 hashes.
// ATT&CK: T1195.002 Compromise Software Supply Chain; T1105 Ingress Tool Transfer
// SOURCE: https://www.microsoft.com/en-us/security/blog/2026/12/02/unpacking-the-softwareok-attack-chain-a-python-rat-and-native-backdoor/
// AUTHOR    : krlplm
// TELEMETRY: SHA256HashData is not populated on every file-write event.
in(field=#event_simpleName, values=["ProcessRollup2","NewExecutableWritten","PeFileWritten","NewScriptWritten"])
| event_platform=Win
// Exact SHA-256 values are copied from the source.
| in(field=SHA256HashData, values=[
    "434b67dd403c74752b336fbb4fc94ee3a6fb615168e3fd31baea71d1a356ecd8",
    "8ac6901a941788ab9675a9ec9bebdbc00074cb76f19a7d84c2e1b0ddbcee4f48",
    "cf9e2433540d0b8ae8c9f4c9d5f11770343d413c1cfb201c5edae7155f88585a",
    "d1a2cf8882c254156848f4a12b6c6837a3cf0e460f876c6f8b00d32a1560640a",
    "7afa1e77c115eaa7798237039fde67c8a69686e7d9a4034a8df54aff2d1a126d",
    "1b7b7947527a05f0fae268b16894440549c2dd512d421a06960e27b5fb1d5fa0",
    "c41bd9eefd7a63fa329b24144a3483abac012ebc11bd5606b6c8295251d46422",
    "551e5744b24019f016f9ee8dd3a2c00429da587b20321abaef55c18c0a655a5d",
    "7524fcf3ffc44fc2e9a53af761c2a308edac31d02df3dfb1a4b57504243aec48",
    "b45ba4a1d9a25116b94e95ef48d63fffda7d77bd358d17d74c7575ce39986b84",
    "ee782d990bdeb1d8dd12ad36f1202f8810c63be92a56ad382ba8f117a5c05be3",
    "c12651f2988bb5e05afd1f4b1e6bce618111a4703f1aadc006bfacc6ac7e1d90",
    "f96cab94d9f0e0000dfef8b9fce16bcefd23679443cc8ba8f7811a55ea5799ec",
    "8c172c421129bda890b504e89d1bb72af477be9896b22a576920c050442b4a04",
    "5b43284e48edee4acbab49bc5a68eb21d3a369a058d859689b6a5dd2042a5e2a",
    "bdbbe28cde3dee061536e524bc2a14316015db0c958cad83023790d32a4f8d99",
    "393d2f9f05affa88aaa19f29f041d28fe5c3e1fc2fd84c76d1e2f1aa6da74a83",
    "ff4ec1cca4746e33d1205ed434e1e2ac9cee71fec477b032f56d3bde577626d2",
    "1e94b4d50d9d10e20b509d4606c7ca0b35d35c6d7f0bf24242c4050c238e054d",
    "b64997b57f3b9459fef2ba8d5ab5826a72b1532937c8f9104d63c9f5d5266924",
    "ca512d73d5b91f415342e8dfd98aaacb8125cbd448ef95e784af64ab45705ff6",
    "2035d4fd9474e8f765ea23b16b748018c0001cdd82e68991b768d7d4b654ce55",
    "2d382bd5998d06dc6a7ab111c077e4468c6d7694af94933f869976115f8e139c",
    "288ec3ce9379e2f29f246d2fb1286bdf95c4dade99d6b037ead18db35b2a859c",
    "be30ca3f9298487611dd1d689d963665d8a74e494ad22006b6257518acf8ca44",
    "7b4d5c4ab6db6ccdd0a0ad40d4177c85e7c1daa7c58b691303ff9608e8397b6c",
    "efff67d3ac9fc5f70710c3d915f58c1e9a35ad86a3bc9f716ba72533f13ee1a1",
    "4b2097d8cbec7d29068111628a7689941c047fcf5478ab0796b9638979c2a535"
  ], ignoreCase=true)
| table([@timestamp, aid, ComputerName, UserName, #event_simpleName, FileName, ImageFileName, TargetFileName, SHA256HashData, ContextProcessId], limit=1000)
```

## Tuning / false positives

The article contains 18 utility hashes and 10 component hashes. Hash coverage depends on event and sensor policy.

## Validation

Check event availability and parser mappings with `fieldset()`; remove the most restrictive predicate to confirm baseline telemetry.

## Triage / next pivots

Review matching raw events, actor or process lineage, and related authentication, file and network activity around the hit.

## Notes / limitations

A matching event is a lead, not proof of exploitation; collection, retention, process attribution and parser coverage vary.

---

Hunting lead, not a tuned detection. Validate in your Falcon tenant before alerting.
