# Find reported extension and launcher hashes

| Field | Value |
|---|---|
| Hunt ID | `CTI-20261205-roblox-ext-01` |
| Category | Windows (`hunts/windows/`) |
| Date added | 2026-12-05 |
| Report / topic | Check Point Research — Hidden Infostealers in Browser Extensions: A YouTube Campaign Targeting Roblox Players |
| Source | [Hidden Infostealers in Browser Extensions: A YouTube Campaign Targeting Roblox Players](https://research.checkpoint.com/2026/hidden-infostealers-in-browser-extensions-a-youtube-campaign-targeting-roblox-players/) (Check Point Research, 4 December 2026) · **CVE:** n/a |
| MITRE ATT&CK | T1176.001 Browser Extensions, T1204.002 Malicious File, T1105 Ingress Tool Transfer (analyst-mapped) |
| CVE | — |
| Type | IOC-based |
| Platform / data source | Platform: Win · Data sources: `ProcessRollup2`, `NewExecutableWritten`, `PeFileWritten`, `NewScriptWritten`, `ZipFileWritten`† |
| Recommended window | 30d |
| Query cost | medium |
| Hit confidence | high |

## Description

If a reported extension archive, launcher or native payload is present, its reported SHA-256 may appear on a process or file-write event.

## Query

```cql
// =====================================================================
// HUNT-ID   : CTI-20261205-roblox-ext-01
// TITLE     : Find reported extension and launcher hashes
// HYPOTHESIS: If a reported extension archive, launcher or native payload is present, its reported SHA-256 may appear on a process or file-write event.
// ATT&CK    : T1176.001 Browser Extensions, T1204.002 Malicious File, T1105 Ingress Tool Transfer
// SOURCE    : https://research.checkpoint.com/2026/hidden-infostealers-in-browser-extensions-a-youtube-campaign-targeting-roblox-players/
// AUTHOR    : krlplm
// =====================================================================
// VERIFY FIELD: ZipFileWritten† and SHA256HashData on file-write events; archives may not have process hashes.
in(field=#event_simpleName, values=["ProcessRollup2","NewExecutableWritten","PeFileWritten","NewScriptWritten","ZipFileWritten"])
| event_platform=Win // Scope to the reported Windows launcher and extension hosts.
// Source SHA-256 values: extension table plus both launchers and the native payload.
| in(field="SHA256HashData", values=[
    "1348ebb1c6164bc904a1609fbf7f8e3b9994a534fce6626be4bc0a5da5f76ef7",
    "92bfd8195505ea537f14b5d727a71d3bb669e32f1fc4f324174584378ccbfe82",
    "2bda617611634342c7e53002d95dca9ad6ac78b880105a3c5eb53e07eadedb49",
    "4a3c14562643549f3fd4e3d622a4c9561ff92c0ec50781509ef001c4c75f626a",
    "d918f5437ff97fb5cd51d90bd851c11b7df7c5f87616ecacbed288af873ef403",
    "b3b8593b493d0b11d7fd721ad2fc69dfd247aa40e2d0788d69e22422c1815893",
    "92efd6332267515e7cc0ae74b3a128839ecffea856a2ca3df48be049a93cdaed",
    "75be6f663eb4f64f7b80dfdd30445f9f03e508ac6e07328f5a57e0aa2201e1f3",
    "94def44ceac19e86d348ea4900fb9c9d7219440cbef278cd131437172821b0f3",
    "3a8c0d3de638c0b49c20445b8fac2bbc9d1dea009655a01aaae90afb65592e50",
    "0836b0a63c62a28faa63858f1e61d8272a8f772754c05bc9e4418f0da70affea",
    "8fab7f738b2491d62b882044e2a1746fc8cdcd9b94cc8231c1bd7b77451efe9b",
    "6a689238af8db3b26b4327ec1a7ac82e925f44547cb8e2777af1e8bf23df1ce6",
    "a371f5a4bbf84c08c30567e2211f4e10fe09127a1f65892545e6df2159e22aa2",
    "01fe33e418f822690f47b1708162f84a52c9ca3b5c2b1c8dc11dce9daed5f95d",
    "669d4c1ca8c889b525f3fe7eefe073b5d64603c7a751f1769539f7bd433054b9",
    "b1fa837841c9c83e51bf7dd582d72de11f7987ee31c16e6d7a6dc645db007ca8",
    "272b3430e5d77cd545ad55378a7bdb7f397934d177fd4fda61d507b4a430c779",
    "4ee7117f11e11666b6477c24d3f5e8ea5b204fc130e2e8304d3dd080914144fa",
    "d4f81aa2afbacf3e3d086297936ae13ed427c9c9604d4d1e38ab93edc1698c1c",
    "2c7c7e149859ded77ba42fa47cae72616aa1b003693b52e8038923da1e2f30e5",
    "a2c251cfa57af4ed0da334cf1a6db9ee1b03aa64fe2c73a0add752d6b7449657",
    "531573813d28eb8dcf0c34c08ec6a971ed6084df85aeed4692dff044faea6c2f",
    "546140b9405c86b719eb25a2f0ac841e051a7b16e835601a5caced975bd9842e",
    "ae4f6237001c2390c0452bc738e9a376a64dac2bd68f9e2cc8af4ffe469170b6",
    "427771e87cbc62f64e21e6b6dc28cdea4c24c689f21b76f546066dcc390d324c",
    "0e86f10e8d8b7a7abf6709ec2135dc86fc1fb353a759b1adee2792aafe305957",
    "6a2c2bf8654f4c1b1c7c0566e98b9c4759a8a4c932b7d3ef6dccb2df76c10b89",
    "45a15b888a33ade3824c7b064739ee98f457765f06f894127a55f2a0aa46e7d2",
    "4d4687aa80e0b8e0976ae8a5b62b4f5ab6e7f7305229f4e5e6f4266162a184f5",
    "1038528cedb3743533bb56544346261694e6f7fa4b1d10c0c731748e04d256a9",
    "e5d4d0664e9517ffe138ebe7b725ad515c72fa00f56a9cde952ac39e54f31803",
    "ab8638fa94275c34bc4314afdc375415be67a2c169fed8f98f7c7f82ee3e52b7",
    "4d2e880dfca581b31e5ac0b1f6c39b8369d8b2ccab0756c61b00658d24668ea2",
    "7ded54bb80b35beced2280fae73bcbc7fde3d39b1a40ab169cc6943f67818b4c",
    "9ab61b55915b02355652e10dd0445702d2f44105cdef5e78bed99ec1b79177bc",
    "b2e1fbe8143c938489eca750e1e2c01e1193710bf13b83386fc1e97767791caf",
    "e516915d946710af07ed9d387260fc48e6e3f0b721b44f761fac63b20d5738e1",
    "1971c981544259013941ef7f8e3fc6d382b92c76d152103d8166d62b623da5c0",
    "7aa8383cc292dec0b0cf0df71af8441facd265ec942cca5d871ee26260a9169f",
    "766d775076442ac74ab4f095297c8604fd3313b0c6e2032b410dc07c8859ef5c",
    "18de3663086b2cd4ba4dc210447b81efc25a2be12e57e887dc84b35726f5f149",
    "7900ed6785df91c8b644bfda2a36114de15f58ab5b928ce880e6cf7397c093c3",
    "5b84afc377150af67cda4b4a28f58dfd25874d87ceff3d0bc10a31c03ec39578",
    "70ec4814a3eeaf9267d68e7421ef7afdcbaf2e2767fc33d660007e7f3fffb8d8",
    "9a4cf7d0ec075d2512c214126fceff6cbad3d4173235885627d7c4c632cdbf5c",
    "7befdc12d5f18a181127a8394438f58a74ef7ad3d9f13701454095fa60393775",
    "7303811a6c9370aec55bbd1694ae80b50a711d44c39bb1f51ac512c098eab650",
    "0549e8f0863d9cf7aa700abf396a87fb29eb4dab6c7afbe9163d26e9a6f7b222",
    "1619962d01987eacee908bab14458edd999ad9a3aaeae24cf46b25ae36cf24db",
    "34703bd167bc8f327a9e2917cd915119cc6c7f94d0ef0bddfef6115bda0de1e1",
    "03377b904128fc92628484a69adc43ba45595159c075539e62cc6437e176e761",
    "355a6397efc9f95360ea67efc73dc697e10aa3796dfd00aa68415a3f0d0693b2",
    "227c036b970e4d7a7897f4469374fb79635fa69573f923665950e793989e102f",
    "69aaadbc8c910501aff567446ea347164056c33722dbf7b1130674476528a3c4",
    "2547d7295f96ebbb4804890c6b2b874da7fddb6b92dac163765f7e8e7565ac72",
    "4cffb5068950840571d20f1d6c24eb4b6b122cf8e471a961f5498eba2bd6f95c",
    "f2569fc9e618c88f9733af4e7615e822410d62f89e82a3457afca7be6fc88086",
    "692e7e2d74d3739756d1953f7c46f1d13b0b313a65b831a9512d10de66e36c4e",
    "ada998b2f6d6c5d6d6be7c79adc458d83e776561e250e5108758bfaa8c22fd2b",
    "b50855310692a46a23a71cd82f99adf9003609b8e855f427825bee56478c3aca",
    "429b7dcf2028ae3fec7b166e9088e0337dfe1092c471012724b521fea8f9b8c5",
    "3db2359f50fc5e2709f6d3bc69e7abf6cb2f7d9c284d293929987750d2de9851",
    "3c0f4e1a988b8babb96b129c1cedd2d2e8c1ae8c0515dfaa9198753105841ab7",
    "d8292c8baa491692e23fb20fba7a0ce4bc884f6b193cc8c35f41e01e864574b9"
  ], ignoreCase=true)
| table([@timestamp, aid, ComputerName, UserName, #event_simpleName, SHA256HashData, FileName, TargetFileName, ImageFileName, CommandLine, TargetProcessId, ContextProcessId], limit=1000) // Keep process and file context.
```

## Tuning / false positives

- Reported hashes are exact, but archives may not generate a hash-bearing write event. For production, place the large list in an approved CSV lookup; inline values make this file self-contained.

## Validation

- In Falcon, check syntax over 1h; remove the matching filters to confirm scoped telemetry and use `fieldset()` to verify fields. Where authorized, validate with representative test activity.

## Triage / next pivots

- Review the process tree using `aid` and process IDs; pivot to DNS, network, file and logon activity around the hit and inspect relevant application logs.

## Notes / limitations

- Telemetry and fields vary by sensor and policy; a zero result does not establish absence. Investigate context before attributing a hit to this report.

---

Hunting lead, not a tuned detection. Validate in your Falcon tenant before alerting.
