# CrowdStrike CQL Hunting Reference & Style Guide

**Audience:** detection engineers and threat hunters writing CrowdStrike Falcon hunts from threat-intelligence reports.
**Scope:** CrowdStrike Query Language (CQL), the query language of Falcon LogScale. It is used in Falcon Next-Gen SIEM and in Falcon Insight "Advanced Event Search" (the LogScale-based event search, called "Raptor" internally). It is applied here to hunting in Falcon endpoint telemetry.
**Status:** Living document.

> **Ground rules (read first)**
> 1. Write CQL only. Do not write Splunk SPL (the legacy Falcon Event Search language), KQL, or SQL. `stats ... by`, `| where`, `| eval x=...` (SPL form), `| dedup`, `| rex`, `| search` and `_decimal`-suffixed fields are SPL. They are **not** CQL.
> 2. Use only functions listed in §2 or in the official function index (https://library.humio.com/data-analysis/functions.html). If you need a function you cannot confirm, do not use it. Write the query with confirmed primitives and add `// UNVERIFIED:` explaining why.
> 3. Use only field names from §3. If a report needs a field or event you are not sure of, use it and mark it `// VERIFY FIELD: <name> in Event Data Dictionary`. The authoritative field list is the **Event Data Dictionary inside the Falcon console**. It is not public, and fields vary by sensor version and OS.
> 4. Every hunt follows the output template in §6. No exceptions.
> 5. Report IOCs must stay separate from behavioral logic. Never invent IOCs (hashes, IPs, domains, paths, pipe names) that the source does not state.

---

## Table of contents

1. [Language fundamentals](#1-language-fundamentals)
2. [Core functions for hunting](#2-core-functions-for-hunting)
3. [Falcon data model: events & fields](#3-falcon-data-model-events--fields)
4. [Hunting patterns mapped to MITRE ATT&CK](#4-hunting-patterns-mapped-to-mitre-attck)
5. [CVE / report → hunt methodology](#5-cve--report--hunt-methodology)
6. [Team style conventions & output template](#6-team-style-conventions--output-template)
7. [Common pitfalls, performance & validation](#7-common-pitfalls-performance--validation)
8. [Version / platform variance & known uncertainties](#8-version--platform-variance--known-uncertainties)
9. [References](#9-references)

---

## 1. Language fundamentals

### 1.1 The pipeline model

A CQL query is a pipeline of expressions joined by `|`. Each stage receives the events emitted by the previous stage. A stage can:

- **filter** events (drop non-matching ones),
- **transform** events (add, change or remove fields), or
- **aggregate** events (collapse many events into result rows, for example `groupBy()`, `count()`, `head()`, `sort()`, `table()`).

```cql
#event_simpleName=ProcessRollup2 event_platform=Win      // 1. tag + field filter (cheap, first)
| FileName=/^powershell\.exe$/i                          // 2. narrower field filter
| CommandLine=/-enc/i                                     // 3. more expensive regex last among filters
| groupBy([aid, ComputerName, CommandLine], limit=max)    // 4. aggregate
| sort(_count, order=desc, limit=100)                     // 5. present
```

- Space-separated filters on the first line are an implicit **AND**.
- Comments: `// line comment` and `/* block comment */`.
- Once an aggregate runs, only the fields it outputs survive. A `groupBy()` keeps only its keys and the outputs of its functions. Plan the fields you need before you aggregate.

### 1.2 Filtering

| Form | Meaning | Case-sensitive? |
|---|---|---|
| `field=value` / `field="value with spaces"` | exact match on the whole value | **Yes** |
| `field!=value` | not equal (also matches events where the field is **absent**) | Yes |
| `field=*` / `field!=*` | field present / absent | n/a |
| `field=*foo*` | glob wildcard; anchored to the whole value; `*` cannot be escaped | **Yes** |
| `field like "foo"` | contains (equivalent to `*foo*`) | Yes |
| `field=/regex/` | regex match, **unanchored** unless you use `^`/`$` | Yes, unless `/i` |
| `field=/regex/i` | case-insensitive regex | No |
| `field<5`, `>=`, etc. | numeric comparison (string values are converted to numbers) | n/a |
| `"free text"` / `/regex/` with no field | searches the raw event (`@rawstring`). Avoid in hunts because it is expensive and imprecise | Yes |
| `in(field=X, values=[a,b], ignoreCase=true)` | set membership | optional |
| `wildcard(field=X, pattern="*foo*", ignoreCase=true)` | case-insensitive glob | optional |
| `test(expr)` | arbitrary boolean expression, including **field-to-field** comparisons | n/a |
| `cidr(field, subnet=[...])` | IP range membership | n/a |

Boolean operators: `AND`, `OR`, `NOT`, `!` (lower-case `and`/`or`/`not` also work). Use parentheses for grouping.

> ⚠️ **Precedence trap:** in CQL filter expressions, **`OR` binds tighter than `AND`**, the reverse of most languages. Add explicit parentheses every time you mix them:
> ```cql
> #event_simpleName=ProcessRollup2 (FileName=/^cmd\.exe$/i OR FileName=/^powershell\.exe$/i)
> ```
> `AND`/`OR` cannot combine **function calls** (for example `in(...) OR cidr(...)`). Use separate pipeline stages or a `case {}` statement instead.

Negating filter functions: put `!` or `not` in front, for example `| !in(field=FileName, values=[...])` or `| !cidr(RemoteAddressIP4, subnet=[...])`.

### 1.3 Regex

- Syntax is `/pattern/flags`. Common flags are `i` (case-insensitive), `m` (multiline) and `d` (dotall). Confirm any other flag in the LogScale regex docs before using it.
- The engine is LogScale's own JitRex engine. It resembles Perl, JS and RE2, with some differences, so avoid exotic constructs such as lookbehind, backreferences and possessive quantifiers unless you have checked them.
- **Backslashes:** Windows paths need `\\` for each literal backslash, for example `/\\Windows\\System32\\cmd\.exe$/i`. A literal `/` inside the regex must be escaped as `\/`.
- **Named groups extract fields.** `CommandLine=/-enc\s+(?<b64>[A-Za-z0-9+\/=]{20,})/i` filters **and** creates the field `b64`. Events that do not match are **dropped**, so put optional extraction inside a `case {}` that has a `*` default, or use `regex(..., strict=false)`.
- Unanchored by default. `FileName=/cmd\.exe/i` also matches `notcmd.exe.bak`, so anchor with `^...$` for file names.

### 1.4 Field assignment & extraction

```cql
| cmdLen := length(CommandLine)                         // function result into a field
| chain := format("%s -> %s", field=[ParentBaseFileName, FileName])
| ratio := conns / hours                                // arithmetic expression
| CommandLine=/\/node:(?<wmiTarget>\S+)/i               // regex named-group extraction (ALSO FILTERS)
| regex("(?<user>[^\\\\]+)$", field=UserName, strict=false) // extraction without dropping non-matches
| sev := if(hosts < 3, then="rare", else="common")      // if() takes an expression condition
```

- `:=` is the assignment operator. `field =~ func(...)` is shorthand that passes `field` as the function's `field` parameter, for example `FileName =~ in(values=["a.exe","b.exe"], ignoreCase=true)`.
- `if()` does **not** accept regex conditions (per community guidance). Use `case {}` for regex-based conditional assignment (§2.10).
- `eval(x = a + b)` exists, but prefer `:=`. Per community guidance, do not nest function calls inside `eval()`. Assign them to a field first.

### 1.5 Case sensitivity: the #1 silent failure

- `=` and `=*glob*` are case-sensitive, so `FileName=powershell.exe` misses `PowerShell.EXE`. For any file name, path, domain or user, use `/.../i`, `in(..., ignoreCase=true)` or `wildcard(..., ignoreCase=true)`.
- `match()` against lookup files is case-sensitive unless you pass `ignoreCase=true`.
- Hash values in Falcon are lower-case hex. Lower-case report IOCs before using them, or use `/i`.
- `lower()` / `upper()` normalize fields: `| fn := lower(FileName)`.

### 1.6 Strings vs numbers

- Numeric comparisons (`<`, `>`, `<=`, `>=`) coerce string values to numbers, for example `RemotePort<1024`.
- `RemotePort=443` works. `RemotePort="443"` also works, because `=` matches the value.
- To compare **two fields**, use `test()`: `| test(ParentProcessId != TargetProcessId)`. Writing `fieldA != fieldB` compares against the *literal string* "fieldB".
- Inside `case {}`, numeric comparisons need `test()`, for example `test(cnt > 10) | sev := "high";`.
- Timestamps: `@timestamp` is **epoch milliseconds**. Many Falcon fields (`ContextTimeStamp`, `ProcessStartTime`, `LogonTime`) are **epoch seconds**, often with a fractional part. Convert before comparing: `| startMs := ProcessStartTime * 1000`.
- Format times for display with `formatTime("%Y-%m-%d %H:%M:%S", field=firstSeen, as=firstSeen, timezone="UTC")`. For seconds-based fields, use the `unit` parameter and check its values in the `formatTime()` docs.

### 1.7 Time ranges

- Prefer the UI time picker for ad-hoc hunts. For a reproducible hunt, put `setTimeInterval()` **first in the query**:
  ```cql
  setTimeInterval(start=7d)                // last 7 days
  setTimeInterval(start=7d, end=1d)        // 7d ago → 1d ago
  ```
  It must appear at most once, before any `defineTable()`. It is **not** supported in scheduled searches or alerts, so leave it out of anything meant to be scheduled.
- Subqueries (`defineTable()`, `join()`) take their own `start=` / `end=` parameters.
- Relative-time units include `s`, `m`/`min`, `h`, `d`, `w`, `y`, with snapping such as `1d@d`.

---

## 2. Core functions for hunting

Every function listed here is confirmed in the LogScale function index (library.humio.com). Function names are case-sensitive in documentation style (`groupBy`, `timeChart`, `splitString`), so use that casing.

> **Non-existent verbs (SPL, not CQL):** `where`, `filter()`, `dedup` (only `array:dedup()` exists, and it works on arrays), `limit()` as a pipeline stage, `stats ... by`, `rex`, `search`, `spath`, `transaction`, `table field1 field2` without brackets. The CQL equivalents are below.

### 2.1 Filtering ("where")

CQL has no `where`. Filter with a bare expression, a filter function, or `test()`:

```cql
| FileName=/^rundll32\.exe$/i
| in(field="ParentBaseFileName", values=["winword.exe","excel.exe","powerpnt.exe","outlook.exe"], ignoreCase=true)
| !cidr(RemoteAddressIP4, subnet=["10.0.0.0/8","172.16.0.0/12","192.168.0.0/16","127.0.0.0/8","169.254.0.0/16"])
| cmdLen := length(CommandLine) | test(cmdLen > 1000)                 // assign, then test
| text:contains(string=CommandLine, substring="DownloadString")       // newer text: namespace; see §8
```

### 2.2 `groupBy()`: the workhorse aggregate

Signature: `groupBy(field, [function], [limit])`

```cql
| groupBy([aid, ComputerName, FileName], function=[
      count(as=execs),
      count(CommandLine, distinct=true, as=uniqCmds),
      min(@timestamp, as=firstSeen),
      max(@timestamp, as=lastSeen),
      collect([CommandLine, ParentBaseFileName], limit=10, separator=" | ")
  ], limit=max)
```

- With no `function=`, it defaults to `count()` and outputs `_count`.
- The default group limit is about 20,000 groups (check the docs for your version). Use `limit=max` for hunts that stack across the fleet, and watch for the "groupBy limit reached" warning.
- A field used as a key cannot also be distinct-counted meaningfully. `count(x, distinct=true)` is always 1 when `x` is a key.

### 2.3 Counting & statistics

| Function | Use |
|---|---|
| `count([field], [distinct], [as])` | events, or distinct values: `count(aid, distinct=true, as=hosts)` |
| `sum()`, `avg()`, `min()`, `max()`, `range()`, `stdDev()`, `percentile()` | numeric stats (`max()` on strings is unreliable) |
| `stats([f1(), f2()])` or the shorthand `[f1(), f2()]` | several aggregates in one row |
| `top(field, limit=N)` | most frequent values |
| `collect(fields, limit, separator)` | gather values into one row. Always set `limit=` and `separator=` |
| `selectLast(fields)`, `selectFromMax(field, include=[...])`, `selectFromMin(...)` | keep the latest, or the row with the max/min |
| `percentage(condition)` | portion of events meeting a condition |

**Dedup pattern:** there is no `dedup`. Use `groupBy([keys], function=[selectLast([fieldsToKeep]), count()])`, or `groupBy([keys], function=[min(@timestamp, as=firstSeen), max(@timestamp, as=lastSeen)])`.

### 2.4 Ordering & limiting

```cql
| sort(execs, order=desc, limit=200)     // sort + cap in one step (preferred)
| head(50)                               // oldest N events (or first N rows after an aggregate)
| tail(50)                               // newest N events
```

- `sort()`, `head()`, `tail()` and `table()` default to about 200 rows. Pass `limit=` when you need more.
- Prefer `sort(..., limit=N)` over `sort() | head(N)`.

### 2.5 Presentation: `table()` / `select()`

```cql
| table([@timestamp, aid, ComputerName, UserName, ParentBaseFileName, FileName, CommandLine], limit=1000)
| select([@timestamp, aid, ComputerName, FileName, CommandLine])   // no aggregation, no row cap
```

`table()` is an aggregate that sorts by `@timestamp` by default and caps at 200 rows unless you set `limit=`. `select()` only projects fields. End every hunt with one of the two so analysts get a stable column set.

### 2.6 Lookups & joins: `match()`, `defineTable()`, `join()`, `selfJoinFilter()`

**Lookup file** (an uploaded CSV/JSON, e.g., an IOC list or `aid_master_main.csv`):
```cql
| match(file="cti_iocs_2026-10-17.csv", field=SHA256HashData, column=sha256, include=[source, family], ignoreCase=true)
// strict=true (default) = inner join (drop non-matches); strict=false = left join (keep, enrich if found)
```

**Ad-hoc table (preferred join pattern).** `defineTable()` runs a subquery and `match(table=...)` joins it. It must come before the main query, and it cannot be combined with `join()` in the same query.
```cql
defineTable(
    name="ps_children",
    start=7d,
    query={ #event_simpleName=ProcessRollup2 event_platform=Win FileName=/^powershell\.exe$/i },
    include=[aid, TargetProcessId, CommandLine])
| #event_simpleName=NetworkConnectIP4
| match(table="ps_children", field=[aid, ContextProcessId], column=[aid, TargetProcessId], include=[CommandLine], strict=true)
```
> Multi-field `field=[...]` / `column=[...]` on `match()` is documented for lookup files. If a multi-key ad-hoc match errors in your tenant, build a composite key on both sides first: `key := format("%s:%s", field=[aid, TargetProcessId])`.

**`join()`.** Use it when you need right or left modes, or when the subquery is small. Subquery results are capped (see the `limit`/`max` parameters). Results are truncated silently once the cap is hit, and `join()` does not work in multi-cluster views.
```cql
#event_simpleName=ProcessRollup2 FileName=/^rundll32\.exe$/i
| join(query={#event_simpleName=NetworkConnectIP4 RemotePort=443},
       field=[aid, TargetProcessId], key=[aid, ContextProcessId],
       include=[RemoteAddressIP4, RemotePort], mode=inner)
```

**`selfJoinFilter()`** keeps only the IDs for which every `where` clause matched. CrowdStrike uses it in Cool Query Friday (CQF) process-to-network hunts. Build `falconPID` as shown in §3.3 first:
```cql
#event_simpleName=/^(ProcessRollup2|DnsRequest)$/ event_platform=Win
| case { #event_simpleName=ProcessRollup2 | falconPID := TargetProcessId; * | falconPID := ContextProcessId; }
| selfJoinFilter(field=[aid, falconPID], where=[{#event_simpleName=ProcessRollup2 FileName=/^mshta\.exe$/i}, {#event_simpleName=DnsRequest}])
```

**`correlate()`** joins multiple named subqueries by sequence or time window, using the `<=>` link operator. It is powerful but **newer**: check availability in your tenant before using it (§8).

### 2.7 Time bucketing & charts

```cql
| timeChart(span=1h, function=count(as=events))                    // line chart over time
| timeChart(series=FileName, span=1d, limit=20)                     // per-series counts
| bucket(span=1h, field=[RemoteAddressIP4], function=count())       // time buckets → field _bucket
```
`timeChart()` and `bucket()` cap the number of **series** (`limit`; believed to default to about 10, with the rest folded into "other"). For per-host beacon math, compute your own bucket instead: `hour := @timestamp - (@timestamp % 3600000)`, then `groupBy([aid, RemoteAddressIP4, hour])` (§4.9).

Sequence functions such as `neighbor()`, `slidingWindow()`, `slidingTimeWindow()`, `accumulate()`, `partition()` and `series()` exist but must follow an ordering aggregate (`sort()`, `head()`, `bucket()`). They are advanced and version-dependent, so test them before relying on them.

### 2.8 String & parsing functions

| Function | Example |
|---|---|
| `format()` | `format("%s\\%s", field=[FilePath, FileName], as=fullPath)` |
| `concat()` | `concat([ParentBaseFileName, FileName], as=pair)` |
| `lower()` / `upper()` | `lc := lower(CommandLine)` |
| `length()` | `cmdLen := length(CommandLine)` |
| `splitString()` | `first := splitString(field=DomainName, by="\\.", index=0)`. The `by` value is a **regex** |
| `replace()` | `replace("\\s+", with=" ", field=CommandLine, as=cmdNorm)` |
| `regex()` | `regex("(?<domain>[a-z0-9.-]+\\.[a-z]{2,})", field=CommandLine, strict=false)` |
| `base64Decode()` | `decoded := base64Decode(b64, charset="UTF-16LE")` (PowerShell `-enc` is UTF-16LE; the default charset is UTF-8) |
| `urlDecode()`, `parseUrl()`, `parseJson()`, `parseXml()`, `kvParse()`, `parseCsv()`, `parseHexString()` | parsing |
| `shannonEntropy()` | `ent := shannonEntropy(DomainName)` (roughly 0–8; higher means more random) |
| `text:contains()`, `text:startsWith()`, `text:endsWith()`, `text:substring()`, `text:positionOf()`, `text:editDistance()`, `text:trim()` | newer `text:` namespace (§8) |
| `coalesce()` | `user := coalesce([UserName, UserPrincipal])` |
| `default()` | `default(field=ParentBaseFileName, value="(none)")` |
| `rename()` | `rename(field=FileName, as=Process)` |
| `drop()` | `drop([field1, field2])` |
| `formatTime()`, `formatDuration()`, `parseTimestamp()`, `findTimestamp()`, `now()`, `duration()` | time helpers |
| `crypto:sha256()`, `crypto:md5()` | hash a *string* (not a file) |

### 2.9 Network & intel helpers

| Function | Use |
|---|---|
| `cidr(field, subnet=[...])` / `!cidr(...)` | internal vs external IP filtering |
| `ipLocation(RemoteAddressIP4)` | GeoIP fields (`RemoteAddressIP4.country`, etc.) |
| `asn(RemoteAddressIP4)` | ASN / organization |
| `rdns()` | reverse DNS. **Expensive**; use only after aggregating |
| `ioc:lookup(field=..., type=..., confidenceThreshold=...)` | CrowdStrike intel IOC lookup. Results depend on licensing. Check `type` values in the docs |
| `communityId()` | network flow hash (for third-party flow data) |

### 2.10 Conditionals: `case {}`, `match` statement, `if()`

```cql
| case {
    FileName=/^(cmd|powershell|pwsh)\.exe$/i  | category := "shell";
    FileName=/^(wscript|cscript|mshta)\.exe$/i | category := "script-host";
    test(cmdLen > 2000)                        | category := "long-cmdline";
    *                                          | category := "other";     // ALWAYS include a default
  }

| ParentBaseFileName match {
    /^w3wp\.exe$/i     => tier := "iis";
    /^javaw?\.exe$/i   => tier := "java";
    *                  => tier := "other";
  }
```

- **A `case {}` or `match {}` with no `*` branch drops every event that matches no branch.** A bare `*;` branch keeps unmatched events unchanged.
- Branches end with `;`. Each branch is a mini-pipeline: filter, then `|` assignments.
- **"Tag then keep only tagged" idiom:** end with `*;` and then `| tag=*` to keep only matching rows (used throughout §4).

### 2.11 Enrichment helpers (Falcon / NG-SIEM)

```cql
| $falcon/helper:enrich(field=LogonType)        // 3 → "Network", 10 → "RemoteInteractive"
| $falcon/helper:enrich(field=IntegrityLevel)   // 12288 → "High"
| match(file="aid_master_main.csv", field=aid, include=[ComputerName, ProductType, Version], strict=false)
```

`$falcon/helper:enrich()` is a CrowdStrike-provided saved function that maps about 100 coded fields to labels. It **rewrites the field value**, so filter or group on raw numeric values **before** enriching, or enrich first and then filter on the label. Do not mix the two. The `aid_master_*` lookup file names and columns vary by tenant and product, so check them before use.

### 2.12 Debug & validation helpers

`fieldset()` (list the fields present at this stage), `fieldstats()`, `createEvents()` (synthetic test events), `explain:asTable()` (query profiling, newer), and `sample(percentage=...)`.

---

## 3. Falcon data model: events & fields

### 3.1 Tags & core identifiers

| Field | Meaning |
|---|---|
| `#event_simpleName` | **Tag field**: the Falcon event type, e.g., `ProcessRollup2`. Always filter on it first. The `#` marks a tag, which is indexed and cheap to filter |
| `#repo` | repository. In NG-SIEM, Falcon sensor telemetry lives in `#repo="base_sensor"`, and other repos hold detections and third-party data. Repo names vary by tenant and product |
| `#type` | parser/type tag (more relevant for third-party data) |
| `#Vendor` | vendor tag on NG-SIEM data (e.g., `"crowdstrike"`) |
| `event_platform` | `Win`, `Mac`, `Lin` (plus mobile and others) |
| `aid` | Agent ID: unique sensor/host ID. **Group and join on `aid`, not `ComputerName`** |
| `cid` | Customer ID (tenant) |
| `ComputerName` | host name. Present on many events but not all. Enrich it via the `aid_master` lookup if it is missing |
| `aip` | host's external (egress) IP as seen by the cloud |
| `@timestamp` | event time (ms). `@rawstring` is the raw event and `@ingesttimestamp` the ingest time |
| `ContextTimeStamp` | sensor-side event time (epoch **seconds**) |

> Older docs, SPL-era queries and FDR exports use `event_simpleName` without `#`. In LogScale-based Falcon search and NG-SIEM it is the tag `#event_simpleName`. `#event_simpleName=X` and `in(field=#event_simpleName, values=[...])` both work. SPL fields like `RemotePort_decimal` or `ProcessId_decimal` **do not exist** in CQL.

### 3.2 Event types and key fields

Verify every field against the Event Data Dictionary for your sensor version. Entries marked † are less certain.

| Event (`#event_simpleName`) | What it is | Key fields |
|---|---|---|
| **ProcessRollup2** | process execution (Win/Mac/Lin) | `TargetProcessId` (Falcon process ID), `ParentProcessId`, `RawProcessId` (OS PID), `ImageFileName` (full path, often `\Device\HarddiskVolumeN\...`), `FileName`, `FilePath`, `CommandLine`, `ParentBaseFileName`, `GrandParentBaseFileName`†, `SHA256HashData`, `MD5HashData`, `UserName`, `UserSid`, `IntegrityLevel`, `TokenType`, `ProcessStartTime` (sec), `ImageSubsystem` |
| SyntheticProcessRollup2 | process seen without a start event (e.g., the process was already running) | same as PR2 |
| EndOfProcess† | process exit | `TargetProcessId` |
| **NetworkConnectIP4** / NetworkConnectIP6 | outbound connection | `RemoteAddressIP4`/`RemoteAddressIP6`, `RemotePort`, `LocalAddressIP4`, `LocalPort`, `Protocol` (6 = TCP, 17 = UDP), `ContextProcessId`, `ConnectionDirection`† |
| NetworkReceiveAcceptIP4 | inbound accepted connection | same as above |
| NetworkListenIP4 | listening socket | `LocalAddressIP4`, `LocalPort`, `ContextProcessId` |
| **DnsRequest** | DNS query by a process | `DomainName`, `RequestType`, `ContextProcessId`, `IP4Records`† |
| **ImageHash** | module/DLL load with hash ("ModuleLoad" is not an event name) | `ImageFileName`, `SHA256HashData`, `MD5HashData`, `ContextProcessId` |
| ClassifiedModuleLoad† | module load with classification | `ImageFileName`, `SHA256HashData`, `ContextProcessId` |
| **NewExecutableWritten**, **PeFileWritten**, **NewScriptWritten** | files written | `TargetFileName` (full path), `FileName`, `FilePath`, `ContextProcessId`, `SHA256HashData` (on some), `Size` |
| FileCreateInfo†, FileDeleteInfo†, ZipFileWritten†, other `*FileWritten` | other file activity (some is policy- or sensor-dependent) | `TargetFileName`, `ContextProcessId` |
| **AsepValueUpdate** | registry change in an auto-start (ASEP) location | `RegObjectName` (key path), `RegValueName`, `RegStringValue`, `RegOperationType`†, `ContextProcessId`, `AsepClass` |
| RegGenericValueUpdate | other monitored registry value changes | same `Reg*` fields |
| **ScheduledTaskRegistered** | scheduled task created | `TaskName`, `TaskExecCommand`, `TaskExecArguments`, `TaskAuthor`, `TaskXml`, `ClientComputerName`/`RemoteAddressIP4` (when registered remotely) |
| ServiceStarted† | service start (seen in community queries) | `ServiceDisplayName`†, `ImageFileName`, `CommandLine` |
| **UserLogon** / **UserLogonFailed2** / UserLogoff | authentication | `UserName`, `UserSid`, `LogonDomain`, `LogonType` (2 interactive, 3 network, 7 unlock, 10 RDP, 11 cached), `RemoteAddressIP4`, `LogonTime` (sec), `SubStatus`/`Status` (failures), `AuthenticationPackage`† |
| UserAccountCreated†, UserAccountAddedToGroup† | account changes | `UserName`, `GroupRid`† |
| **NamedPipeDetectInfo** | named pipe creation/detection | pipe path in `TargetFileName` (as `...\NamedPipe\<name>` in community queries) or `PipeName`†. Check both |
| ScriptControlScanTelemetry† / ScriptControlDetectInfo† | AMSI / script content | `ScriptContent`†, `ScriptContentName`† |
| CommandHistory† | console command history | `CommandHistory`† |
| DriverLoad†, InjectedThread† | kernel drivers, injection | (verify) |
| OsVersionInfo, AgentOnline | host inventory | `ProductName`†, `AgentVersion`† |

Sensor support and telemetry depth differ between Windows, macOS and Linux. Many file and registry events depend on **prevention-policy or telemetry settings**. *A zero-result hunt can mean the telemetry isn't collected.* Say so in the hunt notes.

### 3.3 Process-ID linkage (critical)

| From → To | Join fields |
|---|---|
| Child PR2 → parent PR2 | child `ParentProcessId` = parent `TargetProcessId` (same `aid`) |
| Network/DNS/File/Registry/Module event → the process that caused it | event `ContextProcessId` = PR2 `TargetProcessId` (same `aid`) |
| OS PID | `RawProcessId` (reused by the OS, so **never** join on it) |

The CQF "falconPID" idiom unifies the keys across event types:
```cql
| case {
    #event_simpleName=ProcessRollup2 | falconPID := TargetProcessId;
    *                                | falconPID := ContextProcessId;
  }
// then: groupBy([aid, falconPID], ...) or selfJoinFilter(field=[aid, falconPID], ...)
```

**Process-tree pivot** (run after a hit; fill in the values):
```cql
#event_simpleName=ProcessRollup2 aid=<aid>
| in(field="TargetProcessId", values=["<hit TargetProcessId>", "<its ParentProcessId>"])
   // repeat with children: ParentProcessId=<hit TargetProcessId>
| table([@timestamp, ComputerName, UserName, ParentBaseFileName, FileName, CommandLine, TargetProcessId, ParentProcessId], limit=200)
```

### 3.4 Path conventions

- `ImageFileName` is often a **device path** (`\Device\HarddiskVolume3\Windows\System32\cmd.exe`). **Do not anchor on `C:\`.** Match the tail instead: `ImageFileName=/\\Windows\\System32\\cmd\.exe$/i`.
- `FileName` is the basename and `FilePath` the directory. `TargetFileName` on write events is the full path.
- Use `[\\\/]` when a pattern must also match Mac/Linux paths.

### 3.5 Third-party data in NG-SIEM (brief)

Proxy, firewall, WAF, identity and cloud logs ingested into NG-SIEM are parsed into a normalized, ECS-like schema (e.g., `source.ip`, `destination.ip`, `url.domain`, `url.path`, `event.category`, `user.name`). Field availability depends on the parser and vendor. Filter on `#Vendor` / `#repo` / `#type` first and use `fieldset()` to discover fields. Use this data to cover what endpoint telemetry cannot: exploit request URLs, bytes transferred, and appliance logs.

---

## 4. Hunting patterns mapped to MITRE ATT&CK

These are **templates**: tune allow-lists to the environment. Each one assumes Windows unless stated otherwise. Run them over 7 days or less at first. Lists of LOLBins, tools and paths here are **generic behavioral logic, not report IOCs**.

### 4.1 Rare process execution / stack counting: T1204, T1036 (baseline)

```cql
// Stack executables by host prevalence; rare binaries in user-writable paths are interesting.
#event_simpleName=ProcessRollup2 event_platform=Win
// User-writable / staging locations
| ImageFileName=/\\(Users\\[^\\]+\\(AppData|Downloads|Desktop)|ProgramData|Windows\\Temp|Users\\Public|PerfLogs)\\/i
// Count distinct hosts per hash+name; rarity is the signal
| groupBy([SHA256HashData, FileName], function=[count(aid, distinct=true, as=hosts), count(as=execs), collect([ImageFileName], limit=5, separator=" | ")], limit=max)
| hosts <= 2
| sort(hosts, order=asc, limit=500)
```

### 4.2 LOLBins with suspicious arguments: T1218, T1105, T1197

```cql
#event_simpleName=ProcessRollup2 event_platform=Win
// Cheap filter: restrict to known LOLBins first
| in(field="FileName", values=["certutil.exe","mshta.exe","regsvr32.exe","rundll32.exe","bitsadmin.exe","msiexec.exe","installutil.exe","regasm.exe","regsvcs.exe","cmstp.exe","msbuild.exe","wmic.exe","forfiles.exe","odbcconf.exe"], ignoreCase=true)
// Then the expensive regex, scoped per binary; tag what matched
| case {
    FileName=/^certutil\.exe$/i  CommandLine=/(urlcache|-decode|verifyctl|-split)/i     | tech := "T1105/T1140 certutil download/decode";
    FileName=/^mshta\.exe$/i     CommandLine=/(https?:|javascript:|vbscript:)/i         | tech := "T1218.005 mshta";
    FileName=/^regsvr32\.exe$/i  CommandLine=/(\/i:|scrobj|https?:)/i                   | tech := "T1218.010 regsvr32";
    FileName=/^rundll32\.exe$/i  CommandLine=/(javascript:|https?:|\\AppData\\|\\Temp\\|,#\d+)/i | tech := "T1218.011 rundll32";
    FileName=/^bitsadmin\.exe$/i CommandLine=/(\/transfer|\/addfile)/i                  | tech := "T1197 BITS";
    FileName=/^msiexec\.exe$/i   CommandLine=/https?:/i                                 | tech := "T1218.007 msiexec remote package";
    FileName=/^wmic\.exe$/i      CommandLine=/(\/format:|process\s+call\s+create)/i     | tech := "T1047/T1220 wmic";
    *;                           // pass-through, untagged
  }
// Keep only tagged rows
| tech=*
| table([@timestamp, aid, ComputerName, UserName, ParentBaseFileName, FileName, CommandLine, tech], limit=1000)
```

### 4.3 PowerShell encoded / obfuscated commands: T1059.001, T1027, T1140

```cql
#event_simpleName=ProcessRollup2 event_platform=Win
| FileName=/^(powershell|powershell_ise|pwsh)\.exe$/i
// -e / -ec / -en / -enc ... -encodedcommand (PowerShell accepts unambiguous prefixes); named group extracts the blob
| CommandLine=/\s[-\/]e(c|n|nc|ncodedcommand|ncoded|ncode)?\s+(?<b64>[A-Za-z0-9+\/=]{16,})/i
// Entropy of the blob + decode (PowerShell encodes as UTF-16LE)
| b64Entropy := shannonEntropy(b64)
| decoded := base64Decode(b64, charset="UTF-16LE")
// Optional: focus on download cradles / injection keywords in the decoded text
// | decoded=/(iex|invoke-expression|downloadstring|downloadfile|net\.webclient|frombase64string|-bxor|reflection\.assembly|virtualalloc)/i
// Aggregate to reduce volume, keep decoded text for review
| groupBy([decoded, ParentBaseFileName], function=[count(aid, distinct=true, as=hosts), count(as=execs), collect([ComputerName], limit=10, separator=", ")], limit=max)
| sort(hosts, order=asc, limit=500)
```
FP notes: SCCM/Intune, monitoring agents and RMM tools use `-enc` heavily. Stack by `ParentBaseFileName` and allow-list known management parents.

### 4.4 Parent/child anomalies: T1566.001, T1204.002, T1190, T1505.003

```cql
#event_simpleName=ProcessRollup2 event_platform=Win
| case {
    // Office / mail → shell or script host  (T1566.001 / T1204.002)
    ParentBaseFileName=/^(winword|excel|powerpnt|outlook|onenote|msaccess|mspub)\.exe$/i
      FileName=/^(cmd|powershell|pwsh|wscript|cscript|mshta|rundll32|regsvr32|certutil|bitsadmin)\.exe$/i
      | rule := "office-child";
    // Web/app server → shell or recon  (T1190 exploitation / T1505.003 web shell)
    ParentBaseFileName=/^(w3wp|httpd|nginx|tomcat\d*|java|javaw|php-cgi|node|sqlservr|UMWorkerProcess)\.exe$/i
      FileName=/^(cmd|powershell|pwsh|whoami|net|net1|certutil|curl|bitsadmin|nltest|systeminfo|rundll32)\.exe$/i
      | rule := "server-child";
    // Script host → shell / proxy binary
    ParentBaseFileName=/^(wscript|cscript|mshta)\.exe$/i
      FileName=/^(powershell|cmd|rundll32|regsvr32|msiexec)\.exe$/i
      | rule := "scripthost-child";
    *;
  }
| rule=*
| groupBy([rule, ParentBaseFileName, FileName, CommandLine], function=[count(aid, distinct=true, as=hosts), collect([ComputerName], limit=10, separator=", "), min(@timestamp, as=firstSeen)], limit=max)
| firstSeen := formatTime("%Y-%m-%d %H:%M:%S", field=firstSeen, timezone="UTC")
| sort(hosts, order=asc, limit=500)
```

**Masquerading: T1036.005.** A system binary name is running from the wrong path:
```cql
#event_simpleName=ProcessRollup2 event_platform=Win
| FileName=/^(svchost|lsass|services|csrss|winlogon|smss|explorer|taskhostw|rundll32)\.exe$/i
// Legit locations: \Windows\System32\, \Windows\SysWOW64\, \Windows\explorer.exe
| ImageFileName!=/\\Windows\\(System32|SysWOW64)\\[^\\]+$/i
| ImageFileName!=/\\Windows\\explorer\.exe$/i
| table([@timestamp, aid, ComputerName, ImageFileName, ParentBaseFileName, CommandLine, SHA256HashData], limit=500)
```

### 4.5 Persistence

**Registry Run keys / ASEPs: T1547.001**
```cql
in(field=#event_simpleName, values=["AsepValueUpdate","RegGenericValueUpdate"])
| event_platform=Win
| RegObjectName=/\\Software\\(WOW6432Node\\)?Microsoft\\Windows\\CurrentVersion\\(Run|RunOnce|RunOnceEx|Policies\\Explorer\\Run)$/i
// Suspicious value data: script hosts, LOLBins, user-writable paths, URLs
| RegStringValue=/(powershell|mshta|wscript|cscript|rundll32|regsvr32|\\AppData\\|\\Temp\\|\\Users\\Public\\|\\ProgramData\\|https?:\/\/)/i
| groupBy([RegValueName, RegStringValue], function=[count(aid, distinct=true, as=hosts), collect([ComputerName], limit=10, separator=", ")], limit=max)
| sort(hosts, order=asc, limit=500)
```
Other ASEP locations worth adding: `\Winlogon` (`Userinit`, `Shell`), `\Windows NT\CurrentVersion\Windows` (`Load`, `AppInit_DLLs`), `\Environment` (`UserInitMprLogonScript`; T1037.001), and `\Image File Execution Options\` (`Debugger`; T1546.012).

**Scheduled tasks: T1053.005**
```cql
#event_simpleName=ScheduledTaskRegistered event_platform=Win
// One filter stage, two regex alternatives (no function calls, so OR is fine)
| TaskExecCommand=/(\\AppData\\|\\Temp\\|\\Users\\Public\\|\\ProgramData\\|powershell|mshta|wscript|cscript|rundll32|regsvr32|cmd\.exe)/i OR TaskExecArguments=/(https?:\/\/|-enc|frombase64|iex)/i
| table([@timestamp, aid, ComputerName, TaskName, TaskAuthor, TaskExecCommand, TaskExecArguments, ClientComputerName, RemoteAddressIP4], limit=1000)
```
Pair it with process telemetry: `FileName=/^schtasks\.exe$/i CommandLine=/\/create/i`. Remote creation (`/s <host>`, or `ClientComputerName` populated) also indicates lateral movement.

**Services: T1543.003**
```cql
#event_simpleName=ProcessRollup2 event_platform=Win
| FileName=/^sc\.exe$/i
| CommandLine=/\s(create|config)\s/i
| CommandLine=/binpath=/i
| table([@timestamp, aid, ComputerName, UserName, ParentBaseFileName, CommandLine], limit=1000)
// Complements: (a) Reg* events on \SYSTEM\CurrentControlSet\Services\<name>\ImagePath;
// (b) services.exe children from user-writable paths:
//     #event_simpleName=ProcessRollup2 ParentBaseFileName=/^services\.exe$/i ImageFileName=/\\(Users|ProgramData|Windows\\Temp)\\/i
```

**WMI event subscription: T1546.003.** Hunt `scrcons.exe` children and `wmic`/PowerShell command lines containing `__EventFilter`, `CommandLineEventConsumer` or `ActiveScriptEventConsumer`.

### 4.6 Credential access: T1003

```cql
#event_simpleName=ProcessRollup2 event_platform=Win
| case {
    CommandLine=/comsvcs(\.dll)?[",\s]+(#\s*24|MiniDump)/i                        | t := "T1003.001 comsvcs MiniDump";
    FileName=/^procdump(64)?\.exe$/i CommandLine=/lsass/i                           | t := "T1003.001 procdump lsass";
    CommandLine=/(sekurlsa|lsadump|kerberos::|privilege::debug)/i                  | t := "T1003 mimikatz strings";
    FileName=/^reg\.exe$/i CommandLine=/\s(save|export)\s+hklm\\(sam|system|security)/i | t := "T1003.002 hive save";
    FileName=/^ntdsutil\.exe$/i CommandLine=/(ifm|ac\s+i\s+ntds)/i                  | t := "T1003.003 ntdsutil IFM";
    FileName=/^vssadmin\.exe$/i CommandLine=/create\s+shadow/i                      | t := "T1003.003 VSS create (NTDS staging)";
    FileName=/^(esentutl|cmd|robocopy|xcopy)\.exe$/i CommandLine=/(ntds\.dit|\\config\\SAM)/i | t := "T1003.003 ntds/SAM copy";
    *;
  }
| t=*
| table([@timestamp, aid, ComputerName, UserName, ParentBaseFileName, FileName, CommandLine, t], limit=1000)
```
Kerberoasting (T1558.003) and AS-REP roasting are better hunted in Identity Protection / DC event data than in endpoint process telemetry. If no source is available, say so.

### 4.7 Lateral movement: T1021, T1569.002, T1047

**PsExec-style remote service execution: T1569.002 / T1021.002 (target side)**
```cql
#event_simpleName=ProcessRollup2 event_platform=Win
// Known remote-exec service binaries (generic tool names, not report IOCs)
| FileName=/^(psexesvc|paexec.*|remcomsvc|csexecsvc)\.exe$/i OR ParentBaseFileName=/^(psexesvc|paexec.*|remcomsvc|csexecsvc)\.exe$/i
| table([@timestamp, aid, ComputerName, UserName, ParentBaseFileName, FileName, CommandLine], limit=1000)
```

**WMI / WinRM remote execution children: T1047 / T1021.006 (target side)**
```cql
#event_simpleName=ProcessRollup2 event_platform=Win
| ParentBaseFileName=/^(wmiprvse|wsmprovhost)\.exe$/i
| FileName=/^(cmd|powershell|pwsh|rundll32|regsvr32|mshta|certutil)\.exe$/i
| groupBy([ParentBaseFileName, FileName, CommandLine], function=[count(aid, distinct=true, as=hosts), collect([ComputerName], limit=10, separator=", ")], limit=max)
| sort(hosts, order=asc, limit=500)
```

**Remote-execution tooling: T1021.002 / T1047 / T1021.006 (source side)**
```cql
#event_simpleName=ProcessRollup2 event_platform=Win
| case {
    FileName=/^wmic\.exe$/i CommandLine=/\/node:/i                                                 | t := "T1047 wmic remote";
    FileName=/^(powershell|pwsh)\.exe$/i CommandLine=/(Invoke-Command|Enter-PSSession|New-PSSession)/i CommandLine=/-ComputerName/i | t := "T1021.006 PS remoting";
    CommandLine=/\\\\[^\\\s]+\\(ADMIN|C|IPC)\$/i                                                     | t := "T1021.002 admin share";
    FileName=/^(psexec|psexec64|paexec)\.exe$/i                                                     | t := "T1569.002 psexec client";
    *;
  }
| t=*
| table([@timestamp, aid, ComputerName, UserName, FileName, CommandLine, t], limit=1000)
```

**RDP / network logon fan-out: T1021.001 / T1078**
```cql
#event_simpleName=UserLogon event_platform=Win
// Filter on RAW LogonType codes (10 = RemoteInteractive, 3 = Network) before enriching
| in(field="LogonType", values=["10","3"])
| RemoteAddressIP4=*
| groupBy([UserName, RemoteAddressIP4, LogonType], function=[count(aid, distinct=true, as=targets), collect([ComputerName], limit=20, separator=", ")], limit=max)
// One source/user touching many hosts
| targets >= 5
| $falcon/helper:enrich(field=LogonType)
| sort(targets, order=desc, limit=200)
```

**SMB (445) to internal hosts by non-standard processes: T1021.002**
```cql
#event_simpleName=NetworkConnectIP4 event_platform=Win RemotePort=445
| cidr(RemoteAddressIP4, subnet=["10.0.0.0/8","172.16.0.0/12","192.168.0.0/16"])
// Attribute to the user-mode process; kernel-originated SMB (System) has no PR2 and drops out of an inner join
| join(query={#event_simpleName=ProcessRollup2 event_platform=Win}, field=[aid, ContextProcessId], key=[aid, TargetProcessId], include=[FileName, CommandLine], mode=inner)
| FileName!=/^(svchost|explorer)\.exe$/i
| groupBy([FileName], function=[count(RemoteAddressIP4, distinct=true, as=targets), count(aid, distinct=true, as=sources)], limit=max)
| sort(targets, order=desc, limit=200)
// COST: high — the join subquery is all PR2 events; keep the window ≤24h or switch to defineTable()+match().
```

**Named pipes: T1021.002 / T1570 / C2 frameworks**
```cql
#event_simpleName=NamedPipeDetectInfo event_platform=Win
// VERIFY FIELD: pipe name may be in TargetFileName or PipeName depending on sensor version
// Generic tool default pipe names from public reporting (PsExec/RemCom/PAExec/Cobalt Strike defaults) — not report IOCs
| TargetFileName=/\\(PSEXESVC|RemCom_communicaton|paexec|csexec|msagent_[0-9a-f]+|postex_[0-9a-f]+|status_[0-9a-f]+)/i
| table([@timestamp, aid, ComputerName, TargetFileName, ContextProcessId], limit=1000)
```
Replace these with names from the report when it gives them. Expect benign hits, because operators often rename default pipes and some legitimate software uses similar names.

### 4.8 Defense evasion & inhibit recovery: T1562, T1070, T1490

```cql
#event_simpleName=ProcessRollup2 event_platform=Win
| case {
    FileName=/^vssadmin\.exe$/i CommandLine=/delete\s+shadows/i                                     | t := "T1490 VSS delete";
    FileName=/^wmic\.exe$/i CommandLine=/shadowcopy\s+delete/i                                      | t := "T1490 WMIC shadow delete";
    FileName=/^bcdedit\.exe$/i CommandLine=/(recoveryenabled\s+no|bootstatuspolicy\s+ignoreallfailures)/i | t := "T1490 bcdedit";
    FileName=/^wbadmin\.exe$/i CommandLine=/delete\s+(catalog|systemstatebackup)/i                  | t := "T1490 wbadmin";
    FileName=/^wevtutil\.exe$/i CommandLine=/\s(cl|clear-log)\s/i                                   | t := "T1070.001 event log clear";
    CommandLine=/Set-MpPreference/i CommandLine=/-(DisableRealtimeMonitoring|DisableIOAVProtection|ExclusionPath|ExclusionProcess)/i | t := "T1562.001 Defender tamper";
    FileName=/^netsh\.exe$/i CommandLine=/(advfirewall\s+set.*state\s+off|firewall\s+set\s+opmode\s+disable)/i | t := "T1562.004 firewall off";
    FileName=/^fsutil\.exe$/i CommandLine=/usn\s+deletejournal/i                                    | t := "T1070 USN journal delete";
    *;
  }
| t=*
| table([@timestamp, aid, ComputerName, UserName, ParentBaseFileName, FileName, CommandLine, t], limit=1000)
```

### 4.9 C2 beaconing: T1071, T1573, T1571, T1568.002

**Regular outbound connections (IP-level)**
```cql
#event_simpleName=NetworkConnectIP4 event_platform=Win
// External destinations only
| !cidr(RemoteAddressIP4, subnet=["10.0.0.0/8","172.16.0.0/12","192.168.0.0/16","127.0.0.0/8","169.254.0.0/16","100.64.0.0/10","224.0.0.0/4"])
// Manual hourly bucket (avoids bucket()/timeChart() series limits)
| hour := @timestamp - (@timestamp % 3600000)
| groupBy([aid, ContextProcessId, RemoteAddressIP4, RemotePort, hour], function=count(as=perHour), limit=max)
// Per process→destination: how many distinct hours, and how regular
| groupBy([aid, ContextProcessId, RemoteAddressIP4, RemotePort], function=[count(as=activeHours), sum(perHour, as=total), avg(perHour, as=meanPerHour), stdDev(perHour, as=sdPerHour)], limit=max)
| activeHours >= 12
// Low coefficient of variation = regular cadence
| cv := sdPerHour / meanPerHour
| test(cv < 0.3)
// Attribute the process (small set now, so the join is cheaper; mode=left keeps unattributed rows)
| join(query={#event_simpleName=ProcessRollup2 event_platform=Win}, field=[aid, ContextProcessId], key=[aid, TargetProcessId], include=[FileName, ImageFileName, CommandLine], mode=left)
| asn(RemoteAddressIP4)
| sort(activeHours, order=desc, limit=500)
```
FP notes: browsers, EDR/AV, Teams/Zoom, update agents, NTP and telemetry all beacon. Exclude them by `FileName` or ASN after a first review. The `join()` subquery is still the full PR2 set for the window, so keep the window short (1–3d) or use `defineTable()`. Hourly granularity only finds persistent beacons. For short-interval jitter analysis, `neighbor()`/`series()` after a `sort()` are options, but they are advanced and version-dependent (§8).

**DNS-based C2 / DGA (high-entropy subdomains)**
```cql
#event_simpleName=DnsRequest
// Left-most label and its entropy/length
| label := splitString(field=DomainName, by="\\.", index=0)
| ent := shannonEntropy(label)
| labelLen := length(label)
| test(ent > 3.5)
| test(labelLen >= 12)
// Approximate parent domain = last two labels (multi-part TLDs like .co.uk need care)
| DomainName=/(?<parentDomain>[^.]+\.[^.]+)$/
| groupBy([parentDomain], function=[count(DomainName, distinct=true, as=subdomains), count(aid, distinct=true, as=hosts)], limit=max)
| subdomains >= 20
| sort(subdomains, order=desc, limit=200)
```
FP notes: CDNs, AV cloud lookups (many vendors encode hashes in DNS labels) and telemetry services. Allow-list them by `parentDomain`.

### 4.10 Exfiltration & staging: T1560, T1567, T1048

Falcon endpoint network events do **not** carry byte counts, so volume-based exfil hunting needs proxy, firewall or NG-SIEM third-party data (§3.5). On the endpoint, hunt the tooling:
```cql
#event_simpleName=ProcessRollup2
| case {
    FileName=/^(rclone|restic|megacmd|megasync|winscp|pscp|psftp)(\.exe)?$/i                      | t := "T1567.002/T1048 transfer tool";
    CommandLine=/rclone(\.exe)?["\s]+(copy|sync|move)\s/i                                         | t := "T1567.002 rclone copy";
    FileName=/^(curl|wget)(\.exe)?$/i CommandLine=/(\s-T\s|--upload-file|\s-F\s|--data-binary\s+@)/i | t := "T1048 curl/wget upload";
    FileName=/^(7z|7za|7zr|rar|winrar)(\.exe)?$/i CommandLine=/\s-(hp|p)\S*/i                       | t := "T1560.001 password-protected archive";
    CommandLine=/(transfer\.sh|gofile\.io|file\.io|mega\.nz|pastebin\.com|api\.telegram\.org|discord(app)?\.com\/api\/webhooks)/i | t := "T1567 web service in cmdline";
    *;
  }
| t=*
| table([@timestamp, aid, ComputerName, UserName, ParentBaseFileName, FileName, CommandLine, t], limit=1000)
```
The domain list is a generic set of commonly abused services, **not report IOCs**. Pair it with `DnsRequest` for the same domains.

### 4.11 Discovery bursts: T1087, T1082, T1016, T1018, T1069

```cql
// Many distinct recon tools launched by one parent process within 10 minutes
#event_simpleName=ProcessRollup2 event_platform=Win
| in(field="FileName", values=["whoami.exe","net.exe","net1.exe","nltest.exe","ipconfig.exe","systeminfo.exe","quser.exe","tasklist.exe","arp.exe","route.exe","netstat.exe","dsquery.exe","adfind.exe","klist.exe"], ignoreCase=true)
| win := @timestamp - (@timestamp % 600000)
| groupBy([aid, ComputerName, ParentProcessId, win], function=[count(FileName, distinct=true, as=tools), collect([FileName], limit=20, separator=", "), collect([CommandLine], limit=20, separator=" || ")], limit=max)
| tools >= 4
| sort(tools, order=desc, limit=200)
```
A burst that spans a 10-minute boundary is split across two buckets. Lower the threshold, or run a second pass with a 5-minute offset if that matters.

### 4.12 IOC sweep (hashes / IPs / domains / paths)

Use this once per report. Tag each IOC type separately so analysts can see which one hit.
```cql
// IOC SWEEP — <report name>  (IOCs copied verbatim from source; refanged; hashes lower-cased)
in(field=#event_simpleName, values=["ProcessRollup2","ImageHash","NewExecutableWritten","PeFileWritten","NewScriptWritten","DnsRequest","NetworkConnectIP4"])
| case {
    in(field="SHA256HashData", values=["<sha256-1>","<sha256-2>"], ignoreCase=true) | ioc := "sha256";
    in(field="MD5HashData", values=["<md5-1>"], ignoreCase=true)                    | ioc := "md5";
    DomainName=/(^|\.)(example-bad\.com|example-bad\.net)$/i                         | ioc := "domain";
    in(field="RemoteAddressIP4", values=["203.0.113.10","198.51.100.7"])            | ioc := "ipv4";
    TargetFileName=/\\ProgramData\\example\\loader\.dll$/i                           | ioc := "path";
    *;
  }
| ioc=*
| table([@timestamp, aid, ComputerName, #event_simpleName, ioc, FileName, TargetFileName, DomainName, RemoteAddressIP4, SHA256HashData, MD5HashData], limit=1000)
```
The placeholder values above are documentation examples (RFC 5737 IPs), so replace them. For more than about 50 IOCs, upload a CSV lookup and use `match(file=..., field=..., column=..., ignoreCase=true)` instead of long `in()` lists. Domain IOCs should match the domain and its subdomains (`(^|\.)domain$`).

---

## 5. CVE / report → hunt methodology

### 5.1 Workflow

1. **Classify the item.** Is it a CVE in an *endpoint-visible* product (server app, agent, OS component)? A CVE in a *network appliance* with no Falcon sensor (VPN, firewall, load balancer)? A malware family? A TTP write-up? For appliances, endpoint hunts can only cover **post-exploitation on hosts that interact with the appliance**. State this limitation explicitly and point to the log source needed.
2. **Extract hunt material** from the source into a working table:
   - affected product, its **process names** and install paths;
   - exploitation artifacts: child processes, dropped files (web shells, DLLs), written paths, registry keys, named pipes, services and tasks;
   - IOCs: hashes, IPs, domains, URLs, file names, pipe names. Mutexes are generally **not** visible in Falcon telemetry;
   - post-exploitation behavior: recon commands, credential access, tunneling/proxy tools, lateral movement, persistence;
   - ATT&CK techniques the report names. Map unnamed ones yourself and mark them "(analyst-mapped)".
3. **Write at least one hunt for each applicable layer:**
   - **Layer A, IOC sweep** (§4.12): fast and high-confidence, but decays quickly.
   - **Layer B, exploitation behavior:** the vulnerable process spawning shells or LOLBins, or writing executables or scripts to web roots and temp folders (§4.4 server-child pattern, scoped to the product's process names).
   - **Layer C, post-exploitation TTPs:** persistence, credential and C2 patterns from §4, *tightened with report specifics* (exact command fragments, paths, tool names).
   - **Layer D, exposure/scoping** (optional): which hosts run the vulnerable product. Example: `#event_simpleName=ProcessRollup2 ImageFileName=/\\<Product>\\<binary>\.exe$/i | groupBy([aid, ComputerName], function=selectLast([ImageFileName, SHA256HashData]))`.
4. **Pivot plan.** List what to run next on a hit: the process tree on `aid` + `TargetProcessId` (§3.3), `DnsRequest`/`NetworkConnectIP4` by `ContextProcessId`, file writes by the same process, and logons on the host ±1h.
5. **Validate** (§7.4) and record expected false positives.

### 5.2 Pivot cheat-sheet

| Report artifact | Event(s) | Field(s) |
|---|---|---|
| Process name / path | ProcessRollup2 | `FileName`, `ImageFileName` |
| Command-line fragment | ProcessRollup2 | `CommandLine` (regex `/i`) |
| Parent process | ProcessRollup2 | `ParentBaseFileName` |
| File hash (SHA256/MD5) | ProcessRollup2, ImageHash, *FileWritten | `SHA256HashData`, `MD5HashData` |
| Dropped file path / web shell | NewScriptWritten, NewExecutableWritten, PeFileWritten | `TargetFileName` |
| DLL sideload | ImageHash (+ PR2 for the loader) | `ImageFileName`, `SHA256HashData`, `ContextProcessId` |
| Domain | DnsRequest | `DomainName` |
| IP / port | NetworkConnectIP4 / NetworkReceiveAcceptIP4 | `RemoteAddressIP4`, `RemotePort`, `LocalPort` |
| Listening backdoor port | NetworkListenIP4 | `LocalPort`, `ContextProcessId` |
| Registry persistence | AsepValueUpdate, RegGenericValueUpdate | `RegObjectName`, `RegValueName`, `RegStringValue` |
| Scheduled task | ScheduledTaskRegistered | `TaskName`, `TaskExecCommand`, `TaskExecArguments` |
| Named pipe | NamedPipeDetectInfo | `TargetFileName` / `PipeName` (verify) |
| Account abuse | UserLogon, UserLogonFailed2 | `UserName`, `LogonType`, `RemoteAddressIP4` |
| URL path / exploit HTTP request | **Not in endpoint telemetry**. Needs web server, WAF or proxy logs in NG-SIEM | normalized fields such as `url.path` (parser-dependent) |

### 5.3 Worked micro-example (generic pattern, fictitious product)

> *Advisory (fictitious):* "CVE-XXXX-YYYY in ExampleApp (Java) allows unauthenticated RCE. Observed exploitation spawns `cmd.exe /c powershell -enc ...` from `java.exe` under `\Program Files\ExampleApp\`, then drops `\ProgramData\ex\upd.dll` and creates the task `ExampleUpdate`."

```cql
// Layer B — exploitation behavior, scoped to hosts running ExampleApp
defineTable(name="exampleapp_hosts", start=30d,
    query={#event_simpleName=ProcessRollup2 event_platform=Win ImageFileName=/\\ExampleApp\\.*\\javaw?\.exe$/i},
    include=[aid])
| #event_simpleName=ProcessRollup2 event_platform=Win
| ParentBaseFileName=/^javaw?\.exe$/i
| FileName=/^(cmd|powershell|pwsh|rundll32|certutil|curl)\.exe$/i
| match(table="exampleapp_hosts", field=aid, column=aid, strict=true)
| table([@timestamp, aid, ComputerName, UserName, ParentBaseFileName, FileName, CommandLine], limit=1000)
```
- Layer A / C: `TargetFileName=/\\ProgramData\\ex\\upd\.dll$/i` across the write events, plus `#event_simpleName=ScheduledTaskRegistered TaskName=/^\\?ExampleUpdate$/i`.
- ATT&CK: T1190 → T1059.003/T1059.001 → T1053.005, plus T1574.002 if the DLL is sideloaded.

---

## 6. Team style conventions & output template

### 6.1 Conventions (mandatory)

1. **One hunt = one hypothesis.** Split multi-idea hunts.
2. **Header comment block** inside the query (so it survives copy-paste into Falcon), plus the markdown wrapper below.
3. **Comment every pipeline stage** with `//` explaining *why*, not just what.
4. **Stage order:** time (optional `setTimeInterval`) → tags (`#event_simpleName`, `#repo`) → platform → cheap exact/`in()` filters → regex filters → enrichment/joins → assignments → aggregation → post-aggregation filters → presentation (`table`/`select`/`sort`).
5. **Case-insensitive** matching for every file name, path, domain and command line (`/i` or `ignoreCase=true`).
6. **Anchors:** `^...$` on basenames, and `\\...$` tail anchors on paths. Never anchor on drive letters.
7. **Fleet-safe output:** always include `aid` and `ComputerName`, and `UserName` where it applies. Use `limit=max` on `groupBy` and an explicit `limit=` on `table`/`sort`.
8. **IOC hygiene:** IOCs come only from the source, verbatim (refanged and lower-cased hashes), with the source cited. Generic behavioral lists (LOLBins, commonly abused services, default pipe names) must be labelled "behavioral, not report IOCs".
9. **Naming:** Hunt ID `CTI-YYYYMMDD-<source-slug>-NN`. Titles use verb + object, e.g., "Java app server spawning encoded PowerShell".
10. **Uncertainty markers:** `// VERIFY FIELD:` (field/event not confirmed), `// UNVERIFIED:` (function or syntax not confirmed) and `// TELEMETRY:` (event depends on policy or sensor version).
11. **Times** are displayed in UTC: use `timezone="UTC"` in `formatTime()` and label the field accordingly.
12. **Read-only.** Hunts never include response actions (RTR, containment). Those are human decisions.
13. **Mixed AND/OR is always parenthesized.** Prefer one filter per pipeline stage for readability.

### 6.2 Hunt file template

````markdown
### <HUNT-ID> — <Title>

- **Source:** [<report title>](<url>) (<publisher>, <date>) · **CVE:** <CVE-ID or n/a>
- **Hypothesis:** <one sentence: "If <actor/malware> did <behavior> in our estate, we expect to see <telemetry pattern>.">
- **ATT&CK:** <T####(.###) Technique name>[, ...] (mark "(analyst-mapped)" when not stated in source)
- **Type:** IOC | Behavioral | Exposure · **Platform:** Win | Mac | Lin
- **Data sources:** `#event_simpleName=<...>` [+ required telemetry/policy]
- **Recommended window:** <e.g., 7d; 30d for IOC sweep> · **Cost:** low | medium | high
- **Hit confidence:** high | medium | low

```cql
// =====================================================================
// HUNT-ID   : <HUNT-ID>
// TITLE     : <Title>
// HYPOTHESIS: <one line>
// ATT&CK    : <T####.###>, ...
// SOURCE    : <url>
// AUTHOR    : <your GitHub handle>
// =====================================================================

// [1] Scope: event type + platform (tag filters first = fastest)
#event_simpleName=ProcessRollup2 event_platform=Win
// [2] Cheap exact filter to shrink the set before regex
| in(field="ParentBaseFileName", values=["..."], ignoreCase=true)
// [3] Behavioral regex from the report
| CommandLine=/.../i
// [4] Aggregate to fleet view: rarity is the signal
| groupBy([...], function=[count(aid, distinct=true, as=hosts), ...], limit=max)
// [5] Present analyst-ready columns
| sort(hosts, order=asc, limit=500)
```

**Tuning / false positives**
- <Known benign sources (e.g., SCCM `CcmExec.exe` parents) and the exact exclusion stage to add (`| !in(...)`).>
- <Thresholds to adjust and why.>

**Validation**
- <Control query (drop step [3], expect non-zero rows); `fieldset()` check; Atomic Red Team test ID if applicable.>

**Triage / next pivots**
- <Process tree on aid+TargetProcessId; DnsRequest/NetworkConnectIP4 by ContextProcessId; file writes; logons ±1h.>

**Notes / limitations**
- <Telemetry gaps, appliance blind spots, VERIFY FIELD / UNVERIFIED items.>
````

### 6.3 Repository layout

- One hunt per markdown file under `hunts/<category>/`, where `<category>` is one of `cve`, `windows`, `linux-macos`, `identity-cloud`, `network-edge` or `malware-ttps` (see the README for the category rules).
- File names: `cve-<year>-<number>-<short-title>.md` in `hunts/cve/` (named after the first CVE the hunt covers), otherwise `<short-title>.md`. A numeric suffix (`-2`, `-3`) is added when two hunts would get the same name. The hunt ID `CTI-YYYYMMDD-<topic>-NN` is kept in each file's metadata table and query header.
- Each hunt file contains: H1 title, a metadata table (hunt ID, category, date added, source, MITRE ATT&CK, CVE, type, platform / data source), a short description (the hypothesis), the CQL query in a fenced `cql` block, and the tuning, validation, triage and limitations notes.
- The README holds the searchable index of all hunts.

---

## 7. Common pitfalls, performance & validation

### 7.1 Performance

- **Filter on tags first.** `#event_simpleName` (and `#repo` in NG-SIEM) belong on line 1. A query without `#event_simpleName` scans every event type.
- **Exact and `in()` before regex.** Narrow on `FileName` or `ParentBaseFileName` before a regex on `CommandLine`, the costliest field to scan.
- **Avoid leading-wildcard globs and free-text searches** (`*foo*`, bare `"foo"`) over large sets. If you must, scope them tightly first.
- **Short windows first** (24h–7d), widening only once the query is tuned. Expensive stacking over 30d+ may need to run in chunks.
- **Aggregate before you enrich.** Run `rdns()`, `asn()`, `ipLocation()` and large `match()` lookups after `groupBy()` has reduced the rows, except when you need the enriched field for filtering (then enrich first).
- **Prefer `defineTable()` + `match()` over `join()`** for large subqueries. `join()` truncates silently once its cap is reached.
- **Bound `collect()`** with `limit=`.
- **Prefer one big regex with alternation** over many sequential regex stages on the same field.
- Watch UI warnings for "groupBy limit reached", truncated results, and timeouts.

### 7.2 Correctness traps

| Trap | Fix |
|---|---|
| `OR` binds tighter than `AND` | Always parenthesize mixed logic |
| Case-sensitive `=` and globs | `/.../i` or `ignoreCase=true` |
| `field!=x` also matches events **without** the field | Add `field=*` when absence shouldn't qualify |
| Regex with named groups **drops non-matches** | Use `regex(..., strict=false)` or a `case {}` with `*` |
| `case {}` / `match {}` without `*` drops events | Add `*;`, then `| tag=*` if you only want tagged rows |
| Field-to-field compare written as `a != b` | `test(a != b)` |
| Function calls inside `test()` / `eval()` / `case` conditions | Assign to a field first, then compare |
| `ImageFileName` device paths | Tail-anchor paths, never `C:\` |
| Seconds vs ms timestamps | Multiply seconds fields by 1000 before comparing with `@timestamp` |
| Joining on `RawProcessId` or `ComputerName` | Join on `aid` + `TargetProcessId`/`ContextProcessId` |
| `$falcon/helper:enrich()` rewrites values | Filter on the raw code before enriching, or on the label after |
| `table()` / `sort()` / `head()` default about 200 rows | Set `limit=` |
| `bucket()` / `timeChart()` series cap | Manual `@timestamp % span` buckets for per-entity math |
| Converted SPL queries (`_decimal` fields, `stats`, `eval x=`, `rex`) | Rewrite natively |
| Defanged IOCs (`hxxp`, `[.]`) | Refang before querying |
| `UserName` format differs (`DOMAIN\user`, `user`, UPN) | Tail regex: `UserName=/(^|\\)jdoe$/i` |
| Zero results read as "clean" | Zero may mean **no telemetry**. Run the control query (§7.4) |
| Unescaped `/` inside `/regex/` | Escape as `\/` (URLs!) |
| Unescaped `.` in domains/filenames | `evil\.com`, `cmd\.exe` |

### 7.3 False-positive-prone fields & tuning

- **`CommandLine`:** it is highly variable, and management tools (SCCM `CcmExec.exe`, Intune `IntuneManagementExtension.exe`, Tanium, RMM, backup agents) produce noise. Allow-list by **parent + image path**, not by command-line substring alone, because attackers can append benign-looking strings.
- **`ParentBaseFileName`:** `explorer.exe`, `svchost.exe` and `services.exe` are parents of almost everything. Use `GrandParentBaseFileName` (if present) or a process-tree pivot.
- **`UserName`:** `SYSTEM`, service accounts and machine accounts (`HOST$`) behave differently. Split analysis by `UserSid` (`S-1-5-18` = SYSTEM).
- **Network IPs:** CDNs and cloud ranges are shared. Pair IP IOCs with time windows and process context, and favor domains plus process attribution.
- **Hash IOCs:** reliable but brittle. They miss repacked samples.
- **Rarity thresholds** (`hosts <= 2`): tune them to fleet size and document the chosen value.
- Exclusions go **after** the main filters, as a clearly commented, dated stage:
  ```cql
  // EXCLUSIONS (reviewed 2026-10-17): software distribution parents
  | !in(field="ParentBaseFileName", values=["CcmExec.exe","IntuneManagementExtension.exe"], ignoreCase=true)
  ```

### 7.4 Validation checklist (run for every new hunt)

1. **Syntax:** paste the query into Advanced Event Search / NG-SIEM search over 1h and check that the editor reports no errors.
2. **Telemetry control:** remove the behavioral filters, keep only the `#event_simpleName` and platform scope, and confirm events exist. Add `| fieldset()` to confirm every referenced field is present.
3. **Positive test:** where safe and authorized, reproduce the behavior on a test host (for example an Atomic Red Team test for the technique ID) and confirm the hunt fires.
4. **Synthetic test** for parsing logic. `createEvents()` builds test events from raw strings:
   `createEvents(["CommandLine=\"powershell -enc SQBFAFgA\""]) | kvParse() | ...`. Check the `createEvents()` docs for exact input format.
5. **Volume sanity:** if the hunt returns thousands of rows, it is a baseline, not a hunt. Aggregate and tighten.
6. **Cost:** check query runtime. Optionally profile with `explain:asTable()` (newer function).
7. **Peer read:** confirm the hypothesis, ATT&CK mapping and FP notes make sense to a human analyst.

---

## 8. Version / platform variance & known uncertainties

| Area | Note |
|---|---|
| **Product surface** | Legacy Falcon "Event Search" used **Splunk SPL**. Current Falcon Insight "Advanced Event Search" and **Next-Gen SIEM** use CQL on LogScale. Self-hosted LogScale with Falcon Data Replicator (FDR) data may have different tags, field casing and repo layout, depending on the parser. |
| `#repo` values | `base_sensor` for Falcon telemetry in NG-SIEM is widely used. Other repos (detections, third-party) differ by tenant. Verify them in the UI. |
| Newer functions | `correlate()`, `defineTable()`, `neighbor()`, `text:*`, `array:*`, `explain:asTable()`, `readFile()` and the sequence functions were added over time. Older tenants or LogScale versions may lack them. Fall back to `join()`, `selfJoinFilter()`, regex and `groupBy()`. |
| `match()` multi-column ad-hoc joins | Documented for lookup files. Use the composite-key fallback (§2.6) if a multi-key ad-hoc table match errors. |
| Functions inside `test()` / `eval()` / `case` | Community guidance says to assign function results to a field first. Behavior has varied, so always assign, then compare. |
| `if()` with regex | Reported as unsupported. Use `case {}`. |
| `bucket()` / `timeChart()` default series limit | Believed to be about 10 (`limit` param). Verify if it matters. |
| Default row caps | About 200 for `table`/`sort`/`head`/`tail`, and about 20k for `groupBy`. Exact defaults and maxima vary by version and cluster settings. |
| `join()` cap | Subquery output is capped (`limit`/`max` params). Community sources cite about 200k rows. Truncation is silent. |
| Event/fields marked † in §3.2 | Seen in community or CrowdStrike posts, but field sets vary by sensor version and OS: `ServiceStarted`, `GrandParentBaseFileName`, `ConnectionDirection`, `IP4Records`, `RegOperationType`, `PipeName`, `ScriptControl*`/`ScriptContent`, `CommandHistory`, `UserAccount*`, `DriverLoad`, `InjectedThread`, `ClassifiedModuleLoad`, `EndOfProcess`, `FileCreateInfo`/`FileDeleteInfo`/`ZipFileWritten`. **Check them in the Event Data Dictionary.** |
| `$falcon/helper:enrich()` | A CrowdStrike-provided package function available in Falcon's LogScale-based search and NG-SIEM. It is not in vanilla self-hosted LogScale. |
| `aid_master_main.csv` | A CrowdStrike-provided lookup in many tenants. Name and columns can differ (e.g., `aid_master_details.csv`). |
| `ioc:lookup()` | Requires CrowdStrike Intel entitlement. Parameter values (`type`, `confidenceThreshold`) need checking in the docs. |
| Regex engine | LogScale's JitRex engine is not PCRE. Avoid lookbehind and backreferences unless tested. Flags beyond `i`/`m`/`d` need checking. |
| `splitString()` index | `by` is a regex. Negative-index support is not confirmed, so prefer regex extraction for "last element", e.g., `ImageFileName=/\\(?<exe>[^\\]+)$/`. |
| `formatTime()` `unit` | Use it for seconds-based fields. Check accepted values in the docs. |

---

## 9. References

- LogScale / CQL function index: https://library.humio.com/data-analysis/functions.html
- Aggregate functions (and the single-row rules): https://library.humio.com/data-analysis/functions-aggregate.html
- Filter functions: https://library.humio.com/data-analysis/functions-filter.html
- Data-manipulation functions: https://library.humio.com/data-analysis/functions-data-manipulation.html
- Operators & precedence: https://library.humio.com/data-analysis/syntax-operators.html
- Conditional evaluation (`case`, `match`, `if`): https://library.humio.com/data-analysis/syntax-conditional.html
- Regex syntax: https://library.humio.com/data-analysis/syntax-regex.html
- `defineTable()`: https://library.humio.com/crowdstrike-query-language/functions-definetable.html
- `match()`: https://library.humio.com/crowdstrike-query-language/functions-match.html
- `setTimeInterval()`: https://library.humio.com/data-analysis/functions-settimeinterval.html
- `base64Decode()`: https://library.humio.com/crowdstrike-query-language/functions-base64decode.html
- `shannonEntropy()`: https://library.humio.com/data-analysis/functions-shannonentropy.html
- CrowdStrike LogScale community content (Cool Query Friday archive, helpful queries): https://github.com/CrowdStrike/logscale-community-content
- CQF "Decoding PowerShell Base64 and Entropy" (2022-09-23): https://www.reddit.com/r/crowdstrike/comments/xm7lsn/
- CQF "Falcon Helper" (2023-12-22): https://www.reddit.com/r/crowdstrike/comments/18off35/
- Community CQL gotchas (unofficial; verify): https://github.com/cs-shadowbq/CQL-Queries/blob/main/Gotchas.md
- Falcon Event Data Dictionary: **Falcon console → Documentation → Event Data Dictionary** (authoritative field list; login required)
- MITRE ATT&CK Enterprise: https://attack.mitre.org/

---

## 10. Review lessons & practical tips

Tips collected while reviewing hunts in this repository.

- Unix shell-spawn hunts must include `dash` in the shell name match (e.g. /^(sh|bash|dash|zsh|ksh)$/), since /bin/sh is dash on Debian/Ubuntu.
- Web-shell / tunneling hunts (e.g. Suo5) should map T1572 Protocol Tunneling alongside T1090.001.
- Falcon has no HTTP URL / User-Agent telemetry; web-log IOCs (paths, UAs) belong in notes as WAF/proxy-only, not in CQL.
- In `in()` on numeric fields (e.g. `RemotePort`), quote values as strings (`values=["443","22"]`), matching the `LogonType` example; generated queries sometimes contained bare numbers.
- On network events (`NetworkConnectIP4`), allowlist hosts by `aid`, not `ComputerName`; `ComputerName` may be unpopulated there, so `ComputerName=*` can silently drop every row.
- Don't combine comparisons with `AND`/`OR` inside one `test()`; chain separate `test()` stages (AND) or use a `case {}` branch per alternative (OR). Generated queries sometimes contained `test((a >= 45) OR ((a >= 24) AND (b >= 5)))`.
- Names copied from vendor blogs (e.g. CA/signer names like "EM OV CS CA – G3B") often carry typographic en/em dashes; in CQL regexes match either with `[–-]` instead of the literal dash, or real telemetry with an ASCII hyphen will be missed.
- Do not put `join()` (or other aggregate/subquery functions) inside a `case {}` branch; branches hold filters and assignments only. Tag the branch and resolve the process in a separate query or a top-level join. Generated queries sometimes contained a join() inside a case branch for an ImageHash module-to-vdaemon attribution.
- The `[–-]` typographic-dash rule applies only to strings copied from vendor prose (signer names, quoted text), not to Linux binary names. Versioned PHP workers are named like `php-fpm8.2` / `php8.1` with no separator, so match `php-fpm[0-9.]*|php[0-9.]*`; generated queries sometimes contained `php-fpm([–-][0-9.]+)?`, which misses them.
- Falcon usually writes SMB/network-share file paths in TargetFileName as `\Device\Mup\server\share\...`, not only `\\server\share\...`; UNC-share regexes should accept both forms (a generated query matched only the `\\\\` form).
- Version-scoping regexes over ImageFileName/CommandLine must tie bare major numbers (e.g. Java `21`/`25`/`27`, NGINX Plus `34`–`37`) to a product token (`jdk|jre|temurin|corretto|zulu|openjdk|java`, `nginx-plus`); generated queries sometimes contained `(^|[^0-9])21(\.0\.x)?([^0-9.]|$)`, which matches any unrelated "21" path segment.
- `collect([a, b])` writes its results back into fields `a` and `b`; there is no `_collect` output field, so list the collected field names in `table()` (generated queries referenced `_collect` in six hunts, which returns empty columns).
- Vendor IOC notation such as Base64 tails `X=`, `X==`, `XY=` uses X/Y as placeholders for any character; translate them to character classes (e.g. `[A-Za-z0-9+\/]={1,2}`) rather than matching literal letters.
- Each hunt's Hypothesis must state the specific expected observable from the source (actor/tool, event, artifact); generated queries sometimes contained a generic "If the reported activity occurred, <title> will surface matching telemetry" template for every hunt.
- Entra ID audit-log hunts must match Entra's real operation names (e.g. 'Add member to role', 'Add eligible member to role', 'Add/Update/Delete conditional access policy', 'User/Admin registered security info', 'Reset user password'); a generated query used generic `(add|register).*authentication method` regexes that miss MFA-method changes, which Entra logs as 'security info'. Mark repo/dataset tags as placeholders.
- For malware that spoofs its process name/argv (e.g. ZQAgent posing as `/usr/bin/dbus-daemon --session ...`), do not prefilter on `FileName`; match the spoofed `CommandLine` and require `ImageFileName!=` the genuine binary path, otherwise the real ELF (whose FileName differs) is filtered out and genuine daemons flood the results.
- `join(include=[...])` overwrites same-named fields on the outer event (e.g. `CommandLine`, `FileName`); copy the child value first (`| childCommandLine := CommandLine`) when you need both child and parent context. a generated query joined a MONAI Label parent's CommandLine over the child shell's.
- Linux cron persistence paths are directory-based (`/etc/crontab`, `/etc/cron.d/<name>`, `/etc/cron.{hourly,daily,...}/<name>`, `/var/spool/cron/crontabs/<user>`); match the path, not a basename starting with `cron` (a generated query used `/cron[^/]*$`, which misses every real cron file).
- PowerShell's `Add-Type -Language` value for JavaScript is `JScript`; when a vendor says "JavaScript language option", match `(jscript|javascript)`.
- In secret-file hunts, bound `.env` (e.g. `\.env([^A-Za-z]|$)`) so it does not match `.environment`, `.envoy` and similar substrings; a generated query used a bare `\.env`. (The same issue recurred the 2026-11-03 PHP-worker issue with `php[^\/\\]{0,40}`; fixed to `php-fpm[0-9.]{0,10}|php-cgi[0-9.]{0,10}|php[0-9.]{0,10}`.)
- Web-RCE child-process hunts must not rely on direct children only: PHP `system()`/`exec()`/`shell_exec()` launch commands through `/bin/sh -c` (IIS through `cmd.exe /c`), so the utility's parent is the shell; add a branch matching `ParentBaseFileName` = shell and `GrandParentBaseFileName`† = web/PHP worker. a generated query matched only `ParentBaseFileName` = web worker for curl/wget/id/whoami/uname.
- DLL side-loading maps to **T1574.001 Hijack Execution Flow: DLL**; ATT&CK v17 deprecated T1574.002 DLL Side-Loading and merged it into T1574.001 (Flashpoint's TCLBanker report already uses T1574.001). The §5 example "T1574.002 if the DLL is sideloaded" is outdated; generated queries sometimes contained T1574.002. Write `T1574.001 DLL (side-loading; formerly T1574.002)`.
- Secret-access hunts (".env", `/proc/*/environ`, `~/.aws/credentials`, etc.) must not prefilter the child's `FileName` to a short shell/utility list; any descendant (grep, find, tar, python, node scripts) can read them, so require lineage + the secret-path evidence instead. For cloud-metadata theft (T1552.005), pair the command-line hunt with a `NetworkConnectIP4` to 169.254.169.254 hunt attributed to the descendant process via `ContextProcessId`; a generated query covered only command lines.
- Entra audit operation names can carry a trailing space (notably `Update application – Certificates and secrets management `, with an en dash), so anchor operation-name regexes with `\s*$` instead of a bare `$`, and include `Add service principal credentials` for service-principal secrets; a generated query's `...management)$/i` would miss the real event.
- RMM-install hunts must not rely on `sc.exe create` / `New-Service` alone; MSI/EXE installers for ScreenConnect and similar tools register their service through Windows Installer. Add a branch for RMM agents launched by `services.exe` and report first-seen per `aid`. For Defender tampering, match both `-Flag $true` and `-Flag:$true` (`[\s:]{1,5}`), and do not drop a single command that sets several `-Disable*` flags when thresholding on distinct flags.
- When the vulnerable product runs on a generic runtime (Rejetto HFS 3.x on `node`, ArcGIS/Tomcat on `java`), do not treat every `node.exe`/`java.exe` parent spawning a shell as a hit; scope the runtime branch to hosts where the product is seen (`defineTable` of the product process + `match(..., strict=false)` flag on `aid`) and bound the product token in `CommandLine` (e.g. `(^|[\\\/\s"@])hfs([\\\/\s".@]|$)`, not bare `/hfs/i`). the same issue recurred the 2026-11-25 `join(include=[FileName])` overwrite on a file-write event; copy `writtenFileName := FileName` first.
- CVE-2024-4577 (PHP-CGI soft hyphen) command-line regexes must tie the soft hyphen (`\xad` or `%ad`) directly to the `d`/`s` option or to the `-d allow_url_include|auto_prepend_file` overrides; a generated query's `(%ad|­).{0,20}(-d|-s|d|s)` matched any later `d` or `s`. Also give each hunt's **CVE:** line only the CVEs that hunt covers, not every CVE in the article.
- Unix CLI option regexes must be case-sensitive: `ssh -N`/`-R` differ from `-n`/`-r`, so drop the `/i` flag on option matches and allow bundled flags (e.g. `-[A-Za-z]{0,4}R`); keep `/i` only for paths and program names. Reverse-shell FIFO hunts should also accept `mknod <path> p` and `sh -i`/`ash -i` without the `/bin/` prefix (BusyBox).
- Short IOC file names (e.g. `i.ps1`) must be bounded on both sides (`(^|[\\\/\s"'])i\.ps1([^A-Za-z0-9]|$)`); a generated query's bare `/i\.ps1/i` also matched the same campaign's `run-ai.ps1`. Do not add very common write targets (browser `Secure Preferences`, `Cookies`) as standalone `case {}` branches in IOC hunts that end in `table(limit=1000)`; they flood the rows and hide real IOC hits, so require the writer process or pivot from a confirmed host.
- Office template-persistence hunts (Word/Excel STARTUP folder, T1137.001) must not filter on `NewScriptWritten`/`NewExecutableWritten`/`PeFileWritten` or assume a `.dotm` extension: templates are Office documents, so match `/^([A-Za-z]{1,40}FileWritten|FileCreateInfo)$/` (†) and any file name under `\Microsoft\Word\STARTUP\`; when the source gives no extension, do not add one. Avoid an inner `join` to the writer process for rare-path writes; keep `ContextProcessId` for the pivot instead.
- Regex literals with a slash or backslashes broke in Falcon (HTTP 400 "Invalid escape sequence" when backslashes arrived single, and "Unclosed group" when a bare `/` in `set /a` ended the `/.../` literal; `/` inside `[/]` may also end it). When a pattern needs a literal `/` or `\`, prefer the quoted function form `| regex(regex="...", field=CommandLine, flags="i")` (drops non-matches) and avoid backslash escapes by using character classes: `[.]`, `[+]`, and `[^A-Za-z0-9]` for a path separator. This form has been confirmed to work in Falcon.
- LogScale silently caps raw (non-aggregating) searches at 200 events, and `table()` also defaults to 200 rows. Every hunt should get `| tail(10000)` placed immediately before the mandatory EventTime line, and the final mandatory `table([...])` ends with `, limit=10000)`. Keep the mandatory three-line ending last and in order.
- A join() subquery that is a plain filter with no aggregate can hit the implied 200-event limit, which applies to subqueries too (LogScale "Returned Events" docs). In hunts that correlate through a process lookup, end that subquery with `| tail(10000)` inside the braces, after any closing parenthesis of an OR group, e.g. `join(query={#event_simpleName=ProcessRollup2 ... | tail(10000)}, field=...)`. The cid_name join already aggregates with groupBy, so it needs no tail.
