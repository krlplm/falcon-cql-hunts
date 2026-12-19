# Detect KeyDrift staging and injection indicators

| Field | Value |
|---|---|
| Hunt ID | `CTI-20261029-keydrift-02` |
| Category | Network & edge (`hunts/network-edge/`) |
| Date added | 2026-10-29 |
| Report / topic | Cisco Talos — KeyDrift / UAT-11473 |
| Source | [Cisco Talos — Inside KeyDrift: Analyzing historical UAT-11473 activity on Cisco SD-WAN](https://blog.talosintelligence.com/uat-11473-keydrift/) (2026-10-28) · **CVE:** CVE-2026-20127 |
| MITRE ATT&CK | T1059.004 Unix Shell; T1070.006 Timestomp; T1055.008 Process Injection: Ptrace System Calls (source mappings; indicators require confirmation). |
| CVE | CVE-2026-20127 |
| Type | Behavioral |
| Platform / data source | Platform: Lin · Data sources: `#event_simpleName=ProcessRollup2`, `ImageHash`; Linux module coverage required |
| Recommended window | 24h–7d first; widen in chunks |
| Query cost | high |
| Hit confidence | medium |

## Description

If the KeyDrift deployment chain runs on monitored Linux hosts, executable remounts, reference-metadata commands, injector launches or PolyFlame module activity in vdaemon may expose staging.

## Query

```cql
// =====================================================================
// HUNT-ID   : CTI-20261029-keydrift-02
// TITLE     : Detect KeyDrift staging and injection indicators
// HYPOTHESIS: If the KeyDrift deployment chain runs on monitored Linux hosts, executable remounts, reference-metadata commands, injector launches or PolyFlame module activity in vdaemon may expose staging.
// ATT&CK    : T1059.004 Unix Shell; T1070.006 Timestomp; T1055.008 Process Injection: Ptrace System Calls (source mappings; indicators require confirmation).
// SOURCE    : https://blog.talosintelligence.com/uat-11473-keydrift/
// AUTHOR    : krlplm
// =====================================================================
// TELEMETRY: ImageHash coverage for injected Linux modules varies; manual mapping may be invisible.
#event_simpleName=/^(ProcessRollup2|ImageHash)$/ event_platform=Lin
// Alternative indicators of one staging chain, not an enforced sequence.
// Utility/shell names are behavioral, not report IOCs; include dash for /bin/sh systems.
| case {
    #event_simpleName=ProcessRollup2 FileName=/^(mount|sh|bash|dash|zsh|ksh)$/i
      CommandLine=/(^|[\s\/])mount\s/i
      CommandLine=/\/rootfs\.rw([\s"']|$)/i
      CommandLine=/\bremount\b/i CommandLine=/(^|[,\s])exec([,\s"']|$)/i
      | signal := "overlay remounted executable";
    #event_simpleName=ProcessRollup2 FileName=/^(touch|chmod|sh|bash|dash|zsh|ksh)$/i
      CommandLine=/(^|[\s\/])(touch|chmod)\s.*[–-][–-]reference=/i
      | signal := "reference metadata staging";
    #event_simpleName=ProcessRollup2 FileName=/^rsshd$/i
      | signal := "reported ptrace injector launched; verify target PID";
    #event_simpleName=ImageHash ImageFileName=/\/libdssl\.so$/i
      // join() is not used inside case{}; resolve ContextProcessId to the PR2 TargetProcessId in triage to confirm the host process is vdaemon.
      | signal := "PolyFlame module (libdssl.so) loaded; confirm host process is vdaemon";
    *;
  }
// Preserve tagged deployment indicators only.
| signal=*
// Keep source event and module path for distinguishing target from injector.
| table([@timestamp, aid, ComputerName, UserName, #event_simpleName, signal, FileName, ImageFileName, CommandLine, TargetProcessId, ParentProcessId, ContextProcessId], limit=1000)
```

## Tuning / false positives

- Talos notes executable remounting in legitimate launcher logic too. chmod --reference= copies permissions, not timestamps; it is a staging lead, whereas touch --reference= can copy timestamps. Administrative scripts produce both. Raise confidence using nearby service writes and injector/module evidence.

## Validation

- Offline review only. In Falcon, test each branch over 1h and inspect fieldset(). Validate synthetic command strings with ASCII/typographic dashes, both mount option orders, and noexec as a negative. Confirm Linux ImageHash coverage. For a libdssl.so hit, run a separate PR2/SyntheticProcessRollup2 lookup on the same aid with TargetProcessId equal to the hit's ContextProcessId to confirm the host process is vdaemon.

## Triage / next pivots

- Recover rsshd target PID from command line or appliance artifacts, resolve the OS PID on that host at that time, then pivot using the resolved Falcon TargetProcessId. Never join RawProcessId across events. Inspect /tmp/system-vdaemon, conf_sshd and service wrappers via appliance forensics. For module hits, ContextProcessId identifies target vdaemon; correlate nearby injector executions, writes, DNS/network and logons ±1h.

## Notes / limitations

- Guide-confirmed fields do not expose Linux ptrace arguments or a reliable injector-to-target edge. rsshd execution and libdssl.so attribution are proxies, not proof of successful injection. InjectedThread† is not queried without a verified Linux schema. Missing parent PR2 or manually mapped modules can hide the module branch. T1059.004 applies to shell matches; T1190 exploit success, API hooking, packing, anti-debugging, sniffing and encryption are not established.

---

Hunting lead, not a tuned detection. Validate in your Falcon tenant before alerting.
