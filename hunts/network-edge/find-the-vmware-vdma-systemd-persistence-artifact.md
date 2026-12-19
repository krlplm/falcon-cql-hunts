# Find the vmware-vdma systemd persistence artifact

| Field | Value |
|---|---|
| Hunt ID | `CTI-20261114-securelist-esxi-04` |
| Category | Network & edge (`hunts/network-edge/`) |
| Date added | 2026-11-14 |
| Report / topic | Securelist — BlackNevas-related virtualization intrusion |
| Source | [Ransomware at the hypervisor layer: how attackers use ESXi and vCenter features for malicious purposes](https://securelist.com/esxi-ransomware/121959/) (publication date not stated) · **CVE:** n/a |
| MITRE ATT&CK | T1543.002 Create or Modify System Process: Systemd Service; T1572 Protocol Tunneling |
| CVE | — |
| Type | IOC-based |
| Platform / data source | Platform: Lin (VCSA; external logs) · Data sources: VCSA audit/journal ingestion; parser mapping required |
| Recommended window | 30d |
| Query cost | low |
| Hit confidence | medium |

## Description

If the incident systemd persistence is created or operated on VCSA, we expect vmware-vdma references in forwarded audit or journal records.

## Query

```cql
// =====================================================================
// HUNT-ID   : CTI-20261114-securelist-esxi-04
// TITLE     : Find the vmware-vdma systemd persistence artifact
// HYPOTHESIS: If the incident systemd persistence is created or operated on VCSA, we expect vmware-vdma references in forwarded audit or journal records.
// ATT&CK    : T1543.002 Create or Modify System Process: Systemd Service; T1572 Protocol Tunneling
// SOURCE    : https://securelist.com/esxi-ransomware/121959/
// AUTHOR    : krlplm
// =====================================================================
// VERIFY FIELD: #type†="syslog" is a proposed tag; replace with the actual VCSA parser tag.
// TELEMETRY: external appliance logs, not Falcon endpoint events.
#type="syslog"
// VERIFY FIELD: log.file.path†, host.name†, message† in the local parser; scope hosts to VCSA inventory.
// Narrow to journal/audit/system logs or preserved unit evidence.
| log.file.path=/(\/journal\/|\/audit\/audit\.log$|\/messages$|\/syslog$|\/etc\/systemd\/system\/vmware-vdma\.service$)/i
// Exact incident service IOC; inspect unit contents after any match.
| message=/\bvmware-vdma(\.service)?\b/i
// VERIFY FIELD: aid† and ComputerName† require optional inventory enrichment and must not be mandatory.
// Retain native appliance identity when Falcon identifiers are absent.
| table([@timestamp, host.name, aid, ComputerName, log.file.path, message], limit=1000)
```

## Tuning / false positives

- Compare preserved units with approved appliance integrations and configuration history.

## Validation

- Test syntax in Falcon over 1h. Remove the match/behavior stages, retain event/platform scope, and run `fieldset()` to confirm every referenced field and telemetry availability. Verify a known historical positive or an authorized lab reproduction, then review volume and truncation warnings. These checks have not been run here.

## Triage / next pivots

- Correlate native host.name and timestamps with SSH root access, MeshAgent deployment, unit creation, binary evidence and external flows; aid is optional on appliances.

## Notes / limitations

- Parser template requiring actual tag/field mapping and VCSA inventory scope; journal starts/stops alone do not prove creation. Inspect /etc/systemd/system/vmware-vdma.service and ExecStart /opt/vmware/bin/agent. Source binary strings include Ligolo-ng v0.8.2 and api.cloudvflare.com:443. This does not assume or recommend a Falcon sensor on VCSA.

---

Hunting lead, not a tuned detection. Validate in your Falcon tenant before alerting.
