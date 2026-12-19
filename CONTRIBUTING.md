# Contributing

Thanks for helping improve this collection of CrowdStrike Falcon CQL hunts.

## Adding or changing a hunt

1. One hunt = one hypothesis. Split multi-idea hunts.
2. Put the hunt in the category folder that matches the rules in the [README](README.md#categories).
3. Use the file format of existing hunts: H1 title, metadata table, description, a fenced `cql` query, and tuning / validation / triage / notes sections.
4. Keep the header comment block inside the query so it survives copy-paste into Falcon:

   ```cql
   // =====================================================================
   // HUNT-ID   : CTI-YYYYMMDD-<topic>-NN
   // TITLE     : <verb + object>
   // HYPOTHESIS: <one line>
   // ATT&CK    : <T####(.###)>, ...
   // SOURCE    : <public report URL>
   // AUTHOR    : <your GitHub handle>
   // =====================================================================
   ```

5. Add the hunt to [`INDEX.md`](INDEX.md) (grouped by category) and regenerate `docs/hunts.json`, which powers the hunt browser and `scripts/search.py`.

## CQL style

- Write CQL only, not SPL, KQL or SQL. Use functions from the [CQL reference](docs/CQL-REFERENCE.md) or the official function index.
- Comment each pipeline stage with `//`, explaining why.
- Stage order: tags and platform first, then cheap exact filters, regex filters, enrichment/joins, aggregation, and presentation.
- Match file names, paths, domains and command lines case-insensitively, except case-sensitive Unix CLI options.
- Include `aid` and `ComputerName` in output, and set explicit `limit=` values on `table`/`sort`. Remember the default 200-row cap.
- IOCs must come from the cited public source, verbatim. Label generic behavioral lists as "behavioral, not report IOCs". Never invent IOCs.
- Mark uncertain fields with `// VERIFY FIELD:`, uncertain syntax with `// UNVERIFIED:`, and policy-dependent telemetry with `// TELEMETRY:`.
- Display times in UTC.
- Hunts are read-only. Do not include response actions.

## Quality checklist

- The query parses in Falcon over a short time window.
- `fieldset()` confirms the referenced fields exist.
- False positives and telemetry gaps are documented.
- No secrets, personal data, internal hostnames, tenant identifiers or private infrastructure details are included.
