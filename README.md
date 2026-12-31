# EU Data Act Jan 12 Switching Airlock (`eu-data-act-jan12-switching-airlock`)

[![Indexed on TensorBlock MCP Index](https://mcp-index.tensorblock.co/v1/servers/github-godparticle72774-eu-data-act-jan12-switching-airlock-b0a1fc79/badge.svg)](https://www.tensorblock.co/mcp/servers/github-godparticle72774-eu-data-act-jan12-switching-airlock-b0a1fc79)

<!-- mcp-name: io.github.GodParticle72774/eu-data-act-jan12-switching-airlock -->

Deterministic, offline Regulation (EU) 2023/2854 (EU Data Act) Chapter VI (Articles 23-31) cloud and SaaS switching technical validator and MCP server built on `gp-agent-chassis` (`BIG-04` / `EC-02`).

- **Zero-Upload Browser Playground:** [godparticle.dev/playgrounds/eu-data-act-jan12-2027.html](https://godparticle.dev/playgrounds/eu-data-act-jan12-2027.html)
- **Standalone Offline Pack ($19 · Payhip):** [payhip.com/b/nIH1d](https://payhip.com/b/nIH1d)
- **Standalone Offline Skill ($19 · Agensi):** [agensi.io/skills/eu-data-act-cloud-switching-auditor-eu-2023-2854](https://www.agensi.io/skills/eu-data-act-cloud-switching-auditor-eu-2023-2854)

## What It Checks

1. **Article 23 Export Manifest Completeness (`DA-ACT-ART23-MANIFEST-COMPLETE`)** — Verifies `data_categories`, per-category `retention_windows_days` coverage, and supported `export_format` (`json-lines`, `csv`, `parquet`, `xml`).
2. **Article 25 Notice, Transition & Retrieval Windows (`DA-ACT-ART25-NOTICE-WINDOWS`)** — Checks statutory `2027-01-12` effective cliff alignment, `<= 2` month notice cap, `>= 30` day transition period floor, and `>= 30` day retrieval period floor.
3. **Article 29 Zero-Egress Billing SKUs (`DA-ACT-ART29-ZERO-EGRESS-BILLING`)** — Flags `zero-egress`, `no-egress`, and `flat-rate-zero` billing tiers post-cliff without explicit waiver.
4. **SARIF 2.1.0 & Batch Auditing** — Emits deterministic JSON and SARIF 2.1.0 outputs, with 1-3 free preview records offline and `gp-agent-chassis` gating for larger batch runs.

## Quickstart

```bash
uvx eu-data-act-jan12-switching-airlock==1.0.1 --help
eu-data-act-jan12-switching-airlock --transport stdio
eu-data-act-jan12-switching-airlock --transport http --host 127.0.0.1 --port 8000
eu-data-act-jan12-switching-airlock-cli --rules
eu-data-act-jan12-switching-airlock-cli --batch-file records.json --format sarif --sarif-out report.sarif.json
```

## Permissive Dependencies Only

- Python 3.11+ standard library (zero network egress)
- `gp-agent-chassis>=1.0.1,<2` (MIT)

## Disclaimer

> **Engineering Disclaimer:** This package is deterministic technical schema and rule-checking software provided strictly "as is" for informational and internal engineering workflows. It runs locally with zero data egress and does not constitute legal, accounting, tax, or audit advice. Verify all findings against official Regulation (EU) 2023/2854 texts prior to production reliance.

## Tool Reference

- `eu_data_act_jan12_switching_airlock_validate_record` — Validate one JSON record offline against BIG-04 deterministic rules with `fix_hint` remediation.
- `eu_data_act_jan12_switching_airlock_batch_audit` — Audit a batch of BIG-04 records offline and emit structured validation findings.
- `eu_data_act_jan12_switching_airlock_list_rules` — Return deterministic BIG-04 ruleset definitions, severity levels, and thresholds.

## Standalone Offline Packs

| Price (USD) | Channel | Product |
| ---: | --- | --- |
| Free | Web | [EU Data Act Jan 12 Browser Playground](https://godparticle.dev/playgrounds/eu-data-act-jan12-2027.html) |
| $19 | Payhip | [EU Data Act Cloud Switching Offline Pack](https://payhip.com/b/nIH1d) |
| $19 | Agensi | [EU Data Act Cloud Switching Auditor Skill](https://www.agensi.io/skills/eu-data-act-cloud-switching-auditor-eu-2023-2854) |

Offline packs include their own self-contained pure-stdlib CLI tools. They do not activate licensed MCP features.
