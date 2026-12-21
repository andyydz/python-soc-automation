# Python SOC Automation Engine

A standalone Python tool for **file-based processing, enrichment, triage, and reporting** of exported Wazuh alert files.

[![Tests](https://github.com/andyydz/python-soc-automation/actions/workflows/tests.yml/badge.svg)](https://github.com/andyydz/python-soc-automation/actions/workflows/tests.yml)

> Student project. It works on exported alert files only. There is no live Wazuh connection.

## Overview

`python-soc-automation` takes Wazuh alerts that have been exported to files and turns them into standardized, analyst-friendly output. It can process a single alert, add local enrichment, and triage batches of alerts into Markdown or JSON reports.

It complements [SENTINEL](https://github.com/andyydz/Sentinel-SOC-Lab) through exported alert files. There is no live Wazuh API integration and no real-time connection between the two projects.

- **Package:** `src/soc_automation/`
- **CLI command:** `soc-automation`
- **Entry point:** `soc_automation.cli:main`

## Implemented Capabilities

### Single-alert processing

- Reads a single alert from a JSON file
- Produces a standardized output schema, **v1.2**
- Preserves the original alert as `raw_alert`
- Normalizes timestamps to UTC
- Optional SHA-256 hashing of the original input bytes (`--sha256`)

### Optional local enrichment (`--enrich`)

- Wazuh rule metadata
- Engine-defined severity context
- Local MITRE ATT&CK lookup (8 validated SENTINEL rule mappings: 7 Windows Sysmon + 1 SSH brute-force rule; see [`docs/mitre-mapping.md`](docs/mitre-mapping.md))
- Data-quality checks
- Provenance information
- Artifact extraction: file paths, process images, target process images, and IP addresses

### Structured investigation output

- Produces structured investigation data from processed alerts

### Batch triage (`--triage`)

- Accepts a JSON array, a single JSON object, or NDJSON
- Filters by severity with `--min-level`
- Generates Markdown or JSON reports with `--report-format markdown|json`

### Operational logging

- Standard Python `logging` integration with `-v` / `--verbose` (`INFO`) and `--debug` (`DEBUG`) diagnostic flags

## Installation and Quick Start

Requires Python 3.10+ (zero third-party runtime dependencies).

```bash
git clone https://github.com/andyydz/python-soc-automation.git
cd python-soc-automation
python3 -m venv .venv
source .venv/bin/activate
python -m pip install -e .
python -m pip install pytest
```

## CLI Flags

| Flag | Purpose |
|------|---------|
| `-o`, `--output` | Save processed JSON or triage report to a specified file |
| `--sha256` | Hash the original input bytes with SHA-256 |
| `--enrich` | Add local enrichment to the output |
| `--triage` | Run batch triage on JSON array, JSON object, or NDJSON input |
| `--min-level` | Filter triage results by minimum severity level (default: `8`) |
| `--report-format markdown\|json` | Choose the triage report format (default: `markdown`) |
| `-v`, `--verbose` | Enable operational `INFO` logging |
| `--debug` | Enable diagnostic `DEBUG` logging |

### Example Commands

```bash
# Single-alert Linux FIM normalization (Schema v1.2 + SHA-256 + enrichment)
soc-automation data/sample_logs/sentinel_fim_creation.json --sha256 --enrich

# Batch Windows Sysmon replay triage (NDJSON + MITRE ATT&CK + SHA-256)
soc-automation data/sample_logs/sentinel_sysmon_replay.ndjson --triage --enrich --sha256

# Batch SSH brute-force triage (IP grouping + T1110.001)
soc-automation data/sample_logs/sentinel_ssh_bruteforce.ndjson --triage --min-level 5 --enrich --report-format json

# Enable operational UTC INFO logging (-v) or DEBUG diagnostics (--debug)
soc-automation data/sample_logs/sentinel_sysmon_replay.ndjson --triage -v

# Run the automated test suite
python -m pytest -v
```

## Repository Structure

```text
data/sample_logs/
├── fim_lifecycle_evidence.json   # Linux FIM test lifecycle telemetry
├── sysmon_sample_alerts.json     # Windows Sysmon credential-dumping chain
└── wazuh_alert.json              # Single-alert sample

src/soc_automation/
├── cli.py              # CLI entry point (soc_automation.cli:main)
├── ingestion.py
├── integrity.py
├── parser.py
├── normalizer.py
├── pipeline.py
├── triage.py
├── enrichment/
│   ├── artifacts.py
│   ├── data_quality.py
│   ├── engine.py
│   ├── mitre.py
│   ├── rule_metadata.py
│   └── severity.py
└── investigation/
    └── builder.py

tests/                  # 17 test_*.py modules
docs/Readme.md
```

## Tests

The `tests/` directory contains **17 `test_*.py` modules** with **167 top-level `def test_` functions** (**208 collected items** including parametrized tests, verified passing locally via `PYTHONPATH=src python3 -m pytest`).

## Documentation

Additional documentation is in [`docs/Readme.md`](docs/Readme.md).

## Scope and Limitations

This project is intentionally limited. It does **not** provide:

- Live Wazuh API integration or manager polling (file-based processing only)
- Real-time alert collection or a continuous monitoring service
- Autonomous containment or SOAR functionality
- A full case-management system
- A dedicated cross-event correlation engine

Local MITRE ATT&CK mappings currently cover 8 validated SENTINEL rules (7 Windows Sysmon + 1 correlated SSH brute-force rule). Generic `/home/` Linux FIM alerts and single SSH failures remain intentionally unmapped to avoid false attribution; see [`docs/mitre-mapping.md`](docs/mitre-mapping.md).

## Relationship to SENTINEL

[SENTINEL](https://github.com/andyydz/Sentinel-SOC-Lab) is a separate repository: a virtual SOC lab built around Wazuh and Sysmon. This tool can process alert files exported from that kind of environment. The two are connected only through exported files. Authentic sample exports are bundled in data/sample_logs/ and documented in docs/sentinel-integration.md.

## Future Roadmap

- Optional live Wazuh Indexer / API alert retrieval (deferred; file-based offline mode remains primary)
- Additional SIEM log format adapters
- Additional evidence-backed MITRE ATT&CK mappings as new detections are validated

## Author

[andyydz](https://github.com/andyydz)
