# SENTINEL Integration Guide

File-based integration between SENTINEL SOC Lab and Python SOC Automation Engine.

## 1. Integrated Evidence Fixtures
- sentinel_fim_creation.json: v0.3 Linux FIM
- sentinel_sysmon_replay.ndjson: v0.4 Sysmon replay
- sentinel_ssh_bruteforce.ndjson: v0.5 SSH brute force

## 2. Verification
Verified by tests/test_sentinel_integration.py and CI.

## 3. CLI Workflows

- Single-alert FIM (Schema v1.2 + SHA-256 + metadata):
  soc-automation data/sample_logs/sentinel_fim_creation.json --sha256 --enrich

- Batch Sysmon replay triage (NDJSON + MITRE enrichment):
  soc-automation data/sample_logs/sentinel_sysmon_replay.ndjson --triage --enrich --sha256

- Batch SSH brute-force triage (IP grouping + T1110.001):
  soc-automation data/sample_logs/sentinel_ssh_bruteforce.ndjson --triage --min-level 5 --enrich --report-format json
