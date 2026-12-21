"""End-to-end file-based integration tests between SENTINEL SOC Lab and Python SOC Automation Engine."""

import json
import sys
from pathlib import Path
import pytest

from soc_automation.cli import main
from soc_automation.ingestion import ingest_wazuh_alert_file

DATA_DIR = Path(__file__).resolve().parents[1] / "data" / "sample_logs"


def run_cli(monkeypatch, args):
    """Simulate CLI invocation."""
    monkeypatch.setattr(sys, "argv", ["soc-automation"] + args)
    return main()


def test_sentinel_fim_creation_single_alert_pipeline():
    """Verify single-alert normalization and investigation record generation on authentic SENTINEL FIM export."""
    fim_file = DATA_DIR / "sentinel_fim_creation.json"
    assert fim_file.is_file(), "Missing sentinel_fim_creation.json fixture"

    result = ingest_wazuh_alert_file(
        fim_file,
        include_sha256=True,
        include_enrichment=True,
    )

    assert result["schema_version"] == "1.2"
    assert result["record_type"] == "normalized_alert"
    assert result["source"]["product"] == "Wazuh"

    # Normalized alert fields
    alert = result["alert"]
    assert alert["rule_id"] == "100003"
    assert alert["severity"] == 8
    assert alert["agent"] == "sentinel-linux01"
    assert "New file created in monitored home directory" in alert["description"]

    # Integrity verification
    integrity = result["processing"]["integrity"]
    assert integrity["algorithm"] == "SHA-256"
    assert len(integrity["hash"]) == 64

    # Investigation record
    investigation = result["investigation"]
    assert investigation["status"] == "new"
    assert investigation["affected_asset"]["agent_name"] == "sentinel-linux01"
    assert investigation["affected_asset"]["asset_identifier"] == "002"
    assert investigation["affected_asset"]["ip_address"] == "10.10.10.40"
    assert investigation["detection_details"]["rule_id"] == "100003"
    assert investigation["detection_details"]["severity"] == 8

    # Enrichment metadata
    enrichment = result["enrichment"]
    assert enrichment["status"] == "complete"
    assert enrichment["rule_metadata"]["rule_id"] == "100003"
    assert enrichment["severity_context"]["severity_label"] == "High"
    assert enrichment["mitre_attack"]["techniques"] == []  # Generic FIM intentionally unmapped


def test_sentinel_sysmon_replay_triage_and_mitre_enrichment(monkeypatch, capsys):
    """Verify batch triage, artifact extraction, and MITRE enrichment on authentic SENTINEL Sysmon NDJSON export."""
    sysmon_file = DATA_DIR / "sentinel_sysmon_replay.ndjson"
    assert sysmon_file.is_file(), "Missing sentinel_sysmon_replay.ndjson fixture"

    exit_code = run_cli(
        monkeypatch,
        [
            str(sysmon_file),
            "--triage",
            "--enrich",
            "--sha256",
            "--report-format",
            "json",
        ],
    )
    captured = capsys.readouterr()
    assert exit_code == 0

    report = json.loads(captured.out)
    assert report["total_alerts"] == 7
    assert report["unique_rules"] >= 1
    assert "source_sha256" in report
    assert len(report["source_sha256"]) == 64

    # Verify extracted Windows artifacts
    artifacts = report["artifacts"]
    assert any("cmd.exe" in img.lower() or "powershell.exe" in img.lower() for img in artifacts["process_images"])

    # Verify MITRE enrichment across triaged alerts
    assert len(report["enrichments"]) == 7
    rule_ids = {e["rule_metadata"]["rule_id"] for e in report["enrichments"] if e.get("rule_metadata")}
    assert "100110" in rule_ids
    for e in report["enrichments"]:
        if e.get("rule_metadata", {}).get("rule_id") == "100110":
            assert "T1059.003" in e["mitre_attack"]["techniques"] or "T1059.001" in e["mitre_attack"]["techniques"]


def test_sentinel_ssh_bruteforce_triage_context_and_correlation(monkeypatch, capsys):
    """Verify SSH sub-threshold grouping and brute-force correlation on authentic SENTINEL SSH NDJSON export."""
    ssh_file = DATA_DIR / "sentinel_ssh_bruteforce.ndjson"
    assert ssh_file.is_file(), "Missing sentinel_ssh_bruteforce.ndjson fixture"

    exit_code = run_cli(
        monkeypatch,
        [
            str(ssh_file),
            "--triage",
            "--min-level",
            "5",
            "--enrich",
            "--report-format",
            "json",
        ],
    )
    captured = capsys.readouterr()
    assert exit_code == 0

    report = json.loads(captured.out)
    assert report["total_alerts"] == 22

    # Verify v0.7 triage context grouped SSH failures by source IP
    ctx = report["v07_triage_context"]
    assert "10.10.10.20" in ctx["subthreshold_ssh_100200"]
    assert ctx["subthreshold_ssh_100200"]["10.10.10.20"] >= 6

    # Verify correlated brute-force rule 100201 received MITRE technique T1110.001
    enriched_100201 = [
        e for e in report["enrichments"]
        if e.get("rule_metadata", {}).get("rule_id") == "100201"
    ]
    assert len(enriched_100201) >= 1
    assert "T1110.001" in enriched_100201[0]["mitre_attack"]["techniques"]
