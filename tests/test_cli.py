import json
import sys

import pytest

from soc_automation.cli import main


@pytest.fixture
def sample_alert_file(tmp_path):
    """Create a valid sample Wazuh alert JSON file."""

    alert = {
        "timestamp": "2026-11-04T10:30:00Z",
        "rule": {
            "id": "550",
            "level": 7,
            "description": "Integrity checksum changed",
            "groups": ["syscheck"],
        },
        "agent": {
            "id": "001",
            "name": "SENTINEL-LINUX01",
        },
        "syscheck": {
            "path": "/home/test.txt",
        },
    }

    alert_file = tmp_path / "wazuh_alert.json"

    alert_file.write_text(
        json.dumps(alert),
        encoding="utf-8",
    )

    return alert_file


def run_cli(monkeypatch, arguments):
    """Run the CLI with simulated command-line arguments."""

    monkeypatch.setattr(
        sys,
        "argv",
        ["soc-automation"] + arguments,
    )

    return main()


def test_cli_help(monkeypatch, capsys):
    """Verify that the CLI displays help information."""

    with pytest.raises(SystemExit) as exit_info:
        run_cli(monkeypatch, ["--help"])

    assert exit_info.value.code == 0

    captured = capsys.readouterr()

    assert "Wazuh Alert Processor" in captured.out
    assert "--sha256" in captured.out
    assert "--enrich" in captured.out
    assert "--output" in captured.out
    assert "--triage" in captured.out


def test_cli_process_alert_to_stdout(
    monkeypatch,
    capsys,
    sample_alert_file,
):
    """Verify normal alert processing and JSON terminal output."""

    exit_code = run_cli(
        monkeypatch,
        [str(sample_alert_file)],
    )

    captured = capsys.readouterr()

    assert exit_code == 0

    result = json.loads(captured.out)

    assert result["schema_version"] == "1.2"
    assert result["alert"]["rule_id"] == "550"
    assert result["investigation"]["status"] == "new"


def test_cli_with_sha256(
    monkeypatch,
    capsys,
    sample_alert_file,
):
    """Verify that the SHA-256 option adds an integrity hash."""

    exit_code = run_cli(
        monkeypatch,
        [
            str(sample_alert_file),
            "--sha256",
        ],
    )

    captured = capsys.readouterr()

    assert exit_code == 0

    result = json.loads(captured.out)

    integrity = result["processing"]["integrity"]

    assert integrity["algorithm"] == "SHA-256"
    assert integrity["hash"] is not None
    assert len(integrity["hash"]) == 64


def test_cli_with_enrichment(
    monkeypatch,
    capsys,
    sample_alert_file,
):
    """Verify that the enrichment option enables enrichment."""

    exit_code = run_cli(
        monkeypatch,
        [
            str(sample_alert_file),
            "--enrich",
        ],
    )

    captured = capsys.readouterr()

    assert exit_code == 0

    result = json.loads(captured.out)

    assert "enrichment" in result
    assert result["enrichment"]["status"] == "complete"
    assert (
        result["enrichment"]["severity_context"]["severity_label"]
        == "Medium"
    )


def test_cli_save_output_file(
    monkeypatch,
    capsys,
    sample_alert_file,
    tmp_path,
):
    """Verify that processed JSON can be saved to a file."""

    output_file = tmp_path / "processed_alert.json"

    exit_code = run_cli(
        monkeypatch,
        [
            str(sample_alert_file),
            "--output",
            str(output_file),
        ],
    )

    captured = capsys.readouterr()

    assert exit_code == 0
    assert "Successfully processed alert." in captured.out
    assert output_file.exists()

    result = json.loads(
        output_file.read_text(encoding="utf-8")
    )

    assert result["alert"]["rule_id"] == "550"


def test_cli_create_nested_output_directory(
    monkeypatch,
    capsys,
    sample_alert_file,
    tmp_path,
):
    """Verify that missing output directories are created automatically."""

    output_file = (
        tmp_path
        / "reports"
        / "cli"
        / "processed_alert.json"
    )

    exit_code = run_cli(
        monkeypatch,
        [
            str(sample_alert_file),
            "--output",
            str(output_file),
        ],
    )

    capsys.readouterr()

    assert exit_code == 0
    assert output_file.exists()
    assert output_file.parent.exists()


def test_cli_with_combined_options(
    monkeypatch,
    capsys,
    sample_alert_file,
    tmp_path,
):
    """Verify that enrichment, SHA-256, and output work together."""

    output_file = tmp_path / "combined_output.json"

    exit_code = run_cli(
        monkeypatch,
        [
            str(sample_alert_file),
            "--sha256",
            "--enrich",
            "--output",
            str(output_file),
        ],
    )

    captured = capsys.readouterr()

    assert exit_code == 0
    assert output_file.exists()
    assert "Successfully processed alert." in captured.out

    result = json.loads(
        output_file.read_text(encoding="utf-8")
    )

    integrity = result["processing"]["integrity"]

    assert integrity["algorithm"] == "SHA-256"
    assert integrity["hash"] is not None
    assert len(integrity["hash"]) == 64

    assert result["enrichment"]["status"] == "complete"
    assert result["investigation"]["status"] == "new"


def test_cli_missing_input_file(
    monkeypatch,
    capsys,
    tmp_path,
):
    """Verify error handling when the input file does not exist."""

    missing_file = tmp_path / "missing_alert.json"

    exit_code = run_cli(
        monkeypatch,
        [str(missing_file)],
    )

    captured = capsys.readouterr()

    assert exit_code == 1
    assert "Error:" in captured.err


def test_cli_invalid_json(
    monkeypatch,
    capsys,
    tmp_path,
):
    """Verify error handling for malformed JSON."""

    invalid_file = tmp_path / "invalid_alert.json"

    invalid_file.write_text(
        '{"rule": invalid json}',
        encoding="utf-8",
    )

    exit_code = run_cli(
        monkeypatch,
        [str(invalid_file)],
    )

    captured = capsys.readouterr()

    assert exit_code == 1
    assert "Error:" in captured.err


def test_cli_invalid_json_root(
    monkeypatch,
    capsys,
    tmp_path,
):
    """Verify error handling when JSON root is not an object."""

    invalid_file = tmp_path / "invalid_root.json"

    invalid_file.write_text(
        json.dumps(["not", "an", "object"]),
        encoding="utf-8",
    )

    exit_code = run_cli(
        monkeypatch,
        [str(invalid_file)],
    )

    captured = capsys.readouterr()

    assert exit_code == 1
    assert "Error:" in captured.err


def test_cli_triage_markdown_stdout(
    monkeypatch,
    capsys,
    tmp_path,
):
    """Verify that --triage outputs a Markdown summary report to stdout."""

    telemetry = [
        {
            "timestamp": "2026-11-02T10:15:30Z",
            "rule": {"id": "100003", "level": 8, "description": "FIM File Created"},
            "syscheck": {"path": "/home/sentinel-admin/test.txt"},
        },
        {
            "timestamp": "2026-11-02T10:16:30Z",
            "rule": {"id": "550", "level": 3, "description": "Checksum changed"},
            "syscheck": {"path": "/etc/issue"},
        },
    ]

    telemetry_file = tmp_path / "fim_telemetry.json"
    telemetry_file.write_text(json.dumps(telemetry), encoding="utf-8")

    exit_code = run_cli(
        monkeypatch,
        [str(telemetry_file), "--triage"],
    )

    captured = capsys.readouterr()

    assert exit_code == 0
    assert "Wazuh Alert Triage Summary Report" in captured.out
    assert "| `100003` | 8 | 1 |" in captured.out
    assert "`/home/sentinel-admin/test.txt`" in captured.out
    # Level 3 alert must be filtered out
    assert "550" not in captured.out


def test_cli_triage_json_custom_min_level(
    monkeypatch,
    capsys,
    tmp_path,
):
    """Verify --triage with --report-format json and custom --min-level."""

    telemetry = [
        {
            "timestamp": "2026-11-02T10:15:30Z",
            "rule": {"id": "550", "level": 5, "description": "Medium severity event"},
            "syscheck": {"path": "/etc/passwd"},
        },
        {
            "timestamp": "2026-11-02T10:16:30Z",
            "rule": {"id": "100", "level": 2, "description": "Low severity event"},
            "syscheck": {"path": "/var/log/syslog"},
        },
    ]

    telemetry_file = tmp_path / "custom_telemetry.json"
    telemetry_file.write_text(json.dumps(telemetry), encoding="utf-8")

    exit_code = run_cli(
        monkeypatch,
        [
            str(telemetry_file),
            "--triage",
            "--min-level",
            "5",
            "--report-format",
            "json",
        ],
    )

    captured = capsys.readouterr()

    assert exit_code == 0
    result = json.loads(captured.out)

    assert result["total_alerts"] == 1
    assert result["unique_rules"] == 1
    assert "550" in result["rules"]
    assert "100" not in result["rules"]


def test_cli_triage_save_output_file(
    monkeypatch,
    capsys,
    tmp_path,
):
    """Verify that --triage saves the report when --output is provided."""

    telemetry = [
        {
            "timestamp": "2026-11-02T10:15:30Z",
            "rule": {"id": "100004", "level": 8, "description": "FIM File Deleted"},
            "syscheck": {"path": "/home/sentinel-admin/deleted.txt"},
        }
    ]

    telemetry_file = tmp_path / "telemetry.json"
    telemetry_file.write_text(json.dumps(telemetry), encoding="utf-8")

    report_output = tmp_path / "reports" / "triage_summary.md"

    exit_code = run_cli(
        monkeypatch,
        [
            str(telemetry_file),
            "--triage",
            "--output",
            str(report_output),
        ],
    )

    captured = capsys.readouterr()

    assert exit_code == 0
    assert "Successfully generated triage summary report." in captured.out
    assert report_output.exists()
    assert "| `100004` | 8 | 1 |" in report_output.read_text(encoding="utf-8")


def test_cli_triage_sysmon_process_and_malformed_records(
    monkeypatch,
    capsys,
    tmp_path,
):
    """Verify --triage surfaces process/event context and tolerates malformed records."""
    telemetry = [
        None,
        {},
        {
            "timestamp": "2026-11-21T07:10:00.000+0530",
            "rule": {
                "id": "100130",
                "level": 12,
                "description": "Sysmon LSASS process access",
            },
            "data": {
                "win": {
                    "eventdata": {
                        "utcTime": "2026-11-21 01:40:00.123",
                        "sourceImage": "C:\\Windows\\System32\\rundll32.exe",
                        "targetImage": "C:\\Windows\\System32\\lsass.exe",
                    }
                }
            },
        },
    ]

    telemetry_file = tmp_path / "sysmon_mixed.json"
    telemetry_file.write_text(json.dumps(telemetry), encoding="utf-8")

    # 1. JSON format check
    exit_code_json = run_cli(
        monkeypatch,
        [
            str(telemetry_file),
            "--triage",
            "--min-level",
            "8",
            "--report-format",
            "json",
        ],
    )
    captured_json = capsys.readouterr()
    assert exit_code_json == 0
    parsed = json.loads(captured_json.out)
    assert parsed["total_alerts"] == 1
    rule_100130 = parsed["rules"]["100130"]
    assert rule_100130["process_images"] == ["C:\\Windows\\System32\\rundll32.exe"]
    assert rule_100130["target_process_images"] == ["C:\\Windows\\System32\\lsass.exe"]
    assert rule_100130["event_timestamps"] == ["2026-11-21 01:40:00.123"]

    # 2. Markdown format check
    exit_code_md = run_cli(
        monkeypatch,
        [
            str(telemetry_file),
            "--triage",
            "--min-level",
            "8",
            "--report-format",
            "markdown",
        ],
    )
    captured_md = capsys.readouterr()
    assert exit_code_md == 0
    assert "Process & Event Timestamp Context" in captured_md.out
    assert "C:\\Windows\\System32\\rundll32.exe" in captured_md.out
    assert "C:\\Windows\\System32\\lsass.exe" in captured_md.out
    assert "2026-11-21 01:40:00.123" in captured_md.out


def test_cli_verbose_logging(monkeypatch, caplog, sample_alert_file):
    """Verify that --verbose enables INFO-level operational logs."""
    import logging
    with caplog.at_level(logging.INFO):
        exit_code = run_cli(
            monkeypatch,
            [str(sample_alert_file), "--verbose"],
        )
    assert exit_code == 0
    assert any("Target alert file:" in r.message for r in caplog.records)


def test_cli_debug_logging(monkeypatch, caplog, sample_alert_file):
    """Verify that --debug enables DEBUG-level operational logs."""
    import logging
    with caplog.at_level(logging.DEBUG):
        exit_code = run_cli(
            monkeypatch,
            [str(sample_alert_file), "--debug", "--sha256"],
        )
    assert exit_code == 0
    assert any("Integrity hashing requested (SHA-256)" in r.message for r in caplog.records)


def test_cli_sysmon_sample_triage_and_enrichment(monkeypatch, capsys):
    """Verify end-to-end CLI triage, enrichment, and SHA-256 on Windows Sysmon sample logs."""
    from pathlib import Path

    sample_path = (
        Path(__file__).resolve().parents[1]
        / "data"
        / "sample_logs"
        / "sysmon_sample_alerts.json"
    )
    exit_code = run_cli(
        monkeypatch,
        [
            str(sample_path),
            "--triage",
            "--enrich",
            "--sha256",
            "--min-level",
            "10",
            "--report-format",
            "json",
        ],
    )
    captured = capsys.readouterr()
    assert exit_code == 0
    report = json.loads(captured.out)
    assert report["total_alerts"] == 4
    assert report["unique_rules"] == 4
    assert "source_sha256" in report
    assert len(report["enrichments"]) == 4
    assert all(e["status"] == "complete" for e in report["enrichments"])
    assert "C:\\Windows\\Temp\\lsass.dmp" in report["artifacts"]["file_paths"]
    assert "C:\\Windows\\System32\\lsass.exe" in report["artifacts"]["target_process_images"]


def test_utc_log_formatter_uses_gmtime():
    """Verify operational log formatter outputs true UTC timestamps regardless of local timezone."""
    import logging
    import time
    from soc_automation.cli import UTCFormatter

    assert UTCFormatter.converter is time.gmtime
    formatter = UTCFormatter(fmt="%(asctime)s", datefmt="%Y-%m-%dT%H:%M:%SZ")
    record = logging.LogRecord(
        name="soc_automation.cli",
        level=logging.INFO,
        pathname=__file__,
        lineno=1,
        msg="utc test",
        args=(),
        exc_info=None,
    )
    record.created = 0.0
    assert formatter.formatTime(record, datefmt="%Y-%m-%dT%H:%M:%SZ") == "1970-01-01T00:00:00Z"


def test_cli_debug_emits_cross_module_logs(monkeypatch, caplog, sample_alert_file):
    """Verify --debug captures operational logs from ingestion and pipeline modules."""
    import logging

    with caplog.at_level(logging.DEBUG):
        exit_code = run_cli(
            monkeypatch,
            [str(sample_alert_file), "--debug"],
        )
    assert exit_code == 0
    logger_names = {r.name for r in caplog.records}
    assert "soc_automation.cli" in logger_names
    assert "soc_automation.ingestion" in logger_names
    assert "soc_automation.pipeline" in logger_names


def test_cli_triage_rejects_primitive_root_and_non_object_ndjson(monkeypatch, capsys, tmp_path):
    """Verify --triage fails cleanly with exit code 1 on non-object JSON/NDJSON inputs."""
    primitive_file = tmp_path / "primitive.json"
    primitive_file.write_text("123", encoding="utf-8")

    exit_code_prim = run_cli(monkeypatch, [str(primitive_file), "--triage"])
    captured_prim = capsys.readouterr()
    assert exit_code_prim == 1
    assert "Error:" in captured_prim.err

    bad_ndjson = tmp_path / "bad_ndjson.json"
    bad_ndjson.write_text('{"rule": {"id": "100003", "level": 8}}\n123\n', encoding="utf-8")

    exit_code_ndjson = run_cli(monkeypatch, [str(bad_ndjson), "--triage"])
    captured_ndjson = capsys.readouterr()
    assert exit_code_ndjson == 1
    assert "Error:" in captured_ndjson.err
