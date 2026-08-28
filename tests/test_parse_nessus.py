import json
import os

import pytest

import parse_nessus
from parse_nessus import ParseError, failed_checks, main, parse, summarize

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
SAMPLE = os.path.join(ROOT, "samples", "sample-scan.nessus")


@pytest.fixture
def data():
    return parse(SAMPLE)


def test_sample_parses(data):
    assert data["hosts"] == ["192.0.2.10"]
    assert data["findings"]
    assert data["compliance"]


def test_compliance_items_are_not_counted_as_vulnerabilities(data):
    families = {f["family"] for f in data["findings"]}
    assert "Policy Compliance" not in families


def test_severity_counts_exclude_info_by_default(data):
    summary = summarize(data)
    assert "Info" not in summary["severity_counts"]
    assert summary["severity_counts"]["Critical"] == 2
    assert summary["total_findings"] == 5


def test_info_included_when_requested(data):
    summary = summarize(data, include_info=True)
    assert summary["severity_counts"]["Info"] == 1
    assert summary["total_findings"] == 6


def test_pass_rate_math(data):
    comp = summarize(data)["compliance"]
    assert comp["total_checks"] == 5
    assert comp["passed"] == 2
    assert comp["failed"] == 2
    assert comp["warning"] == 1
    assert comp["pass_rate"] == 40.0


def test_warning_is_not_counted_as_passed(data):
    comp = summarize(data)["compliance"]
    assert comp["passed"] + comp["failed"] + comp["warning"] == comp["total_checks"]


def test_failed_checks_includes_warnings(data):
    failures = failed_checks(data)
    results = {f["result"] for f in failures}
    assert "WARNING" in results
    assert "PASSED" not in results


def test_reference_prefix_filters(data):
    failures = failed_checks(data, prefix="WN10")
    assert failures
    assert all(f["reference"].startswith("WN10") for f in failures)


def test_missing_file_raises():
    with pytest.raises(ParseError) as exc:
        parse("/nonexistent.nessus")
    assert "not found" in str(exc.value)


def test_non_xml_raises(tmp_path):
    path = tmp_path / "bad.nessus"
    path.write_text("this is not xml")
    with pytest.raises(ParseError) as exc:
        parse(str(path))
    assert "not valid XML" in str(exc.value)


def test_wrong_root_element_explains_the_fix(tmp_path):
    path = tmp_path / "wrong.nessus"
    path.write_text("<SomethingElse><Report/></SomethingElse>")
    with pytest.raises(ParseError) as exc:
        parse(str(path))
    assert ".nessus format" in str(exc.value)


def test_empty_compliance_does_not_divide_by_zero(tmp_path):
    path = tmp_path / "novuln.nessus"
    path.write_text(
        '<NessusClientData_v2><Report name="r">'
        '<ReportHost name="192.0.2.99"></ReportHost>'
        "</Report></NessusClientData_v2>"
    )
    summary = summarize(parse(str(path)))
    assert summary["compliance"]["pass_rate"] == 0.0


def test_cli_text_output(capsys):
    assert main(["--input", SAMPLE]) == 0
    out = capsys.readouterr().out
    assert "192.0.2.10" in out
    assert "40.0%" in out


def test_cli_json_output(capsys):
    assert main(["--input", SAMPLE, "--format", "json"]) == 0
    payload = json.loads(capsys.readouterr().out)
    assert payload["summary"]["compliance"]["pass_rate"] == 40.0


def test_cli_markdown_output(capsys):
    assert main(["--input", SAMPLE, "--format", "markdown"]) == 0
    out = capsys.readouterr().out
    assert "| Severity | Count |" in out


def test_cli_fail_under_triggers(capsys):
    assert main(["--input", SAMPLE, "--fail-under", "80"]) == 1


def test_cli_fail_under_passes(capsys):
    assert main(["--input", SAMPLE, "--fail-under", "30"]) == 0


def test_cli_bad_input_exits_two():
    assert main(["--input", "/nonexistent.nessus"]) == 2
