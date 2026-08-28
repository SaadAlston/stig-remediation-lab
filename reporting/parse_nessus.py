"""Parse a Nessus .nessus export into a findings summary and compliance report.

Turns scanner output into the numbers that go in an assessment report, so the
report is regenerated from evidence rather than transcribed by hand.
"""

import argparse
import collections
import json
import os
import sys
import xml.etree.ElementTree as ET

SEVERITY_NAMES = {
    "0": "Info",
    "1": "Low",
    "2": "Medium",
    "3": "High",
    "4": "Critical",
}

SEVERITY_ORDER = ["Critical", "High", "Medium", "Low", "Info"]

COMPLIANCE_RESULTS = ("PASSED", "FAILED", "WARNING", "ERROR")


class ParseError(Exception):
    """The file is not a parseable Nessus export."""


def _text(node, tag):
    child = node.find(tag)
    if child is None or child.text is None:
        return ""
    return child.text.strip()


def parse(path):
    """Return a dict with hosts, vulnerability findings, and compliance results."""
    if not os.path.exists(path):
        raise ParseError("file not found: %s" % path)

    try:
        tree = ET.parse(path)
    except ET.ParseError as exc:
        raise ParseError("not valid XML: %s" % exc)

    root = tree.getroot()
    if root.tag != "NessusClientData_v2":
        raise ParseError(
            "root element is %r, expected NessusClientData_v2. Export from "
            "Nessus in .nessus format rather than CSV or PDF." % root.tag
        )

    report = root.find("Report")
    if report is None:
        raise ParseError("export contains no Report element")

    hosts = []
    findings = []
    compliance = []

    for host in report.findall("ReportHost"):
        host_name = host.get("name", "unknown")
        hosts.append(host_name)

        for item in host.findall("ReportItem"):
            plugin_family = item.get("pluginFamily", "")
            severity = SEVERITY_NAMES.get(item.get("severity", "0"), "Info")

            if plugin_family == "Policy Compliance":
                check_id = _text(item, "{http://www.nessus.org/cm}compliance-check-name")
                result = _text(item, "{http://www.nessus.org/cm}compliance-result")
                reference = _text(item, "{http://www.nessus.org/cm}compliance-reference")

                compliance.append(
                    {
                        "host": host_name,
                        "check": check_id or item.get("pluginName", ""),
                        "result": result.upper() or "ERROR",
                        "reference": reference,
                    }
                )
                continue

            findings.append(
                {
                    "host": host_name,
                    "plugin_id": item.get("pluginID", ""),
                    "plugin_name": item.get("pluginName", ""),
                    "family": plugin_family,
                    "severity": severity,
                    "port": item.get("port", "0"),
                }
            )

    return {"hosts": sorted(set(hosts)), "findings": findings, "compliance": compliance}


def summarize(data, include_info=False):
    """Reduce parsed data to the counts an assessment report needs."""
    counts = collections.Counter(f["severity"] for f in data["findings"])
    if not include_info:
        counts.pop("Info", None)

    severity = collections.OrderedDict()
    for name in SEVERITY_ORDER:
        if name == "Info" and not include_info:
            continue
        severity[name] = counts.get(name, 0)

    results = collections.Counter(c["result"] for c in data["compliance"])
    total_checks = sum(results.values())
    passed = results.get("PASSED", 0)

    return {
        "hosts": data["hosts"],
        "severity_counts": severity,
        "total_findings": sum(severity.values()),
        "compliance": {
            "total_checks": total_checks,
            "passed": passed,
            "failed": results.get("FAILED", 0),
            "warning": results.get("WARNING", 0),
            "error": results.get("ERROR", 0),
            "pass_rate": round(passed / total_checks * 100, 1) if total_checks else 0.0,
        },
    }


def failed_checks(data, prefix=None):
    """Compliance checks that did not pass, optionally filtered by reference prefix."""
    out = []
    for entry in data["compliance"]:
        if entry["result"] == "PASSED":
            continue
        if prefix and not entry["reference"].startswith(prefix):
            continue
        out.append(entry)
    return sorted(out, key=lambda e: (e["host"], e["check"]))


def render_markdown(summary, failures):
    lines = ["# Scan summary", ""]
    lines.append("Hosts assessed: %s" % ", ".join(summary["hosts"]))
    lines.append("")
    lines.append("## Vulnerability findings")
    lines.append("")
    lines.append("| Severity | Count |")
    lines.append("| --- | --- |")
    for name, count in summary["severity_counts"].items():
        lines.append("| %s | %d |" % (name, count))
    lines.append("| **Total** | **%d** |" % summary["total_findings"])
    lines.append("")

    comp = summary["compliance"]
    lines.append("## Compliance")
    lines.append("")
    lines.append("| Metric | Result |")
    lines.append("| --- | --- |")
    lines.append("| Total checks | %d |" % comp["total_checks"])
    lines.append("| Passed | %d |" % comp["passed"])
    lines.append("| Failed | %d |" % comp["failed"])
    lines.append("| Pass rate | %.1f%% |" % comp["pass_rate"])
    lines.append("")

    if failures:
        lines.append("## Non-compliant checks")
        lines.append("")
        lines.append("| Reference | Check | Result |")
        lines.append("| --- | --- | --- |")
        for entry in failures:
            lines.append(
                "| %s | %s | %s |"
                % (entry["reference"] or "n/a", entry["check"], entry["result"])
            )
        lines.append("")

    return "\n".join(lines)


def main(argv=None):
    parser = argparse.ArgumentParser(
        prog="parse_nessus",
        description="Summarize a Nessus export into assessment report numbers.",
    )
    parser.add_argument("--input", required=True, help="path to a .nessus export")
    parser.add_argument(
        "--format", choices=("text", "json", "markdown"), default="text"
    )
    parser.add_argument("--include-info", action="store_true")
    parser.add_argument(
        "--reference-prefix",
        help="only report non-compliant checks whose reference starts with this, for example WN10",
    )
    parser.add_argument(
        "--fail-under",
        type=float,
        help="exit non-zero if the compliance pass rate falls below this percentage",
    )
    args = parser.parse_args(argv)

    try:
        data = parse(args.input)
    except ParseError as exc:
        sys.stderr.write("error: %s\n" % exc)
        return 2

    summary = summarize(data, include_info=args.include_info)
    failures = failed_checks(data, prefix=args.reference_prefix)

    if args.format == "json":
        json.dump(
            {"summary": summary, "failed_checks": failures},
            sys.stdout,
            indent=2,
            sort_keys=True,
        )
        sys.stdout.write("\n")
    elif args.format == "markdown":
        print(render_markdown(summary, failures))
    else:
        print("Hosts: %s" % ", ".join(summary["hosts"]))
        print("")
        for name, count in summary["severity_counts"].items():
            print("  %-10s %d" % (name, count))
        print("  %-10s %d" % ("TOTAL", summary["total_findings"]))
        print("")
        comp = summary["compliance"]
        print(
            "Compliance: %d of %d passed (%.1f%%)"
            % (comp["passed"], comp["total_checks"], comp["pass_rate"])
        )
        if failures:
            print("")
            print("Non-compliant:")
            for entry in failures:
                print("  %-18s %s" % (entry["reference"] or "n/a", entry["check"]))

    if args.fail_under is not None:
        if summary["compliance"]["pass_rate"] < args.fail_under:
            sys.stderr.write(
                "pass rate %.1f%% is below the %.1f%% threshold\n"
                % (summary["compliance"]["pass_rate"], args.fail_under)
            )
            return 1

    return 0


if __name__ == "__main__":
    sys.exit(main())
