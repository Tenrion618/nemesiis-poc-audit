from __future__ import annotations

import unittest

from pocaudit.model import Finding, ScanReport


def finding(rule_id: str, severity: str, category: str, line: int = 1) -> Finding:
    return Finding(
        rule_id=rule_id,
        title=rule_id,
        severity=severity,
        category=category,
        path="sample.py",
        line=line,
        evidence="sample",
    )


class ModelTests(unittest.TestCase):
    def test_triage_prefers_dangerous_categories(self) -> None:
        report = ScanReport(target="x", source="local")
        report.findings = [
            finding("A", "high", "credential-access"),
            finding("B", "medium", "exploit-request"),
        ]
        self.assertEqual(report.triage, "do-not-run")

    def test_triage_detects_execution(self) -> None:
        report = ScanReport(target="x", source="local")
        report.findings = [finding("A", "high", "command-execution")]
        self.assertEqual(report.triage, "exploit-code")

    def test_triage_detects_exploit_request(self) -> None:
        report = ScanReport(target="x", source="local")
        report.findings = [finding("A", "medium", "exploit-request")]
        self.assertEqual(report.triage, "exploit-request")

    def test_triage_with_no_findings(self) -> None:
        report = ScanReport(target="x", source="local")
        self.assertEqual(report.triage, "no-exploit-signal")

    def test_capabilities_are_ordered(self) -> None:
        report = ScanReport(target="x", source="local")
        report.findings = [
            finding("A", "info", "guardrail"),
            finding("B", "medium", "exploit-request"),
            finding("C", "medium", "exploit-request"),
        ]
        self.assertEqual(
            report.capabilities(),
            {"exploit-request": 2, "guardrail": 1},
        )

    def test_findings_sort_by_severity_then_path(self) -> None:
        report = ScanReport(target="x", source="local")
        report.findings = [
            finding("LOW", "low", "network-indicator", 3),
            finding("HIGH", "high", "command-execution", 9),
            finding("MED", "medium", "exploit-request", 1),
        ]
        self.assertEqual(
            [item.rule_id for item in report.sorted_findings()],
            ["HIGH", "MED", "LOW"],
        )

    def test_report_dict_has_stable_keys(self) -> None:
        report = ScanReport(target="x", source="local")
        report.findings = [finding("A", "medium", "exploit-request")]
        data = report.to_dict()
        self.assertEqual(data["schema_version"], 1)
        self.assertEqual(data["triage"], "exploit-request")
        self.assertEqual(data["capabilities"], {"exploit-request": 1})
        self.assertEqual(len(data["findings"]), 1)
        self.assertIn("generated_at", data)


if __name__ == "__main__":
    unittest.main()
