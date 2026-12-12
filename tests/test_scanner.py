from __future__ import annotations

import unittest
from pathlib import Path

from pocaudit.scanner import (
    ScanError,
    _parse_github,
    _safe_name,
    scan_local,
    scan_text,
)

FIXTURES = Path(__file__).resolve().parent / "fixtures"


class ScannerTests(unittest.TestCase):
    def test_marker_fixture_is_exploit_request(self) -> None:
        report = scan_local(str(FIXTURES / "marker_poc.py"))
        categories = {finding.category for finding in report.findings}
        self.assertEqual(report.triage, "exploit-request")
        self.assertIn("exploit-request", categories)
        self.assertIn("marker", categories)
        self.assertNotIn("command-execution", categories)
        self.assertFalse(any(finding.severity in ("high", "critical") for finding in report.findings))

    def test_command_fixture_is_exploit_code(self) -> None:
        report = scan_local(str(FIXTURES / "command_poc.py"))
        categories = {finding.category for finding in report.findings}
        self.assertEqual(report.triage, "exploit-code")
        self.assertIn("command-execution", categories)
        self.assertTrue(any(finding.rule_id == "CMD-001" for finding in report.findings))
        self.assertTrue(any(finding.rule_id == "CMD-002" for finding in report.findings))

    def test_reverse_shell_fixture_is_exploit_code(self) -> None:
        report = scan_local(str(FIXTURES / "reverse_shell.py"))
        categories = {finding.category for finding in report.findings}
        self.assertEqual(report.triage, "exploit-code")
        self.assertIn("remote-access", categories)
        self.assertTrue(any(finding.rule_id == "REM-002" for finding in report.findings))
        self.assertTrue(any(finding.rule_id == "OBF-001" for finding in report.findings))

    def test_pipeline_fixture_is_multi_target(self) -> None:
        report = scan_local(str(FIXTURES / "scan_poc.py"))
        categories = {finding.category for finding in report.findings}
        self.assertEqual(report.triage, "exploit-code")
        self.assertIn("multi-target", categories)
        self.assertTrue(any(finding.rule_id == "MULTI-001" for finding in report.findings))

    def test_post_exploitation_fixture_is_do_not_run(self) -> None:
        report = scan_local(str(FIXTURES / "stealer.py"))
        categories = {finding.category for finding in report.findings}
        self.assertEqual(report.triage, "do-not-run")
        self.assertTrue({"credential-access", "persistence", "exfiltration", "impact"} <= categories)
        self.assertTrue(any(finding.rule_id == "EXFIL-002" for finding in report.findings))

    def test_benign_fixture_has_no_findings(self) -> None:
        report = scan_local(str(FIXTURES / "benign.py"))
        self.assertEqual(report.findings, [])
        self.assertEqual(report.triage, "no-exploit-signal")

    def test_docs_file_is_not_scanned(self) -> None:
        report = scan_local(str(FIXTURES / "docs_only.md"))
        self.assertEqual(report.files_scanned, 0)
        self.assertEqual(report.findings, [])

    def test_directory_scan_skips_docs_and_caches(self) -> None:
        report = scan_local(str(FIXTURES))
        self.assertEqual(report.files_scanned, 6)
        self.assertEqual(report.files_skipped, 1)
        self.assertTrue(report.findings)

    def test_missing_path_raises(self) -> None:
        with self.assertRaises(ScanError):
            scan_local(str(FIXTURES / "does-not-exist.py"))

    def test_documentation_hosts_do_not_produce_url_findings(self) -> None:
        findings = scan_text(
            "sample.py",
            "see https://iis.example.com and https://example.org/docs\n",
        )
        self.assertNotIn("IOC-URL", {finding.rule_id for finding in findings})

    def test_line_numbers_are_one_based(self) -> None:
        findings = scan_text("sample.py", "clean\nWScript.Shell\nclean\n")
        self.assertTrue(findings)
        self.assertEqual(findings[0].line, 2)
        self.assertEqual(findings[0].evidence, "WScript.Shell")

    def test_safe_name_rejects_traversal_and_absolute_paths(self) -> None:
        self.assertEqual(_safe_name("repo-main/tools/run.py"), "tools/run.py")
        self.assertIsNone(_safe_name("../run.py"))
        self.assertIsNone(_safe_name("repo-main/../../run.py"))
        self.assertIsNone(_safe_name("/etc/passwd"))
        self.assertEqual(_safe_name("single.txt"), "single.txt")

    def test_parse_github(self) -> None:
        self.assertEqual(
            _parse_github("https://github.com/owner/repo"),
            ("owner", "repo", None),
        )
        self.assertEqual(
            _parse_github("https://github.com/owner/repo/tree/main"),
            ("owner", "repo", "main"),
        )
        self.assertEqual(
            _parse_github("https://github.com/owner/repo.git"),
            ("owner", "repo", None),
        )
        with self.assertRaises(ScanError):
            _parse_github("https://gitlab.com/owner/repo")
        with self.assertRaises(ScanError):
            _parse_github("https://github.com/owner/repo/blob/main/file.py")


if __name__ == "__main__":
    unittest.main()
