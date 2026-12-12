from __future__ import annotations

from dataclasses import dataclass, field
from datetime import datetime, timezone
from typing import Any

from . import __version__

SEVERITY_ORDER = {
    "info": 0,
    "low": 1,
    "medium": 2,
    "high": 3,
    "critical": 4,
}

CATEGORY_ORDER = [
    "exploit-request",
    "marker",
    "command-execution",
    "remote-access",
    "multi-target",
    "download-exec",
    "credential-access",
    "persistence",
    "defense-evasion",
    "exfiltration",
    "impact",
    "obfuscation",
    "network-indicator",
    "guardrail",
]

DANGEROUS_CATEGORIES = {
    "credential-access",
    "persistence",
    "defense-evasion",
    "exfiltration",
    "impact",
    "download-exec",
}

EXECUTION_CATEGORIES = {"command-execution", "remote-access", "multi-target"}


@dataclass
class Finding:
    rule_id: str
    title: str
    severity: str
    category: str
    path: str
    line: int
    evidence: str
    description: str = ""

    def to_dict(self) -> dict[str, Any]:
        return {
            "rule": self.rule_id,
            "title": self.title,
            "severity": self.severity,
            "category": self.category,
            "path": self.path,
            "line": self.line,
            "evidence": self.evidence,
            "description": self.description,
        }


@dataclass
class ScanReport:
    target: str
    source: str
    files_scanned: int = 0
    files_skipped: int = 0
    commit: str | None = None
    findings: list[Finding] = field(default_factory=list)
    errors: list[str] = field(default_factory=list)
    generated_at: str = field(
        default_factory=lambda: datetime.now(timezone.utc)
        .replace(microsecond=0)
        .isoformat()
        .replace("+00:00", "Z")
    )

    @property
    def triage(self) -> str:
        high_categories = {
            finding.category
            for finding in self.findings
            if SEVERITY_ORDER.get(finding.severity, 0)
            >= SEVERITY_ORDER["high"]
        }
        if high_categories & DANGEROUS_CATEGORIES:
            return "do-not-run"
        categories = {finding.category for finding in self.findings}
        if categories & EXECUTION_CATEGORIES:
            return "exploit-code"
        if "exploit-request" in categories:
            return "exploit-request"
        return "no-exploit-signal"

    def capabilities(self) -> dict[str, int]:
        counts: dict[str, int] = {}
        for finding in self.findings:
            counts[finding.category] = counts.get(finding.category, 0) + 1
        return {
            category: counts[category]
            for category in CATEGORY_ORDER
            if category in counts
        }

    def sorted_findings(self) -> list[Finding]:
        return sorted(
            self.findings,
            key=lambda finding: (
                -SEVERITY_ORDER.get(finding.severity, 0),
                finding.path,
                finding.line,
                finding.rule_id,
            ),
        )

    def to_dict(self) -> dict[str, Any]:
        return {
            "schema_version": 1,
            "scanner_version": __version__,
            "target": self.target,
            "source": self.source,
            "commit": self.commit,
            "generated_at": self.generated_at,
            "files_scanned": self.files_scanned,
            "files_skipped": self.files_skipped,
            "triage": self.triage,
            "capabilities": self.capabilities(),
            "findings": [finding.to_dict() for finding in self.sorted_findings()],
            "errors": self.errors,
        }
