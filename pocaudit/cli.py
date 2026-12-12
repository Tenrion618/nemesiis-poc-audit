from __future__ import annotations

import argparse
import json
import sys
from typing import Any

from . import __version__
from .fetch import FetchError
from .model import SEVERITY_ORDER, ScanReport
from .registry import (
    RegistryError,
    find_registry,
    load_all,
    load_audit,
    load_index,
    verify_audit,
)
from .rules import RULES
from .scanner import ScanError, scan_target


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="pocaudit",
        description="Static triage and pinned audits for NemesIIS PoC code.",
    )
    parser.add_argument("--version", action="version", version=__version__)
    sub = parser.add_subparsers(dest="command", required=True)

    scan = sub.add_parser("scan", help="triage a local path or GitHub repository")
    scan.add_argument("target", help="directory, file, or https://github.com/<owner>/<repo>")
    scan.add_argument("--format", choices=("text", "json"), default="text")
    scan.add_argument(
        "--fail-on",
        choices=("never", "exploit", "high"),
        default="never",
        help="exit 1 when the triage reaches this level (default: never)",
    )
    scan.set_defaults(func=cmd_scan)

    listing = sub.add_parser("list", help="list registry audits")
    listing.add_argument("--format", choices=("text", "json"), default="text")
    listing.add_argument("--registry", help="path to the registry directory")
    listing.set_defaults(func=cmd_list)

    show = sub.add_parser("show", help="show one registry audit")
    show.add_argument("audit_id")
    show.add_argument("--format", choices=("text", "json"), default="text")
    show.add_argument("--registry", help="path to the registry directory")
    show.set_defaults(func=cmd_show)

    verify = sub.add_parser("verify", help="verify pinned file hashes against GitHub")
    verify.add_argument("audit_ids", nargs="*")
    verify.add_argument("--registry", help="path to the registry directory")
    verify.add_argument("--timeout", type=float, default=120.0)
    verify.add_argument("--format", choices=("text", "json"), default="text")
    verify.set_defaults(func=cmd_verify)

    rules = sub.add_parser("rules", help="list scanner rules")
    rules.add_argument("--format", choices=("text", "json"), default="text")
    rules.set_defaults(func=cmd_rules)

    return parser


def _scan_text(report: ScanReport) -> str:
    lines = [
        f"target: {report.target}",
        f"source: {report.source}",
    ]
    if report.commit:
        lines.append(f"commit: {report.commit}")
    lines.append(f"files:  {report.files_scanned} scanned, {report.files_skipped} skipped")
    lines.append(f"triage: {report.triage}")
    capabilities = report.capabilities()
    if capabilities:
        lines.append("capabilities:")
        for category, count in capabilities.items():
            lines.append(f"  {category}: {count}")
    lines.append("findings:")
    findings = report.sorted_findings()
    if not findings:
        lines.append("  none")
    for finding in findings:
        lines.append(
            f"  {finding.severity.upper():8} {finding.rule_id:8} "
            f"{finding.path}:{finding.line}  {finding.title}"
        )
        if finding.evidence:
            lines.append(f"           {finding.evidence}")
    if report.errors:
        lines.append("errors:")
        for error in report.errors:
            lines.append(f"  {error}")
    lines.append("")
    lines.append("Static triage only. It does not execute the sample or prove it safe.")
    return "\n".join(lines)


def cmd_scan(args: argparse.Namespace) -> int:
    report = scan_target(args.target)
    if args.format == "json":
        print(json.dumps(report.to_dict(), indent=2, ensure_ascii=False))
    else:
        print(_scan_text(report))

    if args.fail_on == "never":
        return 0
    if args.fail_on == "exploit":
        return 1 if report.triage != "no-exploit-signal" else 0
    return (
        1
        if any(
            SEVERITY_ORDER.get(finding.severity, 0) >= SEVERITY_ORDER["high"]
            for finding in report.findings
        )
        else 0
    )


def _audit_summary(audit: dict[str, Any]) -> dict[str, Any]:
    return {
        "id": audit["id"],
        "repo": audit["repo"],
        "url": audit["url"],
        "commit": audit["commit"],
        "reviewed_at": audit["reviewed_at"],
        "verdict": audit["verdict"],
        "confidence": audit["confidence"],
        "summary": audit["summary"],
        "capabilities": audit["capabilities"],
    }


def cmd_list(args: argparse.Namespace) -> int:
    root = find_registry(args.registry)
    audits = load_all(root)
    if args.format == "json":
        print(
            json.dumps(
                {
                    "schema_version": 1,
                    "audits": [_audit_summary(audit) for audit in audits],
                },
                indent=2,
                ensure_ascii=False,
            )
        )
        return 0

    header = f"{'ID':44} {'VERDICT':15} {'COMMIT':9} REPO"
    print(header)
    print("-" * len(header))
    for audit in audits:
        print(
            f"{audit['id']:44} {audit['verdict']:15} "
            f"{audit['commit'][:8]:9} {audit['repo']}"
        )
    return 0


def cmd_show(args: argparse.Namespace) -> int:
    root = find_registry(args.registry)
    audit = load_audit(root, args.audit_id)
    if args.format == "json":
        print(json.dumps(audit, indent=2, ensure_ascii=False))
        return 0

    lines = [
        audit["id"],
        f"repo:       {audit['url']}",
        f"commit:     {audit['commit']}",
        f"reviewed:   {audit['reviewed_at']} by {audit['reviewer']}",
        f"verdict:    {audit['verdict']} ({audit['confidence']} confidence)",
        f"license:    {audit.get('license') or 'none declared'}",
        f"stars:      {audit.get('stars_at_review', 'unknown')} on review date",
        "",
        "summary:",
        f"  {audit['summary']}",
        "",
        "capabilities:",
    ]
    for capability in audit["capabilities"]:
        lines.append(f"  - {capability}")
    lines.append("guardrails:")
    for guardrail in audit["guardrails"]:
        lines.append(f"  - {guardrail}")
    lines.append("observations:")
    for observation in audit["observations"]:
        lines.append(
            f"  [{observation['kind']}] {observation['path']}:{observation['line']}"
        )
        lines.append(f"    {observation['detail']}")
    lines.extend(
        [
            "",
            f"files:      {len(audit['files'])} hashed",
            f"limitations: {audit['limitations']}",
            "",
            f"verify with: python -m pocaudit verify {audit['id']}",
        ]
    )
    print("\n".join(lines))
    return 0


def cmd_verify(args: argparse.Namespace) -> int:
    root = find_registry(args.registry)
    if args.audit_ids:
        audits = [load_audit(root, audit_id) for audit_id in args.audit_ids]
    else:
        audits = load_all(root)

    results = []
    for audit in audits:
        result = verify_audit(audit, timeout=args.timeout)
        results.append(
            {
                "id": audit["id"],
                "repo": result.repo,
                "commit": result.commit,
                "ok": result.ok,
                "missing": result.missing,
                "extra": result.extra,
                "mismatched": result.mismatched,
            }
        )

    if args.format == "json":
        print(json.dumps({"schema_version": 1, "results": results}, indent=2))
    else:
        for result in results:
            status = "OK" if result["ok"] else "FAIL"
            print(f"{status:4} {result['id']} {result['repo']}@{result['commit'][:8]}")
            for path in result["missing"]:
                print(f"     missing: {path}")
            for path in result["extra"]:
                print(f"     extra:   {path}")
            for item in result["mismatched"]:
                print(f"     changed: {item['path']}")

    return 0 if all(result["ok"] for result in results) else 1


def cmd_rules(args: argparse.Namespace) -> int:
    if args.format == "json":
        print(
            json.dumps(
                [
                    {
                        "id": rule.id,
                        "title": rule.title,
                        "severity": rule.severity,
                        "category": rule.category,
                        "description": rule.description,
                    }
                    for rule in RULES
                ],
                indent=2,
            )
        )
        return 0
    print(f"{'ID':8} {'SEVERITY':9} {'CATEGORY':18} TITLE")
    print("-" * 78)
    for rule in RULES:
        print(
            f"{rule.id:8} {rule.severity:9} {rule.category:18} {rule.title}"
        )
    return 0


def main(argv: list[str] | None = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)
    try:
        return args.func(args)
    except (ScanError, RegistryError, FetchError) as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 2


if __name__ == "__main__":
    raise SystemExit(main())
