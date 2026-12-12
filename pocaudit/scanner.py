from __future__ import annotations

import io
import ipaddress
import re
import tarfile
import urllib.parse
from pathlib import Path, PurePosixPath

from .fetch import FetchError, fetch
from .model import Finding, ScanReport
from .rules import RULES, compile_pattern

SCAN_EXTENSIONS = {
    ".py",
    ".pyw",
    ".ps1",
    ".psm1",
    ".sh",
    ".bash",
    ".js",
    ".mjs",
    ".cjs",
    ".ts",
    ".rb",
    ".pl",
    ".php",
    ".go",
    ".cs",
    ".vb",
    ".aspx",
    ".asp",
    ".bat",
    ".cmd",
    ".yml",
    ".yaml",
}

SKIP_DIRS = {
    ".git",
    ".hg",
    ".svn",
    "__pycache__",
    ".venv",
    "venv",
    "node_modules",
    "vendor",
    "dist",
    "build",
    "target",
    "bin",
    "obj",
    ".idea",
    ".vscode",
}

DOC_HOSTS = {
    "github.com",
    "docs.github.com",
    "learn.microsoft.com",
    "microsoft.com",
    "msrc.microsoft.com",
    "nvd.nist.gov",
    "cisa.gov",
    "slcyber.io",
    "huntress.com",
    "sophos.com",
    "aikido.dev",
    "talosintelligence.com",
    "threatray.com",
    "fieldeffect.com",
    "example.com",
    "example.org",
    "example.net",
    "localhost",
    "127.0.0.1",
    "schemas.microsoft.com",
    "www.w3.org",
    "w3.org",
    "opensource.org",
    "creativecommons.org",
}

MAX_FILE_BYTES = 512 * 1024
MAX_TARBALL_BYTES = 40 * 1024 * 1024
MAX_TOTAL_BYTES = 120 * 1024 * 1024
MAX_MEMBERS = 5000
MAX_MATCHES_PER_RULE_FILE = 2

URL_RE = re.compile(r"https?://[^\s\"'<>)\]}]+")
IPV4_RE = re.compile(r"(?<![\d.])(?:\d{1,3}\.){3}\d{1,3}(?![\d.])")


class ScanError(RuntimeError):
    pass


def should_scan(path: str) -> bool:
    return Path(path).suffix.lower() in SCAN_EXTENSIONS


def is_binary(data: bytes) -> bool:
    return b"\x00" in data[:4096]


def decode(data: bytes) -> str:
    return data.decode("utf-8", "replace")


def _safe_name(name: str) -> str | None:
    name = name.replace("\\", "/")
    pure = PurePosixPath(name)
    if pure.is_absolute() or ".." in pure.parts:
        return None
    parts = [part for part in pure.parts if part not in ("", ".")]
    if len(parts) > 1:
        parts = parts[1:]
    return "/".join(parts) if parts else None


def _line_at(text: str, position: int) -> tuple[int, str]:
    start = text.rfind("\n", 0, position) + 1
    end = text.find("\n", position)
    if end < 0:
        end = len(text)
    line = text[start:end].strip()
    line = "".join(ch if ch.isprintable() else " " for ch in line)
    if len(line) > 200:
        line = line[:197] + "..."
    return text.count("\n", 0, position) + 1, line


def _dedupe(findings: list[Finding]) -> list[Finding]:
    seen: set[tuple[str, str, int, str]] = set()
    unique: list[Finding] = []
    for finding in findings:
        key = (finding.rule_id, finding.path, finding.line, finding.evidence)
        if key not in seen:
            seen.add(key)
            unique.append(finding)
    return unique


def scan_text(path: str, text: str) -> list[Finding]:
    findings: list[Finding] = []
    suffix = Path(path).suffix.lower()
    for rule in RULES:
        if not rule.applies_to(suffix):
            continue
        if rule.requires and not all(
            compile_pattern(requirement).search(text)
            for requirement in rule.requires
        ):
            continue
        pattern = compile_pattern(rule.pattern)
        matches = 0
        for match in pattern.finditer(text):
            line_number, evidence = _line_at(text, match.start())
            findings.append(
                Finding(
                    rule_id=rule.id,
                    title=rule.title,
                    severity=rule.severity,
                    category=rule.category,
                    path=path,
                    line=line_number,
                    evidence=evidence,
                    description=rule.description,
                )
            )
            matches += 1
            if matches >= MAX_MATCHES_PER_RULE_FILE:
                break

    for match in URL_RE.finditer(text):
        value = match.group(0).rstrip(".,;:!?")
        host = (urllib.parse.urlsplit(value).hostname or "").lower()
        if not host or host in DOC_HOSTS:
            continue
        if host.endswith(
            (".invalid", ".test", ".example", ".example.com", ".example.org", ".example.net")
        ):
            continue
        line_number, evidence = _line_at(text, match.start())
        findings.append(
            Finding(
                rule_id="IOC-URL",
                title="External URL",
                severity="low",
                category="network-indicator",
                path=path,
                line=line_number,
                evidence=evidence,
                description="Hardcoded URL outside the usual documentation hosts.",
            )
        )

    for match in IPV4_RE.finditer(text):
        value = match.group(0)
        try:
            address = ipaddress.ip_address(value)
        except ValueError:
            continue
        if not address.is_global:
            continue
        line_number, evidence = _line_at(text, match.start())
        findings.append(
            Finding(
                rule_id="IOC-IP",
                title="Public IP literal",
                severity="low",
                category="network-indicator",
                path=path,
                line=line_number,
                evidence=evidence,
                description="Hardcoded public IPv4 address.",
            )
        )

    return _dedupe(findings)


def _scan_pairs(
    pairs: list[tuple[str, bytes]],
    *,
    target: str,
    source: str,
    commit: str | None,
    skipped: int,
    errors: list[str],
) -> ScanReport:
    report = ScanReport(
        target=target,
        source=source,
        commit=commit,
        files_skipped=skipped,
        errors=errors,
    )
    for path, data in pairs:
        report.files_scanned += 1
        report.findings.extend(scan_text(path, decode(data)))
    return report


def scan_local(target: str) -> ScanReport:
    root = Path(target)
    if not root.exists():
        raise ScanError(f"path does not exist: {target}")

    pairs: list[tuple[str, bytes]] = []
    skipped = 0
    errors: list[str] = []

    if root.is_file():
        if should_scan(root.name) and root.stat().st_size <= MAX_FILE_BYTES:
            data = root.read_bytes()
            if is_binary(data):
                skipped += 1
            else:
                pairs.append((root.name, data))
        else:
            skipped += 1
        return _scan_pairs(
            pairs,
            target=target,
            source="local",
            commit=None,
            skipped=skipped,
            errors=errors,
        )

    for path in sorted(root.rglob("*")):
        if path.is_dir():
            continue
        relative = path.relative_to(root)
        if any(part in SKIP_DIRS for part in relative.parts):
            continue
        if not path.is_file() or path.is_symlink():
            skipped += 1
            continue
        if not should_scan(path.name):
            skipped += 1
            continue
        if path.stat().st_size > MAX_FILE_BYTES:
            skipped += 1
            continue
        try:
            data = path.read_bytes()
        except OSError as exc:
            errors.append(f"{path.relative_to(root).as_posix()}: {exc}")
            continue
        if is_binary(data):
            skipped += 1
            continue
        pairs.append((path.relative_to(root).as_posix(), data))

    return _scan_pairs(
        pairs,
        target=target,
        source="local",
        commit=None,
        skipped=skipped,
        errors=errors,
    )


def _parse_github(url: str) -> tuple[str, str, str | None]:
    parsed = urllib.parse.urlsplit(url)
    if parsed.hostname not in ("github.com", "www.github.com"):
        raise ScanError("only github.com repository URLs are supported")
    parts = [part for part in parsed.path.split("/") if part]
    if len(parts) < 2:
        raise ScanError("expected https://github.com/<owner>/<repo>")
    owner, repo = parts[0], parts[1]
    if repo.endswith(".git"):
        repo = repo[:-4]
    ref = None
    if len(parts) >= 4 and parts[2] == "tree":
        ref = "/".join(parts[3:])
    elif len(parts) > 2:
        raise ScanError("use a repository URL or /tree/<ref>, not a file URL")
    return owner, repo, ref


def _github_json(url: str) -> dict:
    import json

    return json.loads(fetch(url, headers={"Accept": "application/vnd.github+json"}))


def scan_github(url: str) -> ScanReport:
    owner, repo, ref = _parse_github(url)
    try:
        metadata = _github_json(f"https://api.github.com/repos/{owner}/{repo}")
        branch = ref or metadata.get("default_branch")
        if not branch:
            raise ScanError("could not resolve the default branch")
        quoted = urllib.parse.quote(branch, safe="")
        commit_info = _github_json(
            f"https://api.github.com/repos/{owner}/{repo}/commits/{quoted}"
        )
        commit = commit_info["sha"]
        tarball = fetch(
            f"https://codeload.github.com/{owner}/{repo}/tar.gz/{commit}",
            timeout=120,
        )
    except (FetchError, KeyError, ValueError) as exc:
        raise ScanError(str(exc)) from exc

    if len(tarball) > MAX_TARBALL_BYTES:
        raise ScanError(f"tarball is larger than {MAX_TARBALL_BYTES} bytes")

    pairs: list[tuple[str, bytes]] = []
    skipped = 0
    errors: list[str] = []
    total = 0
    members = 0
    try:
        with tarfile.open(fileobj=io.BytesIO(tarball), mode="r:gz") as archive:
            for member in archive:
                if not member.isfile():
                    continue
                members += 1
                if members > MAX_MEMBERS:
                    raise ScanError("tarball has too many files")
                path = _safe_name(member.name)
                if path is None:
                    skipped += 1
                    continue
                if not should_scan(path):
                    skipped += 1
                    continue
                if member.size > MAX_FILE_BYTES:
                    skipped += 1
                    continue
                total += member.size
                if total > MAX_TOTAL_BYTES:
                    raise ScanError("tarball exceeds the uncompressed size limit")
                source = archive.extractfile(member)
                if source is None:
                    skipped += 1
                    continue
                data = source.read()
                if is_binary(data):
                    skipped += 1
                    continue
                pairs.append((path, data))
    except (tarfile.TarError, OSError) as exc:
        raise ScanError(f"could not read tarball: {exc}") from exc

    report = _scan_pairs(
        pairs,
        target=url,
        source="github",
        commit=commit,
        skipped=skipped,
        errors=errors,
    )
    report.target = f"{owner}/{repo}@{commit}"
    return report


def scan_target(target: str) -> ScanReport:
    if target.startswith(("http://", "https://")):
        return scan_github(target)
    return scan_local(target)
