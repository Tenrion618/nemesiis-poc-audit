from __future__ import annotations

import hashlib
import io
import json
import re
import tarfile
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Iterator

from .fetch import FetchError, fetch

VERDICTS = {
    "detect-only",
    "marker-only",
    "command-exec",
    "remote-access",
    "multi-target",
    "unverified",
}

CONFIDENCE = {"high", "medium", "low"}
SHA256_RE = re.compile(r"^[0-9a-f]{64}$")
COMMIT_RE = re.compile(r"^[0-9a-f]{40}$")
ID_RE = re.compile(r"^[A-Za-z0-9_.-]+__[A-Za-z0-9_.-]+$")
DATE_RE = re.compile(r"^\d{4}-\d{2}-\d{2}$")
MAX_VERIFY_MEMBERS = 10000
MAX_VERIFY_FILE_BYTES = 64 * 1024 * 1024
MAX_VERIFY_TOTAL_BYTES = 200 * 1024 * 1024


class RegistryError(RuntimeError):
    pass


@dataclass
class VerifyResult:
    repo: str
    commit: str
    ok: bool
    missing: list[str] = field(default_factory=list)
    extra: list[str] = field(default_factory=list)
    mismatched: list[dict[str, str]] = field(default_factory=list)


def find_registry(explicit: str | None = None) -> Path:
    candidates: list[Path] = []
    if explicit:
        candidates.append(Path(explicit))
    candidates.append(Path.cwd() / "registry")
    candidates.append(Path(__file__).resolve().parent.parent / "registry")
    for candidate in candidates:
        if candidate.is_file() and candidate.name == "index.json":
            candidate = candidate.parent
        if (candidate / "index.json").is_file():
            return candidate
    raise RegistryError("registry/index.json not found; run from the repository or pass --registry")


def load_index(root: Path) -> dict[str, Any]:
    path = root / "index.json"
    try:
        return json.loads(path.read_text(encoding="utf-8"))
    except (OSError, ValueError) as exc:
        raise RegistryError(f"could not read {path}: {exc}") from exc


def _safe_relative(path: str) -> bool:
    if not path or path.startswith(("/", "\\")):
        return False
    parts = path.replace("\\", "/").split("/")
    return all(part not in ("", ".", "..") for part in parts)


def validate_audit(audit: dict[str, Any]) -> None:
    required = {
        "schema_version",
        "id",
        "repo",
        "url",
        "commit",
        "reviewed_at",
        "reviewer",
        "verdict",
        "confidence",
        "summary",
        "capabilities",
        "guardrails",
        "observations",
        "files",
        "limitations",
    }
    missing = required - set(audit)
    if missing:
        raise RegistryError(f"audit is missing keys: {', '.join(sorted(missing))}")
    if audit["schema_version"] != 1:
        raise RegistryError("unsupported audit schema_version")
    if not isinstance(audit["id"], str) or not ID_RE.match(audit["id"]):
        raise RegistryError(f"invalid audit id: {audit['id']}")
    if not isinstance(audit["repo"], str) or audit["repo"].count("/") != 1:
        raise RegistryError(f"{audit['id']}: repo must be owner/name")
    if not isinstance(audit["commit"], str) or not COMMIT_RE.match(audit["commit"]):
        raise RegistryError(f"{audit['id']}: commit must be a full 40-character SHA")
    if not isinstance(audit["reviewed_at"], str) or not DATE_RE.match(audit["reviewed_at"]):
        raise RegistryError(f"{audit['id']}: reviewed_at must be YYYY-MM-DD")
    if not isinstance(audit["reviewer"], str) or not audit["reviewer"].strip():
        raise RegistryError(f"{audit['id']}: reviewer is empty")
    if not isinstance(audit["verdict"], str) or audit["verdict"] not in VERDICTS:
        raise RegistryError(f"{audit['id']}: unknown verdict {audit['verdict']}")
    if not isinstance(audit["confidence"], str) or audit["confidence"] not in CONFIDENCE:
        raise RegistryError(f"{audit['id']}: unknown confidence {audit['confidence']}")
    if not isinstance(audit["url"], str) or audit["url"] != f"https://github.com/{audit['repo']}":
        raise RegistryError(f"{audit['id']}: url does not match repo")
    if not isinstance(audit["summary"], str) or not audit["summary"].strip():
        raise RegistryError(f"{audit['id']}: summary is empty")
    for key in ("capabilities", "guardrails"):
        value = audit[key]
        if not isinstance(value, list) or not value or not all(
            isinstance(item, str) and item.strip() for item in value
        ):
            raise RegistryError(f"{audit['id']}: {key} must be a non-empty list of strings")
    if not isinstance(audit["limitations"], str) or not audit["limitations"].strip():
        raise RegistryError(f"{audit['id']}: limitations is empty")
    if not isinstance(audit["files"], list) or not audit["files"]:
        raise RegistryError(f"{audit['id']}: files must be a non-empty list")

    seen: set[str] = set()
    for entry in audit["files"]:
        if not isinstance(entry, dict):
            raise RegistryError(f"{audit['id']}: file entry is not an object")
        path = entry.get("path")
        digest = entry.get("sha256")
        size = entry.get("size")
        if not isinstance(path, str) or not _safe_relative(path):
            raise RegistryError(f"{audit['id']}: unsafe file path {path!r}")
        if path in seen:
            raise RegistryError(f"{audit['id']}: duplicate file path {path}")
        seen.add(path)
        if not isinstance(digest, str) or not SHA256_RE.match(digest):
            raise RegistryError(f"{audit['id']}: bad sha256 for {path}")
        if not isinstance(size, int) or size < 0:
            raise RegistryError(f"{audit['id']}: bad size for {path}")

    if not isinstance(audit["observations"], list) or not audit["observations"]:
        raise RegistryError(f"{audit['id']}: observations must be a non-empty list")
    for observation in audit["observations"]:
        if not isinstance(observation, dict):
            raise RegistryError(f"{audit['id']}: observation is not an object")
        if not isinstance(observation.get("kind"), str) or not observation["kind"].strip():
            raise RegistryError(f"{audit['id']}: observation has no kind")
        path = observation.get("path")
        if not isinstance(path, str) or path not in seen:
            raise RegistryError(f"{audit['id']}: observation path is not in files: {path!r}")
        if not isinstance(observation.get("line"), int) or observation["line"] < 1:
            raise RegistryError(f"{audit['id']}: observation has no line")
        if not isinstance(observation.get("detail"), str) or not observation["detail"].strip():
            raise RegistryError(f"{audit['id']}: observation has no detail")


def load_audit(root: Path, audit_id: str) -> dict[str, Any]:
    if not isinstance(audit_id, str) or not ID_RE.match(audit_id):
        raise RegistryError(f"invalid audit id: {audit_id!r}")
    candidates = list(root.glob(f"audits/{audit_id}.json"))
    if not candidates:
        raise RegistryError(f"audit not found: {audit_id}")
    try:
        audit = json.loads(candidates[0].read_text(encoding="utf-8"))
    except (OSError, ValueError) as exc:
        raise RegistryError(f"could not read {candidates[0]}: {exc}") from exc
    validate_audit(audit)
    if audit["id"] != audit_id:
        raise RegistryError(f"audit id mismatch in {candidates[0]}")
    return audit


def iter_audits(root: Path) -> Iterator[tuple[Path, dict[str, Any]]]:
    for path in sorted((root / "audits").glob("*.json")):
        try:
            audit = json.loads(path.read_text(encoding="utf-8"))
        except (OSError, ValueError) as exc:
            raise RegistryError(f"could not read {path}: {exc}") from exc
        validate_audit(audit)
        if path.stem != audit["id"]:
            raise RegistryError(f"{path.name}: id does not match the file name")
        yield path, audit


def load_all(root: Path) -> list[dict[str, Any]]:
    index = load_index(root)
    if index.get("schema_version") != 1:
        raise RegistryError("unsupported index schema_version")
    entries = index.get("audits")
    if not isinstance(entries, list):
        raise RegistryError("index.json has no audits list")
    seen: set[str] = set()
    loaded: list[dict[str, Any]] = []
    for entry in entries:
        if not isinstance(entry, dict) or "id" not in entry:
            raise RegistryError("index.json has a malformed audit entry")
        audit_id = entry["id"]
        if not isinstance(audit_id, str) or not ID_RE.match(audit_id):
            raise RegistryError(f"invalid audit id in index: {audit_id!r}")
        if audit_id in seen:
            raise RegistryError(f"duplicate audit id in index: {audit_id}")
        if entry.get("path") != f"audits/{audit_id}.json":
            raise RegistryError(f"{audit_id}: index path must be audits/{audit_id}.json")
        seen.add(audit_id)
        audit = load_audit(root, audit_id)
        if entry.get("commit") != audit["commit"]:
            raise RegistryError(f"{audit_id}: index commit does not match audit")
        if entry.get("verdict") != audit["verdict"]:
            raise RegistryError(f"{audit_id}: index verdict does not match audit")
        loaded.append(audit)
    on_disk = {path.stem for path in (root / "audits").glob("*.json")}
    if on_disk != seen:
        extra = ", ".join(sorted(on_disk - seen)) or "none"
        missing = ", ".join(sorted(seen - on_disk)) or "none"
        raise RegistryError(f"index/audit mismatch; unindexed: {extra}; missing: {missing}")
    return loaded


def _hash_tarball(data: bytes) -> dict[str, str]:
    hashes: dict[str, str] = {}
    members = 0
    total = 0
    with tarfile.open(fileobj=io.BytesIO(data), mode="r:gz") as archive:
        for member in archive:
            if not member.isfile():
                continue
            members += 1
            if members > MAX_VERIFY_MEMBERS:
                raise RegistryError("tarball has too many files")
            if member.size > MAX_VERIFY_FILE_BYTES:
                raise RegistryError(f"tarball member is too large: {member.name}")
            total += member.size
            if total > MAX_VERIFY_TOTAL_BYTES:
                raise RegistryError("tarball exceeds the uncompressed size limit")
            name = member.name.replace("\\", "/")
            parts = [part for part in name.split("/") if part not in ("", ".")]
            if len(parts) > 1:
                parts = parts[1:]
            path = "/".join(parts)
            if not path or any(part == ".." for part in parts):
                continue
            source = archive.extractfile(member)
            if source is None:
                continue
            hashes[path] = hashlib.sha256(source.read()).hexdigest()
    return hashes


def verify_audit(audit: dict[str, Any], *, timeout: float = 120.0) -> VerifyResult:
    commit = audit["commit"]
    repo = audit["repo"]
    url = f"https://codeload.github.com/{repo}/tar.gz/{commit}"
    try:
        data = fetch(url, timeout=timeout)
    except FetchError as exc:
        raise RegistryError(f"{audit['id']}: {exc}") from exc
    actual = _hash_tarball(data)
    expected = {entry["path"]: entry["sha256"] for entry in audit["files"]}
    missing = sorted(set(expected) - set(actual))
    extra = sorted(set(actual) - set(expected))
    mismatched = [
        {
            "path": path,
            "expected": expected[path],
            "actual": actual[path],
        }
        for path in sorted(set(expected) & set(actual))
        if expected[path] != actual[path]
    ]
    return VerifyResult(
        repo=repo,
        commit=commit,
        ok=not missing and not extra and not mismatched,
        missing=missing,
        extra=extra,
        mismatched=mismatched,
    )
