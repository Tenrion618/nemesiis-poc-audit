from __future__ import annotations

import copy
import hashlib
import io
import json
import tarfile
import unittest
from pathlib import Path
from unittest import mock

from pocaudit.registry import (
    RegistryError,
    _hash_tarball,
    find_registry,
    iter_audits,
    load_all,
    load_audit,
    validate_audit,
    verify_audit,
)

EXPECTED_VERDICTS = {
    "AabyssZG__NemesIIS-CVE-2026-142748": "command-exec",
    "ahmedeaygoren__NemesIIS-RCE-PoC": "command-exec",
    "amartinsec__CVE-2026-142748-NemesIIS-POC": "command-exec",
    "bdziyi__CVE-2026-142748": "multi-target",
    "dinosn__CVE-2026-142748": "marker-only",
    "um3b0shi__nemesiis-shell": "command-exec",
    "ynsmroztas__IISniper": "command-exec",
}


def make_tarball(files: dict[str, bytes]) -> bytes:
    buffer = io.BytesIO()
    with tarfile.open(fileobj=buffer, mode="w:gz") as archive:
        for name, data in files.items():
            info = tarfile.TarInfo(name=name)
            info.size = len(data)
            archive.addfile(info, io.BytesIO(data))
    return buffer.getvalue()


class RegistryTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls) -> None:
        cls.root = find_registry()
        cls.audits = load_all(cls.root)
        cls.by_id = {audit["id"]: audit for audit in cls.audits}

    def test_registry_is_found(self) -> None:
        self.assertTrue((self.root / "index.json").is_file())
        self.assertTrue((self.root / "audits").is_dir())

    def test_registry_has_expected_audits(self) -> None:
        self.assertEqual(set(self.by_id), set(EXPECTED_VERDICTS))
        self.assertEqual(len(self.audits), len(EXPECTED_VERDICTS))

    def test_expected_verdicts(self) -> None:
        for audit_id, verdict in EXPECTED_VERDICTS.items():
            self.assertEqual(self.by_id[audit_id]["verdict"], verdict, audit_id)

    def test_every_audit_file_is_indexed(self) -> None:
        on_disk = {path.stem for path, _audit in iter_audits(self.root)}
        self.assertEqual(on_disk, set(self.by_id))

    def test_every_observation_references_a_hashed_file(self) -> None:
        for audit in self.audits:
            paths = {entry["path"] for entry in audit["files"]}
            for observation in audit["observations"]:
                self.assertIn(observation["path"], paths, audit["id"])

    def test_commits_are_pinned(self) -> None:
        for audit in self.audits:
            self.assertRegex(audit["commit"], r"^[0-9a-f]{40}$")

    def test_index_matches_audits(self) -> None:
        index = json.loads((self.root / "index.json").read_text(encoding="utf-8"))
        self.assertEqual(index["schema_version"], 1)
        self.assertEqual(
            {entry["id"] for entry in index["audits"]},
            set(self.by_id),
        )
        for entry in index["audits"]:
            audit = self.by_id[entry["id"]]
            self.assertEqual(entry["commit"], audit["commit"])
            self.assertEqual(entry["verdict"], audit["verdict"])
            self.assertEqual(entry["path"], f"audits/{audit['id']}.json")

    def test_unknown_audit_raises(self) -> None:
        with self.assertRaises(RegistryError):
            load_audit(self.root, "nobody__nothing")

    def test_rejects_short_commit(self) -> None:
        audit = copy.deepcopy(self.audits[0])
        audit["commit"] = "abc123"
        with self.assertRaises(RegistryError):
            validate_audit(audit)

    def test_rejects_unknown_verdict(self) -> None:
        audit = copy.deepcopy(self.audits[0])
        audit["verdict"] = "safe"
        with self.assertRaises(RegistryError):
            validate_audit(audit)

    def test_rejects_path_traversal(self) -> None:
        audit = copy.deepcopy(self.audits[0])
        audit["files"][0]["path"] = "../escape.py"
        with self.assertRaises(RegistryError):
            validate_audit(audit)

    def test_rejects_unlisted_observation_path(self) -> None:
        audit = copy.deepcopy(self.audits[0])
        audit["observations"][0]["path"] = "not-in-the-manifest.py"
        with self.assertRaises(RegistryError):
            validate_audit(audit)

    def test_rejects_empty_capabilities(self) -> None:
        audit = copy.deepcopy(self.audits[0])
        audit["capabilities"] = []
        with self.assertRaises(RegistryError):
            validate_audit(audit)

    def test_rejects_mismatched_url(self) -> None:
        audit = copy.deepcopy(self.audits[0])
        audit["url"] = "https://github.com/someone/else"
        with self.assertRaises(RegistryError):
            validate_audit(audit)

    def test_hash_tarball_strips_the_top_level_directory(self) -> None:
        data = make_tarball(
            {
                "repo-sha/README.md": b"readme",
                "repo-sha/tools/run.py": b"print(1)",
            }
        )
        hashes = _hash_tarball(data)
        self.assertEqual(
            hashes,
            {
                "README.md": hashlib.sha256(b"readme").hexdigest(),
                "tools/run.py": hashlib.sha256(b"print(1)").hexdigest(),
            },
        )

    def test_verify_audit_accepts_matching_hashes(self) -> None:
        data = b"hello\n"
        audit = {
            "id": "owner__repo",
            "repo": "owner/repo",
            "commit": "a" * 40,
            "files": [
                {
                    "path": "hello.txt",
                    "size": len(data),
                    "sha256": hashlib.sha256(data).hexdigest(),
                }
            ],
        }
        tarball = make_tarball({"repo-sha/hello.txt": data})
        with mock.patch("pocaudit.registry.fetch", return_value=tarball):
            result = verify_audit(audit)
        self.assertTrue(result.ok)
        self.assertEqual(result.missing, [])
        self.assertEqual(result.extra, [])
        self.assertEqual(result.mismatched, [])

    def test_verify_audit_reports_a_changed_file(self) -> None:
        audit = {
            "id": "owner__repo",
            "repo": "owner/repo",
            "commit": "b" * 40,
            "files": [
                {
                    "path": "hello.txt",
                    "size": 6,
                    "sha256": hashlib.sha256(b"hello\n").hexdigest(),
                }
            ],
        }
        tarball = make_tarball({"repo-sha/hello.txt": b"changed\n"})
        with mock.patch("pocaudit.registry.fetch", return_value=tarball):
            result = verify_audit(audit)
        self.assertFalse(result.ok)
        self.assertEqual(len(result.mismatched), 1)
        self.assertEqual(result.mismatched[0]["path"], "hello.txt")

    def test_verify_audit_reports_extra_and_missing_files(self) -> None:
        audit = {
            "id": "owner__repo",
            "repo": "owner/repo",
            "commit": "c" * 40,
            "files": [
                {
                    "path": "missing.txt",
                    "size": 1,
                    "sha256": hashlib.sha256(b"x").hexdigest(),
                }
            ],
        }
        tarball = make_tarball({"repo-sha/extra.txt": b"y"})
        with mock.patch("pocaudit.registry.fetch", return_value=tarball):
            result = verify_audit(audit)
        self.assertFalse(result.ok)
        self.assertEqual(result.missing, ["missing.txt"])
        self.assertEqual(result.extra, ["extra.txt"])


if __name__ == "__main__":
    unittest.main()
