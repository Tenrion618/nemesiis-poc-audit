from __future__ import annotations

import os
import subprocess
import unittest
from unittest import mock

from pocaudit.fetch import FetchError, _curl_get, _headers_for


class FetchTests(unittest.TestCase):
    def test_token_is_only_sent_to_the_api_host(self) -> None:
        with mock.patch.dict(os.environ, {"GITHUB_TOKEN": "secret"}, clear=True):
            api = _headers_for("https://api.github.com/repos/owner/repo", None)
            codeload = _headers_for(
                "https://codeload.github.com/owner/repo/tar.gz/abc", None
            )
        self.assertEqual(api["Authorization"], "Bearer secret")
        self.assertNotIn("Authorization", codeload)

    def test_gh_token_is_used_as_a_fallback(self) -> None:
        with mock.patch.dict(os.environ, {"GH_TOKEN": "other"}, clear=True):
            headers = _headers_for("https://api.github.com/rate_limit", None)
        self.assertEqual(headers["Authorization"], "Bearer other")

    def test_curl_fallback_does_not_receive_the_token(self) -> None:
        completed = subprocess.CompletedProcess(
            args=[], returncode=0, stdout=b"ok", stderr=b""
        )
        headers = {
            "User-Agent": "pocaudit/test",
            "Accept": "application/vnd.github+json",
            "Authorization": "Bearer secret",
        }
        with mock.patch("pocaudit.fetch.shutil.which", return_value="curl"):
            with mock.patch(
                "pocaudit.fetch.subprocess.run", return_value=completed
            ) as run:
                data = _curl_get("https://api.github.com/repos/owner/repo", headers, 5)
        self.assertEqual(data, b"ok")
        command = " ".join(run.call_args[0][0])
        self.assertNotIn("secret", command)
        self.assertNotIn("Authorization", command)

    def test_curl_failure_is_a_fetch_error(self) -> None:
        completed = subprocess.CompletedProcess(
            args=[], returncode=22, stdout=b"", stderr=b"HTTP 404"
        )
        with mock.patch("pocaudit.fetch.shutil.which", return_value="curl"):
            with mock.patch("pocaudit.fetch.subprocess.run", return_value=completed):
                with self.assertRaisesRegex(FetchError, "HTTP 404"):
                    _curl_get("https://api.github.com/repos/owner/repo", {}, 5)


if __name__ == "__main__":
    unittest.main()
