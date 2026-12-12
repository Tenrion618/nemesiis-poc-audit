from __future__ import annotations

import os
import shutil
import subprocess
import time
import urllib.error
import urllib.parse
import urllib.request


class FetchError(RuntimeError):
    pass


# The token is only needed for api.github.com. Tarballs on codeload.github.com
# are public, and a redirect must never carry the token to another host.
GITHUB_HOSTS = {"api.github.com"}


class _SafeRedirectHandler(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, req, fp, code, msg, headers, newurl):
        new_request = super().redirect_request(req, fp, code, msg, headers, newurl)
        if new_request is not None:
            old_host = urllib.parse.urlsplit(req.full_url).hostname
            new_host = urllib.parse.urlsplit(newurl).hostname
            if old_host != new_host:
                new_request.remove_header("Authorization")
        return new_request


_OPENER = urllib.request.build_opener(_SafeRedirectHandler)


def _headers_for(url: str, extra: dict[str, str] | None) -> dict[str, str]:
    headers = {
        "User-Agent": "pocaudit/0.1 (+https://github.com/Tenrion618/nemesiis-poc-audit)",
        "Accept": "*/*",
    }
    host = (urllib.parse.urlsplit(url).hostname or "").lower()
    token = (
        os.environ.get("GITHUB_TOKEN")
        or os.environ.get("GH_TOKEN")
        or os.environ.get("GITHUB_PAT")
    )
    if token and host in GITHUB_HOSTS:
        headers["Authorization"] = "Bearer " + token
    if extra:
        headers.update(extra)
    return headers


def _urllib_get(url: str, headers: dict[str, str], timeout: float) -> bytes:
    request = urllib.request.Request(url, headers=headers)
    with _OPENER.open(request, timeout=timeout) as response:
        return response.read()


def _curl_get(url: str, headers: dict[str, str], timeout: float) -> bytes:
    curl = shutil.which("curl") or shutil.which("curl.exe")
    if not curl:
        raise FetchError("curl is not installed")
    command = [
        curl,
        "-fsSL",
        "--max-time",
        str(int(timeout)),
        "-H",
        "User-Agent: " + headers.get("User-Agent", "pocaudit"),
    ]
    for key, value in headers.items():
        # The curl fallback never receives the token. Its redirect handling is
        # outside _SafeRedirectHandler, so the token stays on the urllib path.
        if key.lower() in ("user-agent", "authorization"):
            continue
        command += ["-H", f"{key}: {value}"]
    command.append(url)
    result = subprocess.run(command, capture_output=True, timeout=timeout + 10)
    if result.returncode != 0:
        detail = result.stderr.decode("utf-8", "replace").strip()
        raise FetchError(detail or f"curl exited {result.returncode}")
    return result.stdout


def fetch(
    url: str,
    *,
    timeout: float = 60.0,
    retries: int = 3,
    headers: dict[str, str] | None = None,
) -> bytes:
    """Fetch a URL with urllib, then curl as a fallback.

    The GitHub token, when present, is only attached to api.github.com.
    """
    request_headers = _headers_for(url, headers)
    last_error = ""
    for attempt in range(retries):
        for getter in (_urllib_get, _curl_get):
            try:
                return getter(url, request_headers, timeout)
            except urllib.error.HTTPError as exc:
                body = exc.read(300).decode("utf-8", "replace").strip()
                last_error = f"HTTP {exc.code}: {body or exc.reason}"
                if exc.code in (401, 403, 404):
                    raise FetchError(last_error) from exc
            except (urllib.error.URLError, TimeoutError, OSError, FetchError) as exc:
                last_error = str(exc)
        if attempt + 1 < retries:
            time.sleep(1.5 * (attempt + 1))
    raise FetchError(f"could not fetch {url}: {last_error}")
