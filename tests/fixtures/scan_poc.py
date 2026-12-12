"""Synthetic target-list scanner for scanner tests."""

from concurrent.futures import ThreadPoolExecutor


def load_targets() -> list[str]:
    with open("targets.txt", encoding="utf-8") as handle:
        return [line.strip() for line in handle if line.strip()]


def check(url: str) -> str:
    return f"GET /(X(A))/ HTTP/1.1\r\nHost: {url}\r\n\r\nNEMESIIS-RCE:"


def main() -> None:
    with ThreadPoolExecutor(max_workers=4) as pool:
        list(pool.map(check, load_targets()))
