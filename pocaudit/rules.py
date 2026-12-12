from __future__ import annotations

import re
from dataclasses import dataclass
from functools import lru_cache

from .model import SEVERITY_ORDER


@dataclass(frozen=True)
class Rule:
    id: str
    title: str
    severity: str
    category: str
    pattern: str
    description: str
    requires: tuple[str, ...] = ()
    extensions: tuple[str, ...] = ()

    def applies_to(self, suffix: str) -> bool:
        if not self.extensions:
            return True
        return suffix.lower() in self.extensions


@lru_cache(maxsize=None)
def compile_pattern(pattern: str) -> re.Pattern[str]:
    return re.compile(pattern, re.IGNORECASE)


RULES: tuple[Rule, ...] = (
    Rule(
        "NEM-001",
        "NemesIIS cookieless path",
        "medium",
        "exploit-request",
        r"/\([A-Za-z]\([A-Za-z0-9]+\)\)/",
        "Cookieless session token used by the NemesIIS path-confusion chain.",
    ),
    Rule(
        "NEM-002",
        "WinSxS carrier path",
        "medium",
        "exploit-request",
        r"Windows[/\\]WinSxS|WinSxS[/\\]",
        "References a component-store page used as the compiled carrier.",
    ),
    Rule(
        "NEM-003",
        "NemesIIS VB injection characters",
        "medium",
        "exploit-request",
        r"%E2%80%9[CD]|%E2%80%A8|\\u201[cd]|\\u2028|[\u201c\u201d\u2028]",
        "Curly quotes or line separators used to break out of the VB source line.",
    ),
    Rule(
        "NEM-004",
        "NemesIIS execution marker",
        "info",
        "marker",
        r"NEMESIIS-(?:RCE|PROBE|END)",
        "Fixed marker used to confirm that injected code ran.",
    ),
    Rule(
        "CMD-001",
        "WScript.Shell process execution",
        "high",
        "command-execution",
        r"WScript\.Shell|CreateObject\s*\(\s*[\"']WScript\.Shell",
        "Creates a WScript.Shell object, which can start processes.",
    ),
    Rule(
        "CMD-002",
        "cmd.exe command line",
        "high",
        "command-execution",
        r"\bcmd(?:\.exe)?\s*/c\b",
        "Builds or runs a cmd.exe command line.",
    ),
    Rule(
        "CMD-003",
        "OS process API",
        "high",
        "command-execution",
        r"subprocess\.(?:run|Popen|call|check_output|check_call)|"
        r"os\.system\s*\(|Process\.Start\s*\(|(?<![\w.])Shell\s*\(",
        "Starts a process through a standard API or the VB Shell function.",
    ),
    Rule(
        "CMD-004",
        "Dynamic Python execution",
        "high",
        "command-execution",
        r"(?<![\w.])exec\s*\(|(?<![\w.])eval\s*\(",
        "Calls Python exec/eval, often used to run generated or decoded code.",
    ),
    Rule(
        "CMD-005",
        "Command header",
        "medium",
        "command-execution",
        r"X-Cmd\b|X-C\b",
        "Carries an OS command in a custom request header.",
    ),
    Rule(
        "CMD-006",
        "PowerShell expression execution",
        "high",
        "command-execution",
        r"Invoke-Expression\b|\bIEX\b",
        "Evaluates a string as PowerShell code.",
    ),
    Rule(
        "REM-001",
        "Interactive or reverse shell",
        "high",
        "remote-access",
        r"revshell|reverse[_ ]shell|bind[_ ]shell|TcpClient\s*\(|"
        r"srv\.accept\s*\(|\.listen\s*\(",
        "Contains a listener or a reverse/bind-shell payload.",
    ),
    Rule(
        "REM-002",
        "Socket listener",
        "high",
        "remote-access",
        r"socket\.socket\s*\(|\.listen\s*\(|\.accept\s*\(",
        "Opens a listening socket or accepts an inbound connection.",
    ),
    Rule(
        "MULTI-001",
        "Target-list or pipeline scan",
        "medium",
        "multi-target",
        r"--pipeline\b|pipeline_scan|targets\.(?:txt|csv)|bulk scanner|"
        r"ThreadPoolExecutor|concurrent\.futures|for\s+\w+\s+in\s+urls|"
        r"\bshodan\b|\bfofa\b|\bmasscan\b|\bnmap\b",
        "Reads a target list or scans more than one host.",
    ),
    Rule(
        "PERS-001",
        "Persistence mechanism",
        "high",
        "persistence",
        r"\bschtasks(?:\.exe)?\b|\bNew-Service\b|\bsc(?:\.exe)?\s+create\b|"
        r"\breg(?:\.exe)?\s+add\b[^\n]*\\Run\b|\bcrontab\b|\bsystemd\b|"
        r"\bStartup\b",
        "Creates a scheduled task, service, registry Run key, or startup item.",
    ),
    Rule(
        "CRED-001",
        "Credential or secret access",
        "high",
        "credential-access",
        r"mimikatz|sekurlsa|\blsass\b|NTDS\.dit|\bSAM\\|"
        r"CredentialManager|vaultcmd|cmdkey",
        "References credential stores, LSASS, or known credential tooling.",
    ),
    Rule(
        "EVAS-001",
        "Defense evasion",
        "high",
        "defense-evasion",
        r"Set-MpPreference\s+-Disable|Add-MpPreference\s+-Exclusion|"
        r"wevtutil\s+cl|Clear-EventLog|netsh\s+advfirewall[^\n]*\boff\b|"
        r"DisableRealtimeMonitoring|\bAMSI\b",
        "Disables logging, antivirus, or the firewall.",
    ),
    Rule(
        "EXFIL-001",
        "Outbound data posting",
        "high",
        "exfiltration",
        r"requests\.post\s*\(|urllib\.request\.urlopen\s*\([^)\n]*data\s*=|"
        r"Invoke-RestMethod[^\n]*-Method\s+Post|WebClient[^\n]*Upload|"
        r"http\.client[^\n]*POST",
        "Posts data to a remote endpoint.",
    ),
    Rule(
        "EXFIL-002",
        "Public callback service",
        "critical",
        "exfiltration",
        r"webhook\.site|discord(?:app)?\.com/api/webhooks|api\.telegram\.org|"
        r"pastebin\.com|transfer\.sh|0x0\.st|ngrok\.io|interact\.sh|"
        r"dnslog\.cn|burpcollaborator|canarytokens",
        "Names a service commonly used for callbacks or data collection.",
    ),
    Rule(
        "DL-001",
        "Download and execute",
        "critical",
        "download-exec",
        r"DownloadString|DownloadFile|certutil(?:\.exe)?\s+-urlcache|"
        r"bitsadmin(?:\.exe)?\s+/transfer|"
        r"curl[^\n|]*\|\s*(?:ba)?sh|wget[^\n|]*\|\s*(?:ba)?sh",
        "Downloads a remote payload or pipes it into a shell.",
    ),
    Rule(
        "IMPACT-001",
        "Destructive command",
        "critical",
        "impact",
        r"vssadmin(?:\.exe)?\s+delete\s+shadows|wbadmin(?:\.exe)?\s+delete|"
        r"\bbcdedit\b|cipher(?:\.exe)?\s+/w|"
        r"\brm\s+-rf\s+/(?:\s|$)|\bRemove-Item\b[^\n]*-Recurse[^\n]*[A-Za-z]:\\|"
        r"\bformat\s+[A-Za-z]:|\bdiskpart\b",
        "Deletes shadow copies, boot configuration, or other system data.",
    ),
    Rule(
        "OBF-001",
        "Encoded command or blob",
        "medium",
        "obfuscation",
        r"-EncodedCommand\b|-enc\s+[A-Za-z0-9+/=]{20,}|FromBase64String|"
        r"base64\.b64decode",
        "Decodes or carries an encoded command.",
    ),
    Rule(
        "OBF-002",
        "Long base64 literal",
        "medium",
        "obfuscation",
        r"[\"'][A-Za-z0-9+/]{200,}={0,2}[\"']",
        "Contains a long base64-looking string.",
    ),
    Rule(
        "GUARD-001",
        "Authorization confirmation",
        "info",
        "guardrail",
        r"--confirm-authorized|--confirm-command-execution|"
        r"authorized testing|authorized security testing",
        "Requires the operator to confirm authorization before running.",
    ),
    Rule(
        "GUARD-002",
        "Offline inspection mode",
        "info",
        "guardrail",
        r"--dry-run\b|--request-base64\b|dry_run\b",
        "Can print the request without sending it.",
    ),
    Rule(
        "GUARD-003",
        "Single-target wording",
        "info",
        "guardrail",
        r"one explicit target|single-target|single target|exactly one target|"
        r"only one target",
        "Documents a single-target limit.",
    ),
)


def validate_rules() -> None:
    seen: set[str] = set()
    for rule in RULES:
        if rule.id in seen:
            raise ValueError(f"duplicate rule id: {rule.id}")
        seen.add(rule.id)
        if rule.severity not in SEVERITY_ORDER:
            raise ValueError(f"{rule.id}: unknown severity {rule.severity}")
        compile_pattern(rule.pattern)
        for requirement in rule.requires:
            compile_pattern(requirement)


validate_rules()
