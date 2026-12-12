"""Synthetic command-execution sample for scanner tests."""

HEADER = "X-Cmd"
MARKER = "NEMESIIS-RCE:"


def command_line(command: str) -> str:
    return f"cmd.exe /c ({command}) > %TEMP%\\o 2> %TEMP%\\e"


def payload() -> str:
    return "CreateObject(\"WScript.Shell\").Exec(Request.Headers(\"X-Cmd\"))"


def path() -> str:
    return "/(X(A))/:%E2%80%9D,1)%E2%80%A8/Windows/WinSxS/x86_netfx4/default.aspx"
