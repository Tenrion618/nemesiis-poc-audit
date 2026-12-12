# Verdicts

A verdict describes the highest-impact capability I found in the reviewed
commit. It is not a safety rating, a quality score, or a claim about every mode
of the program.

| Verdict | Meaning |
|---|---|
| `detect-only` | Sends no exploit request. It may make benign HTTP requests or inspect the host. |
| `marker-only` | Sends an exploit request, but the injected code only returns a fixed marker or nonce. It does not run caller-supplied commands. |
| `command-exec` | Runs caller-supplied OS commands against one explicit target. |
| `remote-access` | Opens a listener or starts a reverse/bind shell that gives a channel outside the HTTP request. |
| `multi-target` | Applies command execution, remote access, or an automatic callback to more than one host. |
| `unverified` | Not reviewed at a pinned commit. Appears only in scanner output, not in the registry. |

## How to read them

`marker-only` still triggers the vulnerability. It compiles and runs injected
code in the IIS worker process, creates a file under `Temporary ASP.NET Files`,
and leaves log and EDR telemetry. "Only a marker" means the payload does not
execute a command chosen by the caller.

`command-exec` means the program can run any command the target's application
pool identity can run. That includes reading files, changing configuration,
and using built-in Windows tools. The impact depends on the identity and the
host, not on the tool's intent. A prompt that sends one request per command is
a command-exec capability, not a separate access channel, and is recorded in
the capabilities list.

`multi-target` is used when the highest-impact action is applied to more than
one host. A scan that starts a reverse shell against the first hit is
multi-target. A separate bulk scanner that only checks for a marker stays
`marker-only`, and a bulk marker scan shipped next to a single-target command
executor stays `command-exec`; the scan is recorded in the capabilities list.
The verdict follows the highest-impact action, not the widest reach.

## What is not recorded

- Whether a sample works against every Windows or .NET build. That requires a
  lab and is outside a static audit.
- Whether a sample is stolen, copied, or derivative unless its own README or
  code says so.
- The author's intent. Record behavior, not motive.
- A guarantee that a scanned sample is harmless. Static matching can miss
  generated code, encrypted blobs, or behavior added after the reviewed commit.
