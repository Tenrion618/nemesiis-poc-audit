# Audit method

Each registry entry is tied to one commit. The point is to make the review
reproducible after the upstream repository changes or disappears.

## Steps

1. Resolve the default branch to a full commit SHA.
2. Download `https://codeload.github.com/<owner>/<repo>/tar.gz/<sha>`.
3. Hash every regular file with SHA-256 and record its size. Symlinks are not
   followed.
4. Read the code. Do not run it. Do not open a connection to a target.
5. Trace the request builder, the injected payload, the response parser, and
   every process, socket, file, and decode operation.
6. Record observations with `path:line`. Keep the note close to the code.
7. Assign a verdict from `docs/VERDICTS.md`.
8. Re-download the tarball with `python -m pocaudit verify <id>` and compare
   every file hash.

## What the scanner adds

The scanner is a first pass, not the audit. It looks for:

- NemesIIS request shapes: `/(X(...))/`, WinSxS carriers, U+201C/U+201D and
  U+2028, and marker strings;
- process execution: `WScript.Shell`, `cmd.exe /c`, `Process.Start`,
  `subprocess`, `os.system`, dynamic `exec`/`eval`;
- remote access: listeners, `TcpClient`, and reverse/bind-shell strings;
- target-list and pipeline scanning;
- persistence, credential access, defense evasion, exfiltration, download and
  execute, destructive commands, and encoded blobs;
- external URLs and public IP literals;
- guardrails such as confirmation flags and dry-run modes.

The output is a list of findings and a triage label. It is deliberately
conservative about what it calls "safe": there is no such label.

## Limits

- Static review cannot prove that a branch, generated file, or downloaded
  second stage is harmless.
- The tar reader skips symlinks and enforces file-count, per-file, and total
  size caps. It does not extract to disk.
- A repository can change after the audit. The commit and hashes are the
  record; `verify` tells you whether the bytes still match.
- A marker-only sample still exercises the vulnerability. Use a disposable lab,
  not production.
- The audits do not test exploit reliability, WAF bypass, or every affected
  Windows version.

## Re-auditing

When upstream moves, do not edit the old entry in place. Add a new audit at the
new commit and keep the old one. The registry is a set of snapshots, not a
floating score.
