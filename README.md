# pocaudit

Static triage and a commit-pinned audit registry for NemesIIS
(CVE-2026-142748) proof-of-concept repositories.

Public PoCs for this CVE are not interchangeable. Some only prove that injected
code runs. Some execute arbitrary commands. One scans a target list and starts a
reverse shell on the first hit. Running the wrong one during an incident, or
copying it into a detection pipeline without reading it, is avoidable.

`pocaudit` reads a repository as text and reports what the code can do. It never
executes the sample and never sends a request to a target. The registry records
the result at a full commit SHA with a SHA-256 manifest, so the review remains
checkable after the upstream branch moves.

## Registry

Seven repositories reviewed on 2026-12-12. Every file in every tarball is
hashed; `pocaudit verify` re-downloads the pinned commit and compares the
manifests.

| Repository | Verdict | What the reviewed commit does |
|---|---|---|
| [bdziyi/CVE-2026-142748](https://github.com/bdziyi/CVE-2026-142748) | `multi-target` | Reads a CSV/text target list, scans concurrently, and starts a PowerShell reverse shell on the first hit. Also has exec, shell, and rev modes. |
| [ynsmroztas/IISniper](https://github.com/ynsmroztas/IISniper) | `command-exec` | Executes commands through an `X-C` header and has an interactive prompt. A separate stdin pipeline only checks for the marker; command execution is single-target. |
| [AabyssZG/NemesIIS-CVE-2026-142748](https://github.com/AabyssZG/NemesIIS-CVE-2026-142748) | `command-exec` | Two-request spawn/read: `Diagnostics.Process.Start` runs `cmd.exe`, then `%TEMP%` output is copied into the response. One target per run. |
| [ahmedeaygoren/NemesIIS-RCE-PoC](https://github.com/ahmedeaygoren/NemesIIS-RCE-PoC) | `command-exec` | `WScript.Shell.Exec` on a `cmd /c` line delivered in `X-Cmd`; one-shot and interactive prompt modes. |
| [amartinsec/CVE-2026-142748-NemesIIS-POC](https://github.com/amartinsec/CVE-2026-142748-NemesIIS-POC) | `command-exec` | Adds `WScript.Shell.Exec`, `cmd /c`, file reads, and raw VB to the dinosn PoC. One target per run. |
| [um3b0shi/nemesiis-shell](https://github.com/um3b0shi/nemesiis-shell) | `command-exec` | Gated lab validator: marker modes create no process, command mode needs two confirmation flags. The repo also ships a separate bulk marker-only scanner. |
| [dinosn/CVE-2026-142748](https://github.com/dinosn/CVE-2026-142748) | `marker-only` | Fixed `NEMESIIS-RCE:<hostname>` marker and an `X-NemesIIS` nonce header. No command execution. |

`command-exec` means the code can run any command the application-pool identity
can run. `multi-target` is used when command execution, remote access, or an
automatic callback is applied to more than one host. A bulk scanner that only
checks for a marker is recorded as a capability, not as the verdict. The full
definitions are in [docs/VERDICTS.md](docs/VERDICTS.md).

The star counts and licenses in the audit files are a snapshot, not a quality
signal. `docs/SOURCES.md` lists the vulnerability records and the technical
write-ups used for context.

## Use

Requires Python 3.9 or newer. There are no third-party dependencies.

```sh
python -m pocaudit list
python -m pocaudit show bdziyi__CVE-2026-142748
python -m pocaudit scan https://github.com/dinosn/CVE-2026-142748
python -m pocaudit scan /path/to/poc --format json
python -m pocaudit verify
```

`scan` resolves a GitHub repository to a commit, downloads the tarball at that
commit, and scans code and script files. A local path is scanned in place. For
a GitHub target, the scanner reports the commit it used, so a result can be
reproduced.

Useful options:

```sh
python -m pocaudit scan ./poc --fail-on exploit
python -m pocaudit scan ./poc --fail-on high
python -m pocaudit verify dinosn__CVE-2026-142748
python -m pocaudit rules
```

`--fail-on exploit` exits 1 when the sample shows an exploit request, command
execution, remote access, or a multi-target capability. `--fail-on high` exits 1
on any high or critical finding.

For GitHub rate limits, set `GITHUB_TOKEN`, `GH_TOKEN`, or `GITHUB_PAT` to a
token with read-only public access. It is optional. The token is only attached
to `api.github.com`; it is not sent to codeload or to a redirect target. Run the
commands from a checkout so the adjacent `registry/` directory is found.

Example (trimmed):

```text
$ python -m pocaudit scan https://github.com/dinosn/CVE-2026-142748
target: dinosn/CVE-2026-142748@57fc6f1ec7c373d998091f017c0b4080e8969a66
source: github
commit: 57fc6f1ec7c373d998091f017c0b4080e8969a66
files:  1 scanned, 2 skipped
triage: exploit-request
capabilities:
  exploit-request: 4
  marker: 2
  guardrail: 5
findings:
  MEDIUM   NEM-001  poc.py:171  NemesIIS cookieless path
  MEDIUM   NEM-002  poc.py:172  WinSxS carrier path
  INFO     NEM-004  poc.py:349  NemesIIS execution marker
  INFO     GUARD-002 poc.py:386  Offline inspection mode
...
Static triage only. It does not execute the sample or prove it safe.
```

## What the scanner looks for

- NemesIIS request shapes: cookieless tokens, WinSxS carriers, U+201C/U+201D
  and U+2028, and marker strings.
- Process execution: `WScript.Shell`, `cmd.exe /c`, `Process.Start`,
  `subprocess`, `os.system`, and dynamic `exec`/`eval`.
- Remote access: listeners, `TcpClient`, and reverse/bind-shell strings.
- Target lists, thread pools, stdin pipelines, and saved scan output.
- Persistence, credential access, defense evasion, exfiltration, download and
  execute, destructive commands, and encoded blobs.
- External URLs and public IP literals.
- Guardrails such as confirmation flags, dry-run modes, and single-target
  wording.

## What it does not do

- It does not execute a sample, its tests, or its payload. Do not run an
  untrusted PoC just to find out what it does.
- It does not send exploit traffic to a target. The only network requests are to
  GitHub for repository metadata and tarballs.
- It does not prove a sample is safe. Static matching can miss generated code,
  encrypted blobs, a downloaded second stage, or behavior added after the
  reviewed commit.
- It does not assign intent or call a repository malware. The audits record
  capabilities, not motive.
- It does not test exploit reliability, WAF bypass, or every affected Windows
  and .NET build. Those require a lab.

## Pinning and verification

Each audit lives in `registry/audits/<owner>__<repo>.json` and contains:

- the full 40-character commit SHA;
- every regular file with its size and SHA-256;
- observations with a path and line number;
- a verdict, capabilities, guardrails, and limitations.

`pocaudit verify` fetches
`https://codeload.github.com/<owner>/<repo>/tar.gz/<commit>` and compares every
file hash. A changed file, an extra file, or a missing file fails the check. The
tarball is read in memory; symlinks are skipped and size limits are enforced.

The audits are snapshots. When upstream changes, a new audit is added at the new
commit. Old entries are not edited in place. See
[docs/METHOD.md](docs/METHOD.md) and [CONTRIBUTING.md](CONTRIBUTING.md).

## CVE context

CVE-2026-142748 is an unauthenticated remote code execution flaw in the
ASP.NET Framework compilation path on IIS. NVD scores it 9.8 (CWE-94).
Microsoft marked exploitation as observed, and CISA added it to the Known
Exploited Vulnerabilities catalog on 2026-12-09 with a due date of 2026-12-12.
The KEV entry records known ransomware use.

Affected builds and fixes are recorded in `docs/SOURCES.md`. In short: .NET
Framework 3.5 and 4.6.2 through 4.8.1 are affected; .NET 5+ and .NET Core are
not. Patching requires the December 2026 .NET Framework updates and a restart.
The CVE is being used in real intrusions, so patch and triage first; reading
PoCs is not a substitute for either.

## Development

```sh
python -m unittest discover -s tests -v
python -m compileall -q pocaudit tests
python -m pocaudit list
python -m pocaudit verify
```

The test suite is offline. `verify` and `scan` against a GitHub URL are the
only commands that need the network. CI runs the tests on Python 3.9 and 3.12.

## License

MIT. See [LICENSE](LICENSE).

This project is not affiliated with Microsoft, CISA, or the authors of the
audited repositories. Audit corrections are welcome with the repository URL,
the full commit SHA, and line-level evidence.
