# Contributing

Audits are the main product here. A useful audit answers one question: at this
commit, what can the code do?

## Add an audit

1. Pick a public repository that contains NemesIIS PoC or validation code.
2. Record the full 40-character commit SHA, not a branch name.
3. Download the tarball at that commit and hash every regular file (SHA-256 and
   size). Do not execute the code.
4. Read the entry points, the request builder, the injected payload, and every
   place that opens a socket, starts a process, writes a file, or decodes data.
5. Record observations with a file path and line. Keep the wording factual.
6. Choose a verdict from `docs/VERDICTS.md`. Use the highest-impact capability
   present, not the default mode.
7. Run:

   ```sh
   python -m unittest discover -s tests -v
   python -m pocaudit verify <audit-id>
   ```

8. Add the audit to `registry/index.json` and open a pull request.

Do not describe a sample as "safe". State what it does and what you did not
test. If you did not run it, say so.

## Audit checklist

- Does it send an exploit request, or only detect exposure?
- Does it run a fixed marker, a fixed command, or caller-supplied commands?
- Does it include an interactive shell, a reverse shell, or a listener?
- Can it read a target list or scan more than one host?
- Does it write files, decode blobs, download a second stage, or contact a
  third party?
- Does it verify a nonce or marker, or accept an HTTP status?
- Which guardrails exist: explicit target, confirmation flag, dry-run,
  component cap, redirect policy, TLS verification?
- Is the license present?

## Style

- Standard library only for scanner code. The tool must run on a stock Python
  3.9+ install.
- Tests use `unittest`.
- Keep audit JSON sorted and stable so diffs are readable.
- No exploit payloads, credentials, or live target data in issues, tests, or
  audit files.

## Disclosure

If you find a sample that appears to include a callback, downloader, credential
access, or destructive action, do not run it. Record hashes and static evidence,
and report it to the platform hosting the repository if appropriate.
