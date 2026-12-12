# Security policy

This repository contains static analysis code and audit records. It does not
ship exploit code and the scanner does not execute the files it reads.

## Reporting a problem

Use GitHub's private vulnerability reporting for bugs in the scanner, the
registry verifier, or an audit record. If that is unavailable, open an issue
that describes the problem without including a live exploit sample.

For a disputed audit, include the repository URL, the full commit SHA, the file
path and line, and what the code does. A commit that no longer matches the
recorded hashes is a new sample, not a correction to the old audit.

## Scope

In scope:

- false negatives or false positives caused by the scanner's parsing;
- path traversal or resource exhaustion in tarball handling;
- registry hash verification errors;
- factual errors in an audit at its pinned commit.

Out of scope:

- requests to add command execution, scanning, or exploit payloads;
- reports that a public PoC works against an unpatched host;
- "the scanner did not detect my obfuscated sample" without a concrete rule
  proposal. Static matching is evadable by design; the limit is documented.
