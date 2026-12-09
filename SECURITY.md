# Security Policy

## Supported Versions

Only the latest commit on the `main` branch (`prompt-secret-guard.py`, running on Python 3.7+) receives security fixes.

| Version / Branch | Supported |
|---|---|
| `main` (latest) | Yes |
| Older commits / forks | No |

## Reporting a Vulnerability

Do not open a public GitHub issue for suspected security vulnerabilities.

Use GitHub Private Vulnerability Reporting under this repository's **Security** tab (**Security -> Advisories -> Report a vulnerability**). If Private Vulnerability Reporting is unavailable, open a minimal issue asking for a private contact channel without disclosing exploit details.

Include the following in your report:

1. Affected mode (`--mode claude`, `--mode codex`, `--mode agy`, or `--mode redact`) and rule ID (if applicable).
2. Minimal reproduction steps using **synthetic or dummy data only**.
3. Expected behavior versus observed behavior (for example, fail-open exit code, unredacted span, or raw secret output).

**Never submit real API keys, tokens, Singapore NRIC/FIN numbers, payment card numbers, or production credentials** in any report or pull request.

## In-Scope Security Issues

- Bypass defects in documented rules (provider key prefixes, JWTs, PEM private key blocks, DB connection URIs, keyword-gated entropy assignments, ICA Mod-11 NRIC/FIN checks, Luhn + IIN card checks, single-layer URL/Base64/base64url decoding, or Unicode invisible-character/NFKC normalization).
- Fail-open regressions on malformed JSON, invalid UTF-8, oversized `stdin` (`> 2 MiB`), or internal exceptions in hook modes (`claude`, `codex`, `agy`) or `--mode redact`.
- Raw secret or PII echoing in `stderr`, `stdout` error JSON, or diagnostic messages.
- Regular-expression backtracking (ReDoS) or unbounded memory/CPU consumption within the `2 MiB` input cap.

## Out of Scope (Documented Residual-Risk Boundaries)

Per [README.md](README.md#residual-risk-boundaries), the following limitations are outside the design boundary of a deterministic pre-prompt CLI guard:

- Unstructured prose PII (names, addresses, free-text financial notes) or content inside images and screenshots.
- Multi-layer encodings, cross-turn split tokens, or raw 40-char/64-char hex strings masked to prevent Git SHA/SHA-256 false positives.
- Indirect prompt injection or sensitive file reads occurring mid-turn via agent file-read tools, shell commands, RAG stores, web fetches, or MCP tool responses (pair with workspace path-deny rules and OS sandboxes).
- Intentional local bypasses by a user with shell access (for example, disabling hooks in harness settings) or enterprise DLP compliance guarantees.
