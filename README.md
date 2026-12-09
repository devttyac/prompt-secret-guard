<div align="center">

<picture>
  <source media="(prefers-color-scheme: dark)" srcset="assets/hero-dark.svg">
  <source media="(prefers-color-scheme: light)" srcset="assets/hero-light.svg">
  <img alt="prompt-secret-guard banner illustrating Layer 1 pre-prompt hook gate for Claude, Codex, and Antigravity and Layer 2 macOS Shortcuts Sanitized Paste (--mode redact) powered by 13 stdlib detection rules" src="assets/hero-light.svg" width="800">
</picture>

# prompt-secret-guard

**A zero-dependency Python guard that blocks API keys, private keys, NRICs, and credit cards before they reach AI coding assistants.** Built for engineers using Claude Code, Codex, and Antigravity. It pairs automated pre-prompt hooks with an on-demand macOS clipboard redactor so normal banking and password-manager pastes stay untouched.

[![License: MIT](https://img.shields.io/badge/license-MIT-blue.svg)](LICENSE)
[![Python 3.7+](https://img.shields.io/badge/python-3.7%2B-3776ab.svg)](#quick-start)
[![Zero Dependencies](https://img.shields.io/badge/dependencies-stdlib%20only-brightgreen.svg)](#architecture)

[Demo](#above-the-fold-demo) · [Quick Start](#quick-start) · [Architecture](#architecture) · [Residual Risk](#residual-risk-boundaries) · [Security](SECURITY.md) · [Contributing](#contributing)

</div>

---

## Above-the-Fold Demo

![Terminal demo showing prompt-secret-guard redacting synthetic secrets, blocking Claude and Antigravity hook payloads, and passing the unit test suite](assets/demo.gif)

Reproduce locally with [Charmbracelet VHS](https://github.com/charmbracelet/vhs): `vhs assets/demo.tape`.

---

## Quick Start

Install the standalone script, wire your AI assistant hook or macOS Shortcut, and verify locally:

```bash
# 1. Install the standalone executable to ~/.local/bin
mkdir -p "$HOME/.local/bin" && install -m 755 prompt-secret-guard.py "$HOME/.local/bin/prompt-secret-guard.py"

# 2. Test on-demand redaction against synthetic values
printf 'NRIC S1234567D | Card 4111-1111-1111-1111\n' | "$HOME/.local/bin/prompt-secret-guard.py" --mode redact

# 3. Run the unit and CLI-contract suite
python3 -m unittest test_prompt_secret_guard.py
```

Expected output:

```text
NRIC [REDACTED:SG_NRIC_FIN] | Card [REDACTED:CREDIT_CARD]
..............
----------------------------------------------------------------------
Ran 14 tests

OK
```

Copy the matching hook configuration from [examples/claude-settings.json](examples/claude-settings.json), [examples/codex-hooks.json](examples/codex-hooks.json), or [examples/antigravity-hooks.json](examples/antigravity-hooks.json) into your harness settings to activate Layer 1 protection.

---

## Why prompt-secret-guard?

Developers frequently paste terminal logs, `.env` snippets, and stack traces into AI coding tools. Always-on clipboard scrubbers break legitimate OAuth logins, banking sessions, and password-manager `Cmd+C`/`Cmd+V` workflows. `prompt-secret-guard` isolates secret inspection to AI prompt submissions and an explicit redaction hotkey while reading zero environment variables and requiring zero external packages.

---

## Key Features

| Feature | What It Does | Why It Matters |
|---|---|---|
| **Layer 1 Prompt Hooks** | Blocks matching prompts in Claude Code, Codex CLI/Desktop, and Antigravity CLI/Desktop | Stops accidental credential transmission before inference |
| **Layer 2 Sanitized Paste** | Redacts clipboard text in place on demand via `--mode redact` | Preserves normal banking and password-manager `Cmd+C`/`Cmd+V` flows |
| **13 Structured Rules** | Detects cloud keys, JWTs, PEM blocks, DB URIs, entropy assignments, SG NRIC/FINs, and cards | Validates checksums (Mod-11, Luhn + IIN) to cut noise |
| **False-Positive Masking** | Masks official AWS/Stripe test fixtures, UUIDs, Git SHAs, and SRI hashes at exact offsets | Avoids blocking documentation examples and dependency lockfiles |
| **Single-Layer Decode & Normalization** | Strips invisible Unicode format chars + NFKC, decodes URL-encoded strings and Base64/base64url blobs (`>= 24` chars) | Catches lightly obfuscated credentials and invisible-character smuggling |
| **Zero Secret Echo** | Emits only rule IDs on `stderr` or JSON responses | Prevents diagnostic logs from leaking matched credentials |

---

## Architecture

```mermaid
graph LR
  accDescr: Two-layer architecture showing Layer 1 pre-prompt hooks for Claude, Codex, and Antigravity plus Layer 2 macOS Shortcuts clipboard redaction feeding the shared 13-rule Python detection engine.
  Prompt["AI Prompt Input"] --> Hook["Layer 1: Hook Gate"]
  Clipboard["macOS Clipboard"] --> Shortcut["Layer 2: Sanitized Paste"]
  Hook --> Engine["13-Rule Python Engine"]
  Shortcut --> Engine
  Engine -->|"claude / codex hit"| Exit2["Exit 2, Rule IDs"]
  Engine -->|"agy hit"| Proto["Exit 0, Terminate JSON"]
  Engine -->|"--mode redact"| Redact["Stdout Redacted Text"]
  Engine -->|"no match"| Pass["Pass Unchanged"]
```

*Two-layer secret protection: automated pre-prompt hook gates (`--mode claude`, `--mode codex`, `--mode agy`) and on-demand macOS Shortcuts clipboard redaction (`--mode redact`) share the same 13-rule stdlib detection engine.*

### Layer 1: Pre-Prompt Blocking Hooks

`prompt-secret-guard.py` executes with `#!/usr/bin/env -S python3 -I -B` (isolated mode, no `.pyc` writes) and reads no environment variables:

1. **Claude Code (`--mode claude`, default) and Codex (`--mode codex`):** Read `{"prompt": "..."}` from `stdin` (capped at `2 MiB`). Return exit code `0` when clean or empty, or exit code `2` with rule/error IDs on `stderr` on secret matches, malformed JSON/types (`[MALFORMED_PAYLOAD]`), internal errors, or oversized inputs (`[INPUT_TOO_LARGE]`).
2. **Antigravity (`--mode agy`):** Read `{"invocationNum": 0, "lastUserInput": "..."}` from `stdin` (capped at `2 MiB`). Debounce follow-up turns when `invocationNum` is a non-boolean integer `> 0` (after validating `lastUserInput` type). Always exit `0` and write `{}` when clean, or protojson `terminationBehavior: "terminate"` on a secret match, malformed/non-UTF-8 payload, or oversized input, because Antigravity treats non-zero `PreInvocation` exits as fail-open.

### Layer 2: On-Demand macOS Shortcuts `Sanitized Paste`

For terminal sessions or web chat boxes without hook support, trigger `--mode redact` through an explicit macOS Shortcut hotkey (`^⌥⌘V` in the example setup). Because redaction runs only on that dedicated shortcut, standard `Cmd+C`/`Cmd+V` clipboard operations for banking portals and password managers remain untouched.

1. Follow Apple's [Create a custom shortcut on Mac](https://support.apple.com/guide/shortcuts-mac/create-a-custom-shortcut-apdc0bf51608/mac) guide to add **Get clipboard**, **Run Shell Script** (`"$HOME/.local/bin/prompt-secret-guard.py" --mode redact` with clipboard input), **Copy to clipboard**, and **Show notification**.
2. Follow Apple's [Run a shortcut while working on your Mac](https://support.apple.com/guide/shortcuts-mac/run-a-shortcut-while-working-on-your-mac-apdff484ba33/mac) guide to enable **Services Menu** / **Quick Action** and assign a keyboard shortcut.

> Note: The screenshots below show an earlier local hook path (`"$HOME/<vault>/.claude/hooks/prompt-secret-guard.py"`). Use `"$HOME/.local/bin/prompt-secret-guard.py"` when following the Quick Start install command.

<details>
<summary>macOS Shortcut setup screenshots (Sanitized Paste workflow &amp; details)</summary>

| Actions Workflow | Shortcut Details &amp; Hotkey |
|---|---|
| ![macOS Shortcuts Sanitized Paste workflow showing Get clipboard, Run Shell Script with prompt-secret-guard.py --mode redact, Copy Shell Script Result to clipboard, and Show notification](assets/macos-shortcut-sanitized-paste-actions.jpg) | ![macOS Shortcuts Details inspector for Sanitized Paste showing Quick Action, Services Menu, Control-Option-Command-V shortcut, and Clipboard, Notification, and Shell permissions](assets/macos-shortcut-sanitized-paste-details.jpg) |
| *Actions flow: reads clipboard stdin, pipes through `--mode redact`, and writes sanitized text back to the clipboard.* | *Inspector settings: bound to `^⌥⌘V` as a Quick Action with Clipboard, Notification, and Shell access enabled.* |

</details>

<details>
<summary>CLI modes, hook payloads, and example config snippets</summary>

| Mode | Input (`stdin`, `<= 2 MiB`) | Clean Result | Match / Error Result | Example Config |
|---|---|---|---|---|
| `--mode claude` (default) | `{"prompt": "..."}` | Exit `0`, empty output | Exit `2`, rule/error IDs on `stderr` | [claude-settings.json](examples/claude-settings.json) |
| `--mode codex` | `{"prompt": "..."}` | Exit `0`, empty output | Exit `2`, rule/error IDs on `stderr` | [codex-hooks.json](examples/codex-hooks.json) |
| `--mode agy` | `{"invocationNum": 0, "lastUserInput": "..."}` | Exit `0`, `{}` on `stdout` | Exit `0`, `terminationBehavior: "terminate"` JSON | [antigravity-hooks.json](examples/antigravity-hooks.json) |
| `--mode redact` | Raw UTF-8 text | Exit `0`, unchanged `stdout` | Exit `0`, `[REDACTED:<RULE_ID>]` replacements (`exit 2` if `> 2 MiB`) | macOS Shortcut |

</details>

<details>
<summary>All 13 detection rules, validators, and false-positive allowlists</summary>

| Rule ID | Target Pattern / Validation |
|---|---|
| `AWS_ACCESS_KEY` | `AKIA` / `ASIA` + 16 alphanumeric uppercase chars |
| `GITHUB_TOKEN` | `ghp_`/`gho_`/`ghu_`/`ghs_`/`ghr_` (`>= 36` chars) or `github_pat_` (`>= 22` chars) |
| `ANTHROPIC_API_KEY` | `sk-ant-` (optional `api\d{2}-`) + `>= 20` token chars |
| `OPENAI_API_KEY` | `sk-` (excluding `sk-ant-`, optional `proj-`/`svcacct-`) + `>= 32` token chars |
| `STRIPE_LIVE_KEY` | `sk_live_` / `rk_live_` + `>= 16` chars (`sk_test_`/`pk_test_` masked) |
| `GOOGLE_API_KEY` | `AIza` + 35 URL-safe chars |
| `SLACK_TOKEN` | `xox[baprs]-` + `>= 10` chars |
| `JWT_TOKEN` | Three `eyJ...` Base64URL segments (`>= 10` chars each) |
| `PRIVATE_KEY_BLOCK` | Linear-time `_scan_pem_blocks` for closed PEM keys or unclosed headers (including `Proc-Type:`/`DEK-Info:`) with `>= 20` base64 chars |
| `DB_CONNECTION_URI` | `postgres`/`mysql`/`mariadb`/`mongodb`/`redis`/`amqp` URIs with non-placeholder passwords |
| `GENERIC_SECRET_ASSIGNMENT` | Secret keyword assignment or `Bearer` token (`>= 16` chars) with Shannon entropy `>= 3.5` |
| `SG_NRIC_FIN` | `S`/`T`/`F`/`G`/`M` + 7 digits + ICA Mod-11 check letter |
| `CREDIT_CARD` | 13–19 digits passing IIN prefix range (Visa, Mastercard, Amex, JCB, Discover/UnionPay) and Luhn check |

Allowlisted fixtures and non-secrets masked before scanning: `AKIAIOSFODNN7EXAMPLE`, `wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY`, `sk_test_`/`pk_test_`, `EXAMPLE_KEY`, `YOUR_API_KEY`, `REPLACE_ME`, UUIDs, 40-char and 64-char hex hashes (including hex values assigned to generic keywords), and SRI `sha256`/`sha384`/`sha512` hashes. Hook modes require strict UTF-8 JSON and fail closed on invalid UTF-8 (`[MALFORMED_PAYLOAD]`).

</details>

---

## Residual-Risk Boundaries

`prompt-secret-guard` reduces accidental prompt leakage; it does not eliminate all data-exposure paths:

- **Structured patterns only:** Detection relies on deterministic rules, checksums, entropy thresholds, and single-layer URL/Base64 decoding. It has `0%` recall on unstructured prose PII, names, addresses, screenshots or images, and multi-layer encoding.
- **Prompt and clipboard boundary only:** Layer 1 inspects prompt text typed or pasted by the user. It does not inspect files read by agent tools, shell commands executed mid-turn, or indirect prompt-injection payloads arriving via RAG stores, web fetches, and MCP tool responses; pair it with workspace path-deny rules and OS sandboxing.
- **Developer safety net, not enterprise DLP:** This script provides a lightweight local guardrail for individual workflows and does not replace regulated enterprise DLP, SIEM auditing, or secret rotation controls.

For vulnerability reporting and scope boundaries, read [SECURITY.md](SECURITY.md).

---

## Verification

Run the standard-library suite covering all 13 rules, Mod-11 NRIC series, Luhn/IIN checks, allowlists, Unicode normalization, Base64/base64url/URL redaction edge cases, fail-closed payload checks, size caps, and CLI contracts:

```bash
python3 -m unittest test_prompt_secret_guard.py
```

---

## FAQ

<details>
<summary>Why does --mode agy exit with status 0 even when blocking a prompt?</summary>

Antigravity treats non-zero `PreInvocation` hook exit codes as fail-open and lets the prompt proceed. `--mode agy` always exits `0` and emits JSON containing `"terminationBehavior": "terminate"` on secret matches or malformed payloads so blocking remains fail-closed.

</details>

<details>
<summary>Why does the script leave official AWS or Stripe test tokens untouched?</summary>

Before scanning, `_mask_patterns` replaces official documentation fixtures (`AKIAIOSFODNN7EXAMPLE`, `sk_test_`/`pk_test_`), UUIDs, Git commit SHAs, and SRI integrity hashes with equal-length spaces. Character offsets remain exact for `--mode redact` while avoiding false blocks.

</details>

---

## Contributing

1. Fork the repository and create a feature branch (`git checkout -b feat/your-change`).
2. Run the verification suite (`python3 -m unittest test_prompt_secret_guard.py`) with all tests passing.
3. Open a pull request describing the rule or mode change and observed test output.

## License

Released under the [MIT License](LICENSE).
