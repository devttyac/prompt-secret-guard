# prompt-secret-guard

Block API keys, database credentials, and Singapore NRICs before they leave your prompt—without breaking your OAuth clipboard.

[![License: MIT](https://img.shields.io/badge/license-MIT-BE123C.svg?style=flat-square)](LICENSE) [![Python 3.7+](https://img.shields.io/badge/python-3.7%2B-0F766E.svg?style=flat-square)](prompt-secret-guard.py)

[Why](#why-prompt-secret-guard) · [Layer Split](#layer-1-vs-layer-2) · [Quick Start](#quick-start) · [Architecture](#architecture) · [Security](SECURITY.md)

> [!IMPORTANT]
> **Trust Boundary:** [`prompt-secret-guard.py`](prompt-secret-guard.py) runs locally under `python3 -I -B` (isolated mode, zero environment variables read, zero `.pyc` bytecode written) with a `2 MiB` (`2,097,152`-byte) `stdin` cap. Hook modes fail closed on malformed payloads and emit rule IDs only—never matched secrets—while OAuth and password-manager clipboards stay untouched until you invoke redaction.

<picture>
  <source media="(prefers-color-scheme: dark)" srcset="assets/hero-dark.svg">
  <source media="(prefers-color-scheme: light)" srcset="assets/hero-light.svg">
  <img alt="prompt-secret-guard 5-tier inspection funnel inside an isolated python3 -I -B gate (2 MiB stdin cap, zero env vars) branching into Layer 1 fail-closed pre-prompt hooks and Layer 2 explicit --mode redact stdout sanitization" src="assets/hero-light.svg" width="840">
</picture>

## Why prompt-secret-guard?

Developers regularly paste terminal logs, `.env` snippets, stack traces, and customer records into AI coding assistants. Always-on background clipboard scrubbers inspect every `Cmd+C` and `Cmd+V` globally, breaking legitimate OAuth logins, banking portals, and password-manager workflows.

`prompt-secret-guard` replaces global clipboard surveillance with two explicit boundaries. Automated pre-prompt hooks block risky submissions inside your AI harness, and an on-demand CLI redactor scrubs pasted text only when you run it.

## Layer 1 vs. Layer 2

| Layer 1: Pre-Prompt Hook Gate (`--mode claude \| codex \| agy`) | Layer 2: Explicit Text Redactor (`--mode redact`) |
|---|---|
| Intercepts prompts inside your AI coding harness before text leaves your machine. | Runs only when you trigger a shell pipe or macOS Shortcut (`Sanitized Paste`). |
| Halts submission and reports rule IDs (`AWS_ACCESS_KEY`, `SG_NRIC_FIN`) so you stay in control. | Replaces matched spans in place with `[REDACTED:<RULE_ID>]` and preserves clean text. |
| Leaves browser OAuth tokens, banking sessions, and password-manager clipboards untouched. | Strips secrets from logs, config snippets, or customer records before you paste anywhere. |

## Quick Start

1. **Install the single-file guard locally:**

```bash
mkdir -p "$HOME/.local/bin" && install -m 755 prompt-secret-guard.py "$HOME/.local/bin/prompt-secret-guard.py"
```

2. **Wire a harness hook or verify hook blocking directly:**

Copy the matching hook configuration from [examples/claude-settings.json](examples/claude-settings.json), [examples/codex-hooks.json](examples/codex-hooks.json), or [examples/antigravity-hooks.json](examples/antigravity-hooks.json) (each runs `python3 -I -B` with a 15-second timeout), or test `--mode claude` from a shell:

```bash
printf '{"prompt":"Check S1234567D"}' | python3 -I -B "$HOME/.local/bin/prompt-secret-guard.py" --mode claude
```

Expected result: exit code `2` and `Blocked by prompt-secret-guard: [SG_NRIC_FIN]. Remove or redact sensitive values before resubmitting.` on `stderr`.

3. **Test on-demand redaction:**

```bash
printf 'NRIC S1234567D | Card 4111-1111-1111-1111\n' | "$HOME/.local/bin/prompt-secret-guard.py" --mode redact
```

Expected output:

```text
NRIC [REDACTED:SG_NRIC_FIN] | Card [REDACTED:CREDIT_CARD]
```

<p>
  <img src="assets/demo.gif" alt="Terminal demo showing prompt-secret-guard redacting a synthetic Singapore NRIC and Visa card, passing an allowlisted AWS example key, blocking prompts in claude and agy hook modes, and running the stdlib unittest suite" width="840">
</p>

## Architecture

```mermaid
sequenceDiagram
  accTitle: prompt-secret-guard Execution and Dual-Exit Flow
  accDescr: User or AI harness pipes up to 2 MiB of stdin into isolated python3 -I -B prompt-secret-guard.py, which runs the 5-tier inspection funnel and branches by mode to allow, fail-closed block with rule IDs only, debounce repeat agy invocations, or emit redacted stdout.
  participant Caller as User / AI Harness
  participant Guard as prompt-secret-guard.py -I -B
  Caller->>Guard: Pipe stdin (2 MiB cap, zero env vars)
  Guard->>Guard: Run 5-Tier Inspection Funnel
  alt Clean Prompt (no findings)
    Guard-->>Caller: claude/codex: exit 0 | agy: {} (exit 0)
  else claude / codex Match (or > 2 MiB / malformed)
    Guard-->>Caller: stderr rule IDs only (exit 2, fail-closed)
  else agy Match (invocationNum == 0)
    Guard-->>Caller: stdout terminationBehavior "terminate" JSON (exit 0)
  else agy Repeat Turn (invocationNum > 0 debounce)
    Guard-->>Caller: stdout {} (exit 0, skip re-scan)
  else --mode redact (explicit Shortcut / CLI)
    Guard-->>Caller: stdout [REDACTED:<RULE_ID>] (exit 0)
  end
```

[`prompt-secret-guard.py`](prompt-secret-guard.py) uses only the Python 3.7+ standard library and routes every input through a 5-tier inspection funnel before applying mode-specific output rules:

- **Fail-closed hook enforcement (`claude` and `codex`):** Reads up to `2 MiB` (`2,097,152` bytes) from `stdin` with strict UTF-8 decoding (`errors="strict"`). Oversized inputs (`INPUT_TOO_LARGE`), invalid UTF-8, malformed JSON, non-object payloads, non-string `prompt` fields (`MALFORMED_PAYLOAD`), and internal exceptions (`INTERNAL_ERROR`) exit `2` and write rule IDs to `stderr`. Missing or empty `prompt` values pass with exit `0`.
- **Antigravity termination and debounce (`agy`):** Always exits `0` because Antigravity treats non-zero `PreInvocation` exit codes as fail-open. On rule hits, invalid UTF-8, malformed payloads, wrong `lastUserInput` types, or inputs over `2 MiB`, it writes `{"injectSteps": [{"errorMessage": {"userMessage": "..."}}], "terminationBehavior": "terminate"}` to `stdout`. Missing or empty `lastUserInput` values return `{}`. When `invocationNum` is a non-boolean `int > 0`, `--mode agy` returns `{}` immediately to debounce follow-up agent turns after the initial user prompt check.
- **Explicit redaction nuances (`redact`):** Decodes `stdin` with `errors="replace"` (substituting invalid byte sequences rather than failing), exits `2` with `[INPUT_TOO_LARGE]` on `stderr` only if `stdin` exceeds `2 MiB`, and prints sanitized text to `stdout` with exit `0`. When a URL-encoded finding triggers redaction, `--mode redact` applies `urllib.parse.unquote` across the input string before replacing matched spans, which also unescapes unrelated `%XX` sequences in the same payload.

<details>
<summary>13 Detection Rules, Normalization &amp; Allowlists</summary>

The inspection engine evaluates input in five sequential tiers:

1. **Unicode normalization and single-layer decoding:** Applies NFKC normalization while stripping soft hyphens (`U+00AD`), variation selectors (`U+FE00`–`U+FE0F`), and Unicode `Cf` invisible format characters, mapping findings back to original character offsets. Scans standalone single-layer Base64 and Base64URL tokens (`>= 24` characters) and performs a single `urllib.parse.unquote` pass to catch URL-encoded secrets.
2. **Fixture allowlist masking:** Replaces documented test fixtures (`AKIAIOSFODNN7EXAMPLE`, `wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY`, `sk_test_*` / `pk_test_*` with `>= 10` trailing characters, `EXAMPLE_KEY`, `YOUR_API_KEY`, and `REPLACE_ME`) with equal-length spaces before scanning.
3. **Direct token, PEM, and database URI rules:** Runs 8 compiled prefix/format rules, a linear-time PEM scanner (closed blocks or unclosed headers followed by up to `16,384` characters and `>= 20` Base64-like body characters, allowing `Proc-Type:` / `DEK-INFO:` headers), and database connection URI detection (`postgres`, `postgresql`, `mysql`, `mariadb`, `mongodb`, `mongodb+srv`, `redis`, `rediss`, `amqp`, `amqps`). Database URIs exempt common placeholder passwords (`password`, `changeme`, `placeholder`, `redacted`, `****`, `xxxx`, etc.), `<...>`, `${...}`, and uppercase `$ENV_VAR` references; lowercase `$var` is not exempted.
4. **Non-secret entropy masking and keyword-gated entropy:** Masks UUIDs, 64-char and 40-char hex strings, and SRI hashes (`sha256-`, `sha384-`, `sha512-`) before scanning `GENERIC_SECRET_ASSIGNMENT` (`api_key`, `secret_key`, `access_token`, `auth_token`, `client_secret`, `private_key`, or `bearer` paired with a value `>= 16` characters and Shannon entropy `>= 3.5` bits/char).
5. **Algorithmic PII and payment card validators:** Validates `SG_NRIC_FIN` (`S`, `T`, `F`, `G`, `M` prefixes) with ICA Mod-11 weights and lookup tables, and validates `CREDIT_CARD` candidates (13–19 digits with optional spaces or hyphens) against card IIN prefix/length rules and the Luhn check.

| Rule ID | Target Pattern / Validator |
|---|---|
| `AWS_ACCESS_KEY` | `AKIA` / `ASIA` + 16 uppercase alphanumeric characters |
| `GITHUB_TOKEN` | `ghp_`, `gho_`, `ghu_`, `ghs_`, `ghr_` (`>= 36` chars) or `github_pat_` (`>= 22` chars) |
| `ANTHROPIC_API_KEY` | `sk-ant-` (optional `apiNN-`) + `>= 20` token characters |
| `OPENAI_API_KEY` | `sk-` (excluding `sk-ant-`, optional `proj-` or `svcacct-`) + `>= 32` token characters |
| `STRIPE_LIVE_KEY` | `sk_live_` or `rk_live_` + `>= 16` alphanumeric characters |
| `GOOGLE_API_KEY` | `AIza` + 35 URL-safe characters |
| `SLACK_TOKEN` | `xox[baprs]-` + `>= 10` alphanumeric/hyphen characters |
| `JWT_TOKEN` | Three dot-separated Base64URL segments starting with `eyJ...eyJ...` |
| `PRIVATE_KEY_BLOCK` | `-----BEGIN ... PRIVATE KEY-----` (closed block or unclosed up to `16,384` chars) |
| `DB_CONNECTION_URI` | `user:password@host` across Postgres, MySQL, MariaDB, MongoDB, Redis, and AMQP URIs |
| `GENERIC_SECRET_ASSIGNMENT` | Secret/token/bearer keyword + `>= 16`-char value with entropy `>= 3.5` bits/char |
| `SG_NRIC_FIN` | Singapore `S/T/F/G/M` 9-character ID passing ICA Mod-11 checksum |
| `CREDIT_CARD` | 13–19 digit PAN passing IIN prefix/length rules and Luhn checksum |

</details>

<details>
<summary>Layer 2: macOS Sanitized Paste Shortcut</summary>

Pair `--mode redact` with a macOS Shortcut named `Sanitized Paste` to scrub sensitive strings from your clipboard only when you invoke the shortcut:

1. Read the clipboard (`pbpaste` or Shortcut Clipboard input).
2. Pipe the text to `"/Users/<you>/.local/bin/prompt-secret-guard.py" --mode redact` (or `"$HOME/.local/bin/prompt-secret-guard.py" --mode redact`).
3. Write the sanitized `stdout` back to the clipboard (or paste directly into your target window).

<table>
  <tr>
    <td width="50%" valign="top">
      <img src="assets/macos-shortcut-sanitized-paste-actions.jpg" alt="macOS Shortcuts Sanitized Paste workflow reading clipboard, running python3 -I -B prompt-secret-guard.py --mode redact via zsh stdin, copying the sanitized result back to the clipboard, and showing a notification" width="100%">
      <br>
      <strong>1. Shortcut Actions:</strong> Pipes clipboard via <code>zsh</code> stdin into <code>--mode redact</code> and writes sanitized text back.
    </td>
    <td width="50%" valign="top">
      <img src="assets/macos-shortcut-sanitized-paste-details.jpg" alt="macOS Shortcuts Sanitized Paste details panel showing Quick Action, Services Menu, Spotlight visibility, keyboard shortcut Control-Option-Command-V, and Clipboard, Notification, and Shell permissions" width="100%">
      <br>
      <strong>2. Details &amp; Hotkey:</strong> Enable <em>Use as Quick Action</em>, bind <code>^⌥⌘V</code>, and allow Clipboard + Shell access.
    </td>
  </tr>
</table>

*Note: The macOS Shortcuts screenshots show the older `$HOME/<vault>/.claude/hooks/prompt-secret-guard.py` path inside **Run Shell Script**; substitute `$HOME/.local/bin/prompt-secret-guard.py` when configuring your own Shortcut.*

</details>

<details id="residual-risk-boundaries">
<summary>Trust Boundaries &amp; Known Limitations</summary>

### Residual Risk Boundaries

`prompt-secret-guard` is a deterministic pre-prompt CLI guard and redactor. It does not detect or prevent the following:

- **Unstructured prose PII:** Names, street addresses, free-text financial notes, or arbitrary sensitive prose outside structured formats.
- **Unlisted low-entropy or unlabelled secrets:** Provider tokens outside the 13 rules that lack a matching `GENERIC_SECRET_ASSIGNMENT` keyword (`api_key`, `secret_key`, `access_token`, `auth_token`, `client_secret`, `private_key`, `bearer`), are shorter than `16` characters, or measure below `3.5` bits/char Shannon entropy.
- **Images and binary payloads:** Screenshots, PDFs, or image attachments pasted into multimodal prompts.
- **Multi-layer encodings:** Double-encoded payloads such as `Base64(Base64(...))` or `URL(URL(...))`; only single-layer Base64/Base64URL and single-layer URL decoding are evaluated.
- **Mid-turn tool reads:** Sensitive files, shell output, RAG snippets, web fetches, or MCP tool responses read by an agent after prompt submission; pair this guard with workspace path-deny rules and OS sandboxes.
- **Masked hex digests:** Raw 40-char and 64-char hex strings are masked to prevent Git commit SHA and SHA-256 false positives.

</details>

## Security

See [SECURITY.md](SECURITY.md) for supported versions, in-scope security issues, documented out-of-scope boundaries, and private vulnerability reporting instructions. Submit reproduction steps using **synthetic or dummy data only**—never include real API keys, tokens, Singapore NRIC/FINs, or payment card numbers.

## Contributing

1. Fork the repository and create a topic branch.
2. Run the unit and CLI-contract test suite (14 tests) using synthetic fixtures only:

```bash
python3 -m unittest test_prompt_secret_guard.py -v
```

3. Open a pull request describing the change and verified test output.

## License

Released under the [MIT License](LICENSE).

<!-- readme-craft:style=blueprint-spec palette=carbon-crimson layout=left-aligned-layer-stack diagram=monochromatic-layer-stack -->
