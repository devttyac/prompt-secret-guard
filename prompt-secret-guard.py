#!/usr/bin/env -S python3 -I -B
"""Pre-prompt secret and structured PII guard for CLI/Desktop hooks and redaction.

Supports four modes on the same core detection engine:
  --mode claude : Claude Code UserPromptSubmit hook (exit 2 on hit)
  --mode codex  : Codex CLI / Desktop UserPromptSubmit hook (exit 2 on hit)
  --mode agy    : Antigravity PreInvocation hook (protojson terminate, exit 0)
  --mode redact : Plain-text in-place redactor for macOS Shortcuts (stdout)
"""

from __future__ import annotations

import argparse
import base64
from collections import Counter
from dataclasses import dataclass
import json
import math
import re
import sys
import unicodedata
import urllib.parse
from typing import Callable, List, Optional, Pattern, Tuple


@dataclass(frozen=True)
class Finding:
    start: int
    end: int
    rule_id: str
    encoded: bool = False
    url_encoded: bool = False


MAX_STDIN_BYTES = 2 * 1024 * 1024  # 2 MiB bounded stdin cap


# ---------------------------------------------------------------------------
# Allowlist & non-secret masking (equal-length spaces preserve offsets)
# ---------------------------------------------------------------------------

FIXTURE_PATTERNS: Tuple[Pattern[str], ...] = (
    re.compile(r"\bAKIAIOSFODNN7EXAMPLE\b"),
    re.compile(r"wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY"),
    re.compile(r"\b(?:sk|pk)_test_[A-Za-z0-9]{10,}\b"),
    re.compile(r"\b(?:EXAMPLE_KEY|YOUR_API_KEY|REPLACE_ME)\b"),
)

NON_SECRET_ENTROPY_PATTERNS: Tuple[Pattern[str], ...] = (
    re.compile(
        r"\b[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-"
        r"[0-9a-fA-F]{4}-[0-9a-fA-F]{12}\b"
    ),
    re.compile(r"\b[0-9a-fA-F]{64}\b"),
    re.compile(r"\b[0-9a-fA-F]{40}\b"),
    re.compile(r"\bsha(?:256|384|512)-[A-Za-z0-9+/]{32,}={0,2}(?![A-Za-z0-9+/=])"),
)

PLACEHOLDER_PASSWORDS = frozenset(
    {
        "pass",
        "password",
        "passwd",
        "secret",
        "changeme",
        "placeholder",
        "example",
        "your_password",
        "your-password",
        "redacted",
        "****",
        "xxxx",
        "test",
        "1234",
        "123456",
    }
)
PLACEHOLDER_PW_RE = re.compile(
    r"<[^>\s]{1,64}>|\$\{[^}\s]{1,64}\}|\$[A-Z_][A-Z0-9_]{1,63}"
)


def _mask_patterns(text: str, patterns: Tuple[Pattern[str], ...]) -> str:
    """Replace matched spans with equal-length spaces so offsets remain exact."""
    spans: List[Tuple[int, int]] = []
    for pat in patterns:
        for m in pat.finditer(text):
            spans.append((m.start(), m.end()))
    if not spans:
        return text
    spans.sort()
    parts: List[str] = []
    cursor = 0
    for start, end in spans:
        if start > cursor:
            parts.append(text[cursor:start])
            parts.append(" " * (end - start))
            cursor = end
        elif end > cursor:
            parts.append(" " * (end - cursor))
            cursor = end
    if cursor < len(text):
        parts.append(text[cursor:])
    return "".join(parts)


def _shannon_entropy(value: str) -> float:
    if not value:
        return 0.0
    counts: dict[str, int] = {}
    for ch in value:
        counts[ch] = counts.get(ch, 0) + 1
    length = len(value)
    return -sum((c / length) * math.log2(c / length) for c in counts.values())


# ---------------------------------------------------------------------------
# Validators (SG NRIC/FIN Mod-11, Luhn + IIN, DB URI, PEM, Generic Entropy)
# ---------------------------------------------------------------------------

SG_WEIGHTS = (2, 7, 6, 5, 4, 3, 2)
SG_OFFSETS = {"S": 0, "F": 0, "T": 4, "G": 4, "M": 3}
SG_TABLES = {
    "S": "JZIHGFEDCBA",
    "T": "JZIHGFEDCBA",
    "F": "XWUTRQPNMLK",
    "G": "XWUTRQPNMLK",
    "M": "XWUTRQPNJLK",
}

SG_NRIC_RE = re.compile(r"\b([STFGM]\d{7}[A-Z])\b", re.IGNORECASE)
CREDIT_CARD_RE = re.compile(r"\b(?:\d[ -]?){12,18}\d\b")
PEM_HEADER_RE = re.compile(r"-----BEGIN (?:[A-Z0-9 ]{1,32} )?PRIVATE KEY-----")
PEM_FOOTER_RE = re.compile(r"-----END (?:[A-Z0-9 ]{1,32} )?PRIVATE KEY-----")
DB_URI_RE = re.compile(
    r"\b(?:postgres(?:ql)?|mysql|mariadb|mongodb(?:\+srv)?|"
    r"redis|rediss|amqp|amqps)://([^\s/:@]+):([^\s/@]{4,})@([^\s/@]+)",
    re.IGNORECASE,
)
GENERIC_SECRET_RE = re.compile(
    r"(?:(?:api[_-]?key|secret[_-]?key|access[_-]?token|auth[_-]?token|"
    r"client[_-]?secret|private[_-]?key)\s*[:=]\s*|\bbearer\s+)"
    r"[\"']?([A-Za-z0-9+/_=-]{16,})[\"']?",
    re.IGNORECASE,
)


def is_valid_sg_nric_fin(candidate: str) -> bool:
    """Validate Singapore NRIC/FIN (S, T, F, G, M) using ICA Mod-11 weights."""
    s = candidate.upper()
    if len(s) != 9 or s[0] not in SG_OFFSETS or not s[1:8].isdigit():
        return False
    total = sum(int(d) * w for d, w in zip(s[1:8], SG_WEIGHTS))
    rem = (total + SG_OFFSETS[s[0]]) % 11
    return SG_TABLES[s[0]][rem] == s[8]


def _is_valid_iin(digits: str) -> bool:
    length = len(digits)
    if digits.startswith("4") and length in (13, 16, 19):
        return True
    if length == 16 and (
        51 <= int(digits[:2]) <= 55 or 2221 <= int(digits[:4]) <= 2720
    ):
        return True
    if length == 15 and digits.startswith(("34", "37")):
        return True
    if 16 <= length <= 19:
        if 3528 <= int(digits[:4]) <= 3589:
            return True
        if (
            digits.startswith(("6011", "65", "62"))
            or 644 <= int(digits[:3]) <= 649
        ):
            return True
    return False


def _luhn_check(digits: str) -> bool:
    total = 0
    for idx, ch in enumerate(reversed(digits)):
        val = int(ch)
        if idx % 2 == 1:
            val *= 2
            if val > 9:
                val -= 9
        total += val
    return total % 10 == 0


def is_valid_credit_card(candidate: str) -> bool:
    digits = re.sub(r"[ -]", "", candidate)
    if not (13 <= len(digits) <= 19) or not digits.isdigit():
        return False
    return _is_valid_iin(digits) and _luhn_check(digits)


def _scan_pem_blocks(text: str) -> List[Finding]:
    """Scan multiline PEM private key blocks in linear time without ReDoS."""
    findings: List[Finding] = []
    pos = 0
    while True:
        hdr = PEM_HEADER_RE.search(text, pos)
        if not hdr:
            break
        ftr = PEM_FOOTER_RE.search(text, hdr.end())
        if ftr:
            findings.append(Finding(hdr.start(), ftr.end(), "PRIVATE_KEY_BLOCK"))
            pos = ftr.end()
            continue
        # Unclosed PEM header: require >= 20 base64-like body chars in contiguous lines.
        scan_pos = hdr.end()
        body_end = hdr.end()
        body_len = 0
        for line in text[scan_pos : scan_pos + 16384].splitlines(keepends=True):
            stripped = line.strip()
            if not stripped:
                scan_pos += len(line)
                continue
            upper_line = stripped.upper()
            if upper_line.startswith(("PROC-TYPE:", "DEK-INFO:")):
                scan_pos += len(line)
                body_end = scan_pos
                continue
            if all(ch in "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/=" for ch in stripped):
                body_len += len(stripped)
                scan_pos += len(line)
                body_end = scan_pos
            else:
                break
        if body_len >= 20:
            findings.append(Finding(hdr.start(), body_end, "PRIVATE_KEY_BLOCK"))
        pos = max(hdr.end(), body_end)
    return findings


# ---------------------------------------------------------------------------
# Compiled Prefix & Token Patterns
# ---------------------------------------------------------------------------

DIRECT_REGEX_RULES: Tuple[Tuple[str, Pattern[str]], ...] = (
    ("AWS_ACCESS_KEY", re.compile(r"\b(?:AKIA|ASIA)[0-9A-Z]{16}\b")),
    (
        "GITHUB_TOKEN",
        re.compile(
            r"\b(?:(?:ghp|gho|ghu|ghs|ghr)_[A-Za-z0-9]{36,}|"
            r"github_pat_[A-Za-z0-9_]{22,})\b"
        ),
    ),
    (
        "ANTHROPIC_API_KEY",
        re.compile(r"\bsk-ant-(?:api\d{2}-)?[A-Za-z0-9_-]{20,}\b"),
    ),
    (
        "OPENAI_API_KEY",
        re.compile(r"\bsk-(?!ant-)(?:proj-|svcacct-)?[A-Za-z0-9_-]{32,}\b"),
    ),
    ("STRIPE_LIVE_KEY", re.compile(r"\b(?:sk|rk)_live_[A-Za-z0-9]{16,}\b")),
    ("GOOGLE_API_KEY", re.compile(r"\bAIza[0-9A-Za-z_-]{35}\b")),
    ("SLACK_TOKEN", re.compile(r"\bxox[baprs]-[0-9A-Za-z-]{10,}\b")),
    (
        "JWT_TOKEN",
        re.compile(
            r"\beyJ[A-Za-z0-9_-]{10,}\.eyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\b"
        ),
    ),
)

BASE64_BLOB_RE = re.compile(r"(?<![A-Za-z0-9+/])[A-Za-z0-9+/]{24,}={0,2}(?![A-Za-z0-9+/=])")
BASE64URL_BLOB_RE = re.compile(r"(?<![A-Za-z0-9_-])[A-Za-z0-9_-]{24,}={0,2}(?![A-Za-z0-9_=-])")
BASE64URL_VALID_RE = re.compile(r"[A-Za-z0-9_-]+={0,2}")


def _normalize_with_map(text: str) -> Tuple[str, List[Tuple[int, int]]]:
    """Strip invisible format chars and NFKC-normalize while mapping back to original spans."""
    if text.isascii():
        return text, []
    out_chars: List[str] = []
    index_map: List[Tuple[int, int]] = []
    for idx, ch in enumerate(text):
        if (
            ch == "\u00ad"
            or "\ufe00" <= ch <= "\ufe0f"
            or unicodedata.category(ch) == "Cf"
        ):
            continue
        norm = unicodedata.normalize("NFKC", ch)
        for nch in norm:
            out_chars.append(nch)
            index_map.append((idx, idx + 1))
    return "".join(out_chars), index_map


def _scan_direct(text: str) -> List[Finding]:
    """Scan raw text (no decoding) and return exact character-span Findings."""
    masked_fixtures = _mask_patterns(text, FIXTURE_PATTERNS)
    findings: List[Finding] = []

    for rule_id, pat in DIRECT_REGEX_RULES:
        for m in pat.finditer(masked_fixtures):
            findings.append(Finding(m.start(), m.end(), rule_id))

    findings.extend(_scan_pem_blocks(masked_fixtures))

    for m in DB_URI_RE.finditer(masked_fixtures):
        pw = m.group(2)
        if (
            pw.lower() in PLACEHOLDER_PASSWORDS
            or PLACEHOLDER_PW_RE.fullmatch(pw) is not None
        ):
            continue
        findings.append(Finding(m.start(), m.end(), "DB_CONNECTION_URI"))

    masked_entropy = _mask_patterns(masked_fixtures, NON_SECRET_ENTROPY_PATTERNS)
    for m in GENERIC_SECRET_RE.finditer(masked_entropy):
        val = m.group(1)
        if _shannon_entropy(val) >= 3.5:
            findings.append(Finding(m.start(1), m.end(1), "GENERIC_SECRET_ASSIGNMENT"))

    for m in SG_NRIC_RE.finditer(masked_fixtures):
        if is_valid_sg_nric_fin(m.group(1)):
            findings.append(Finding(m.start(1), m.end(1), "SG_NRIC_FIN"))

    for m in CREDIT_CARD_RE.finditer(masked_entropy):
        if is_valid_credit_card(m.group(0)):
            findings.append(Finding(m.start(), m.end(), "CREDIT_CARD"))

    return findings


def _scan_direct_normalized(text: str) -> List[Finding]:
    """Scan raw text plus NFKC/invisible-stripped text mapped back to original offsets."""
    findings = _scan_direct(text)
    norm_text, index_map = _normalize_with_map(text)
    if index_map and norm_text != text:
        seen = {(f.start, f.end, f.rule_id) for f in findings}
        for nf in _scan_direct(norm_text):
            orig_start = index_map[nf.start][0]
            orig_end = index_map[nf.end - 1][1]
            key = (orig_start, orig_end, nf.rule_id)
            if key not in seen:
                seen.add(key)
                findings.append(Finding(orig_start, orig_end, nf.rule_id))
    return findings


def _decode_base64_token(token: str) -> Optional[str]:
    stripped = token.rstrip("=")
    if len(stripped) % 4 == 1:
        return None
    padded = stripped + ("=" * (-len(stripped) % 4))
    try:
        if "-" in stripped or "_" in stripped:
            if not BASE64URL_VALID_RE.fullmatch(padded):
                return None
            raw = base64.urlsafe_b64decode(padded)
        elif "+" in stripped or "/" in stripped:
            raw = base64.b64decode(padded, validate=True)
        else:
            raw = base64.b64decode(padded, validate=True)
        decoded = raw.decode("utf-8")
    except Exception:
        return None
    if not decoded or any(ord(ch) < 9 or (13 < ord(ch) < 32) for ch in decoded):
        return None
    return decoded


def _scan_base64_blobs(text: str) -> List[Finding]:
    """Scan standalone single-layer base64 and base64url tokens preserving spans."""
    findings: List[Finding] = []
    masked_for_b64 = _mask_patterns(
        text, FIXTURE_PATTERNS + NON_SECRET_ENTROPY_PATTERNS
    )
    seen_spans: set[Tuple[int, int]] = set()
    for pat in (BASE64_BLOB_RE, BASE64URL_BLOB_RE):
        for m in pat.finditer(masked_for_b64):
            span = (m.start(), m.end())
            if span in seen_spans:
                continue
            seen_spans.add(span)
            decoded = _decode_base64_token(m.group(0))
            if not decoded:
                continue
            for f in _scan_direct_normalized(decoded):
                findings.append(
                    Finding(m.start(), m.end(), f.rule_id, encoded=True, url_encoded=False)
                )
    return findings


def _scan_base64_normalized(text: str) -> List[Finding]:
    """Scan base64 blobs on raw text plus NFKC/invisible-stripped text."""
    findings = _scan_base64_blobs(text)
    norm_text, index_map = _normalize_with_map(text)
    if index_map and norm_text != text:
        seen = {(f.start, f.end, f.rule_id) for f in findings}
        for nf in _scan_base64_blobs(norm_text):
            orig_start = index_map[nf.start][0]
            orig_end = index_map[nf.end - 1][1]
            key = (orig_start, orig_end, nf.rule_id)
            if key not in seen:
                seen.add(key)
                findings.append(
                    Finding(orig_start, orig_end, nf.rule_id, encoded=True, url_encoded=False)
                )
    return findings


def scan_text(text: str) -> List[Finding]:
    """Scan text plus single-layer URL-decoded and base64-decoded representations."""
    if not text:
        return []
    findings = _scan_direct_normalized(text)
    findings.extend(_scan_base64_normalized(text))

    # Single-layer URL decode check (only flag additional hits revealed by decoding)
    unquoted = urllib.parse.unquote(text)
    if unquoted != text:
        raw_counts = Counter(f.rule_id for f in findings)
        unquoted_hits = _scan_direct_normalized(unquoted) + _scan_base64_normalized(unquoted)
        seen_unquoted: Counter[str] = Counter()
        for f in unquoted_hits:
            seen_unquoted[f.rule_id] += 1
            if seen_unquoted[f.rule_id] > raw_counts[f.rule_id]:
                findings.append(
                    Finding(0, len(text), f.rule_id, encoded=True, url_encoded=True)
                )

    return findings


def _merge_redact_spans(findings: List[Finding]) -> List[Finding]:
    """Merge overlapping spans for clean in-place redaction."""
    exact_spans = [f for f in findings if not f.url_encoded]
    candidates = exact_spans if exact_spans else findings
    if not candidates:
        return []
    ordered = sorted(candidates, key=lambda f: (f.start, -(f.end - f.start)))
    merged: List[Finding] = [ordered[0]]
    for current in ordered[1:]:
        prev = merged[-1]
        if current.start < prev.end:
            if current.end > prev.end:
                merged[-1] = Finding(
                    prev.start,
                    current.end,
                    prev.rule_id,
                    prev.encoded,
                    prev.url_encoded,
                )
        else:
            merged.append(current)
    return merged


def redact_text(text: str) -> str:
    """Replace matched spans with [REDACTED:<RULE_ID>] without touching unmatched text."""
    findings = scan_text(text)
    if not findings:
        return text
    has_url_encoded_hit = any(f.url_encoded for f in findings)
    target = urllib.parse.unquote(text) if has_url_encoded_hit else text
    if has_url_encoded_hit:
        target_findings = _scan_direct_normalized(target) + _scan_base64_normalized(target)
    else:
        target_findings = findings
    spans = _merge_redact_spans(target_findings)
    out = target
    for f in reversed(spans):
        out = f"{out[:f.start]}[REDACTED:{f.rule_id}]{out[f.end:]}"
    return out


def summarize_rules(findings: List[Finding]) -> str:
    """Return unique ordered rule IDs without ever including raw matched content."""
    seen: list[str] = []
    for f in findings:
        label = f"{f.rule_id} (encoded)" if f.encoded else f.rule_id
        if label not in seen:
            seen.append(label)
    return ", ".join(seen)


# ---------------------------------------------------------------------------
# Harness Mode Handlers
# ---------------------------------------------------------------------------

def _block_message(rule_summary: str) -> str:
    return (
        f"Blocked by prompt-secret-guard: [{rule_summary}]. "
        "Remove or redact sensitive values before resubmitting."
    )


def _handle_claude_codex(raw_stdin: str) -> int:
    try:
        if not raw_stdin.strip():
            return 0
        try:
            payload = json.loads(raw_stdin)
        except json.JSONDecodeError:
            sys.stderr.write(_block_message("MALFORMED_PAYLOAD") + "\n")
            return 2
        if not isinstance(payload, dict):
            sys.stderr.write(_block_message("MALFORMED_PAYLOAD") + "\n")
            return 2
        if "prompt" not in payload or payload["prompt"] is None or payload["prompt"] == "":
            return 0
        prompt = payload["prompt"]
        if not isinstance(prompt, str):
            sys.stderr.write(_block_message("MALFORMED_PAYLOAD") + "\n")
            return 2
        findings = scan_text(prompt)
        if not findings:
            return 0
        sys.stderr.write(_block_message(summarize_rules(findings)) + "\n")
        return 2
    except Exception:
        sys.stderr.write(_block_message("INTERNAL_ERROR") + "\n")
        return 2


def _agy_terminate_json(message: str) -> str:
    return json.dumps(
        {
            "injectSteps": [{"errorMessage": {"userMessage": message}}],
            "terminationBehavior": "terminate",
        }
    )


def _handle_agy(raw_stdin: str) -> int:
    try:
        if not raw_stdin.strip():
            sys.stdout.write("{}\n")
            return 0
        payload = json.loads(raw_stdin)
        if not isinstance(payload, dict):
            sys.stdout.write(_agy_terminate_json(_block_message("MALFORMED_PAYLOAD")) + "\n")
            return 0
        if (
            "lastUserInput" in payload
            and payload["lastUserInput"] is not None
            and not isinstance(payload["lastUserInput"], str)
        ):
            sys.stdout.write(_agy_terminate_json(_block_message("MALFORMED_PAYLOAD")) + "\n")
            return 0
        inv_num = payload.get("invocationNum", 0)
        if isinstance(inv_num, int) and not isinstance(inv_num, bool) and inv_num > 0:
            sys.stdout.write("{}\n")
            return 0
        prompt = payload.get("lastUserInput") or ""
        if not prompt:
            sys.stdout.write("{}\n")
            return 0
        findings = scan_text(prompt)
        if not findings:
            sys.stdout.write("{}\n")
            return 0
        sys.stdout.write(_agy_terminate_json(_block_message(summarize_rules(findings))) + "\n")
        return 0
    except Exception:
        # Never exit non-zero in agy mode: agy treats non-zero PreInvocation exits as fail-open.
        sys.stdout.write(
            _agy_terminate_json(_block_message("INTERNAL_PARSE_ERROR")) + "\n"
        )
        return 0


def _handle_redact(raw_stdin: str) -> int:
    sys.stdout.write(redact_text(raw_stdin))
    return 0


def main(argv: Optional[List[str]] = None) -> int:
    parser = argparse.ArgumentParser(
        description="Pre-prompt secret and structured PII guard."
    )
    parser.add_argument(
        "--mode",
        choices=("claude", "codex", "agy", "redact"),
        default="claude",
        help="Harness or redaction mode (default: claude).",
    )
    args = parser.parse_args(argv)
    raw_bytes = sys.stdin.buffer.read(MAX_STDIN_BYTES + 1)
    if len(raw_bytes) > MAX_STDIN_BYTES:
        if args.mode == "agy":
            sys.stdout.write(_agy_terminate_json(_block_message("INPUT_TOO_LARGE")) + "\n")
            return 0
        sys.stderr.write(_block_message("INPUT_TOO_LARGE") + "\n")
        return 2
    if args.mode == "redact":
        raw_stdin = raw_bytes.decode("utf-8", errors="replace")
    else:
        try:
            raw_stdin = raw_bytes.decode("utf-8", errors="strict")
        except UnicodeDecodeError:
            if args.mode == "agy":
                sys.stdout.write(_agy_terminate_json(_block_message("MALFORMED_PAYLOAD")) + "\n")
                return 0
            sys.stderr.write(_block_message("MALFORMED_PAYLOAD") + "\n")
            return 2

    handlers: dict[str, Callable[[str], int]] = {
        "claude": _handle_claude_codex,
        "codex": _handle_claude_codex,
        "agy": _handle_agy,
        "redact": _handle_redact,
    }
    return handlers[args.mode](raw_stdin)


if __name__ == "__main__":
    raise SystemExit(main())
