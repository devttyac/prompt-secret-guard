#!/usr/bin/env python3
"""Unit and CLI-contract tests for prompt-secret-guard.py."""

from __future__ import annotations

import base64
import importlib.util
import json
from pathlib import Path
import subprocess
import sys
import unittest
import urllib.parse

SCRIPT_PATH = Path(__file__).resolve().parent / "prompt-secret-guard.py"

SPEC = importlib.util.spec_from_file_location("prompt_secret_guard", SCRIPT_PATH)
assert SPEC and SPEC.loader
GUARD = importlib.util.module_from_spec(SPEC)
sys.modules["prompt_secret_guard"] = GUARD
SPEC.loader.exec_module(GUARD)


def _run_guard(mode: str | None, stdin_text: str) -> subprocess.CompletedProcess[str]:
    cmd = ["/usr/bin/python3", "-I", "-B", str(SCRIPT_PATH)]
    if mode is not None:
        cmd.extend(["--mode", mode])
    return subprocess.run(
        cmd,
        input=stdin_text,
        text=True,
        capture_output=True,
        check=False,
    )


# Construct synthetic secrets via concatenation to avoid static secret scanner FPs.
SYNTH_AWS = "AK" + "IA" + "9876543210ZYXWVU"
SYNTH_GH = "gh" + "p_" + "A1b2C3d4E5f6G7h8I9j0K1l2M3n4O5p6Q7r8"
SYNTH_ANTHROPIC = "sk-" + "ant-" + "api03-" + "AbCdEfGhIjKlMnOpQrStUvWxYz0123456789"
SYNTH_OPENAI = "sk-" + "proj-" + "AbCdEfGhIjKlMnOpQrStUvWxYz0123456789ABCDEF"
SYNTH_STRIPE = "sk_" + "live_" + "51AbCdEfGhIjKlMnOpQrStUv"
SYNTH_GOOGLE = "AI" + "za" + "SyAbCdEfGhIjKlMnOpQrStUvWxYz0123456"
SYNTH_SLACK = "xo" + "xb-" + "1234567890-1234567890123-AbCdEfGhIjKlMnOp"
SYNTH_JWT = (
    "eyJ" + "hbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9."
    "eyJ" + "zdWIiOiIxMjM0NTY3ODkwIiwibmFtZSI6IlRlc3QifQ."
    "SflKxwRJSMeKKF2QT4fwpMeJf36POk6yJV_adQssw5c"
)
SYNTH_PEM = (
    "-----BEGIN RSA " + "PRIVATE KEY-----\n"
    "MIIEowIBAAKCAQEA0Z3VS5JJcds3xfn/ygWyF8PbnGy0\n"
    "-----END RSA " + "PRIVATE KEY-----"
)
SYNTH_PEM_UNCLOSED = (
    "-----BEGIN OPENSSH " + "PRIVATE KEY-----\n"
    "b3BlbnNzaC1rZXktdjEAAAAABG5vbmUAAAAEbm9uZQAAAAAAAAAB\n"
    "AAAAlwAAAAdzc2gtcnNhAAAAAwEAAQAAAIEA"
)
SYNTH_DB_URI = "postgres://admin:S3cr3tP4ssW0rd!@db.prod.internal:5432/app"
SYNTH_GENERIC = 'api_key = "Z9x8C7v6B5n4M3k2J1h0G9f8D7s6A5p4"'


class TestDetectors(unittest.TestCase):
    def test_direct_secrets_detected(self) -> None:
        cases = [
            ("AWS_ACCESS_KEY", f"key={SYNTH_AWS}"),
            ("GITHUB_TOKEN", f"token={SYNTH_GH}"),
            ("ANTHROPIC_API_KEY", f"export K={SYNTH_ANTHROPIC}"),
            ("OPENAI_API_KEY", f"export K={SYNTH_OPENAI}"),
            ("STRIPE_LIVE_KEY", f"stripe={SYNTH_STRIPE}"),
            ("GOOGLE_API_KEY", f"gkey={SYNTH_GOOGLE}"),
            ("SLACK_TOKEN", f"slack={SYNTH_SLACK}"),
            ("JWT_TOKEN", f"Authorization: Bearer {SYNTH_JWT}"),
            ("PRIVATE_KEY_BLOCK", SYNTH_PEM),
            ("PRIVATE_KEY_BLOCK", SYNTH_PEM_UNCLOSED),
            ("DB_CONNECTION_URI", SYNTH_DB_URI),
            ("GENERIC_SECRET_ASSIGNMENT", SYNTH_GENERIC),
        ]
        for expected_rule, text in cases:
            with self.subTest(expected_rule=expected_rule):
                rules = {f.rule_id for f in GUARD.scan_text(text)}
                self.assertIn(expected_rule, rules)

    def test_encoded_secrets_detected(self) -> None:
        b64 = base64.b64encode(SYNTH_AWS.encode("utf-8")).decode("ascii")
        b64_findings = GUARD.scan_text(f"payload={b64}")
        self.assertTrue(any(f.rule_id == "AWS_ACCESS_KEY" and f.encoded for f in b64_findings))

        url_enc = urllib.parse.quote(SYNTH_DB_URI, safe="")
        url_findings = GUARD.scan_text(f"url={url_enc}")
        self.assertTrue(any(f.rule_id == "DB_CONNECTION_URI" and f.encoded for f in url_findings))

    def test_sg_nric_fin_all_series(self) -> None:
        valid_ids = ("S1234567D", "T1234567J", "F1234567N", "G1234567X", "M1234566J")
        for nric in valid_ids:
            with self.subTest(nric=nric):
                rules = {f.rule_id for f in GUARD.scan_text(f"NRIC is {nric.lower()}")}
                self.assertIn("SG_NRIC_FIN", rules)

        invalid_ids = ("S1234567A", "T1234567B", "M1234566K", "A1234567D", "S123456D")
        for bad in invalid_ids:
            with self.subTest(bad=bad):
                rules = {f.rule_id for f in GUARD.scan_text(f"ID is {bad}")}
                self.assertNotIn("SG_NRIC_FIN", rules)

    def test_credit_cards_luhn_and_iin(self) -> None:
        valid_cards = (
            "4111-1111-1111-1111",
            "5500 0000 0000 0004",
            "378282246310005",
        )
        for card in valid_cards:
            with self.subTest(card=card):
                rules = {f.rule_id for f in GUARD.scan_text(f"card: {card}")}
                self.assertIn("CREDIT_CARD", rules)

        invalid_cards = (
            "4111-1111-1111-1112",  # bad Luhn
            "9111-1111-1111-1111",  # invalid IIN
            "1234567890123456",     # invalid IIN
        )
        for bad in invalid_cards:
            with self.subTest(bad=bad):
                rules = {f.rule_id for f in GUARD.scan_text(f"num: {bad}")}
                self.assertNotIn("CREDIT_CARD", rules)

    def test_negative_controls_and_allowlists(self) -> None:
        clean_prompts = [
            "Please refactor the SQL query in schema.sql.",
            "UUID: 550e8400-e29b-41d4-a716-446655440000",
            "Commit: 4a7d1ed414474e4033ac29ccb8653d9b4a7d1ed4",
            "SHA256: e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855",
            "integrity: sha512-47DEQpj8HBSa+/TImW+5JCeuQeRkm5NMpJWZG3hSuFU=",
            "api_key=550e8400-e29b-41d4-a716-446655440000",
            "AWS example AKIAIOSFODNN7EXAMPLE and sk_test_51AbCdEfGhIjKlMnOp",
            "postgres://user:password@localhost:5432/devdb",
        ]
        for text in clean_prompts:
            with self.subTest(text=text):
                self.assertEqual(GUARD.scan_text(text), [])


class TestCliContracts(unittest.TestCase):
    def test_claude_and_default_mode(self) -> None:
        clean = _run_guard(None, json.dumps({"prompt": "Summarize this note."}))
        self.assertEqual(clean.returncode, 0)
        self.assertEqual(clean.stderr, "")

        blocked = _run_guard("claude", json.dumps({"prompt": f"Check {SYNTH_AWS} and S1234567D"}))
        self.assertEqual(blocked.returncode, 2)
        self.assertIn("AWS_ACCESS_KEY", blocked.stderr)
        self.assertIn("SG_NRIC_FIN", blocked.stderr)
        self.assertNotIn(SYNTH_AWS, blocked.stderr)
        self.assertNotIn("S1234567D", blocked.stderr)

    def test_codex_mode(self) -> None:
        blocked = _run_guard("codex", json.dumps({"prompt": f"Card 4111-1111-1111-1111"}))
        self.assertEqual(blocked.returncode, 2)
        self.assertIn("CREDIT_CARD", blocked.stderr)
        self.assertNotIn("4111-1111-1111-1111", blocked.stderr)

    def test_agy_mode_contract_and_debounce(self) -> None:
        hit = _run_guard(
            "agy",
            json.dumps({"invocationNum": 0, "lastUserInput": f"NRIC M1234566J"}),
        )
        self.assertEqual(hit.returncode, 0)
        body = json.loads(hit.stdout)
        self.assertEqual(body["terminationBehavior"], "terminate")
        msg = body["injectSteps"][0]["errorMessage"]["userMessage"]
        self.assertIn("SG_NRIC_FIN", msg)
        self.assertNotIn("M1234566J", msg)

        debounced = _run_guard(
            "agy",
            json.dumps({"invocationNum": 1, "lastUserInput": f"NRIC M1234566J"}),
        )
        self.assertEqual(debounced.returncode, 0)
        self.assertEqual(json.loads(debounced.stdout), {})

        clean = _run_guard(
            "agy",
            json.dumps({"invocationNum": 0, "lastUserInput": "Hello"}),
        )
        self.assertEqual(clean.returncode, 0)
        self.assertEqual(json.loads(clean.stdout), {})

        malformed = _run_guard("agy", "{not-json")
        self.assertEqual(malformed.returncode, 0)
        self.assertEqual(json.loads(malformed.stdout)["terminationBehavior"], "terminate")

        bool_inv = _run_guard(
            "agy",
            json.dumps({"invocationNum": True, "lastUserInput": "NRIC S1234567D"}),
        )
        self.assertEqual(bool_inv.returncode, 0)
        self.assertEqual(json.loads(bool_inv.stdout)["terminationBehavior"], "terminate")

        bad_utf8 = subprocess.run(
            ["/usr/bin/python3", "-I", "-B", str(SCRIPT_PATH), "--mode", "agy"],
            input=b'\xff\xfe{"invocationNum": 0, "lastUserInput": "ok"}',
            capture_output=True,
            check=False,
        )
        self.assertEqual(bad_utf8.returncode, 0)
        self.assertEqual(json.loads(bad_utf8.stdout)["terminationBehavior"], "terminate")

    def test_redact_mode(self) -> None:
        sample = (
            f"User S1234567D used card 4111-1111-1111-1111 with key {SYNTH_AWS}\n"
            f"and PEM:\n{SYNTH_PEM}\nDone."
        )
        res = _run_guard("redact", sample)
        self.assertEqual(res.returncode, 0)
        self.assertIn("[REDACTED:SG_NRIC_FIN]", res.stdout)
        self.assertIn("[REDACTED:CREDIT_CARD]", res.stdout)
        self.assertIn("[REDACTED:AWS_ACCESS_KEY]", res.stdout)
        self.assertIn("[REDACTED:PRIVATE_KEY_BLOCK]", res.stdout)
        self.assertNotIn("S1234567D", res.stdout)
        self.assertNotIn("4111-1111-1111-1111", res.stdout)
        self.assertNotIn(SYNTH_AWS, res.stdout)
        self.assertNotIn("MIIEowIBAAKCAQEA0Z3VS5JJcds3xfn", res.stdout)
        self.assertTrue(res.stdout.endswith("\nDone."))

    def test_redact_mode_mixed_direct_and_url_encoded(self) -> None:
        url_enc = urllib.parse.quote(SYNTH_DB_URI, safe="")
        sample = f"NRIC S1234567D and url={url_enc}"
        res = _run_guard("redact", sample)
        self.assertEqual(res.returncode, 0)
        self.assertIn("[REDACTED:SG_NRIC_FIN]", res.stdout)
        self.assertIn("[REDACTED:DB_CONNECTION_URI]", res.stdout)
        self.assertNotIn("S1234567D", res.stdout)
        self.assertNotIn("S3cr3tP4ssW0rd", res.stdout)

    def test_redact_mode_base64_at_offset_zero(self) -> None:
        b64 = base64.b64encode(SYNTH_AWS.encode("utf-8")).decode("ascii")
        standalone = _run_guard("redact", b64)
        self.assertEqual(standalone.returncode, 0)
        self.assertEqual(standalone.stdout, "[REDACTED:AWS_ACCESS_KEY]")
        self.assertNotIn(b64, standalone.stdout)

        mixed = _run_guard("redact", f"{b64} and S1234567D")
        self.assertEqual(mixed.returncode, 0)
        self.assertEqual(mixed.stdout, "[REDACTED:AWS_ACCESS_KEY] and [REDACTED:SG_NRIC_FIN]")

    def test_encrypted_unclosed_pem(self) -> None:
        enc_pem = (
            "-----BEGIN RSA " + "PRIVATE KEY-----\n"
            "Proc-Type: 4,ENCRYPTED\n"
            "DEK-Info: AES-256-CBC,0123456789ABCDEF0123456789ABCDEF\n\n"
            "MIIEowIBAAKCAQEA0Z3VS5JJcds3xfn/ygWyF8PbnGy0\n"
        )
        rules = {f.rule_id for f in GUARD.scan_text(enc_pem)}
        self.assertIn("PRIVATE_KEY_BLOCK", rules)

    def test_malformed_and_oversized_inputs(self) -> None:
        for mode in ("claude", "codex"):
            for bad in ("{not-json", "[]", json.dumps({"prompt": 123})):
                with self.subTest(mode=mode, bad=bad):
                    res = _run_guard(mode, bad)
                    self.assertEqual(res.returncode, 2)
                    self.assertIn("MALFORMED_PAYLOAD", res.stderr)

        for bad in ("[]", json.dumps({"invocationNum": 0, "lastUserInput": 123})):
            with self.subTest(mode="agy", bad=bad):
                res = _run_guard("agy", bad)
                self.assertEqual(res.returncode, 0)
                body = json.loads(res.stdout)
                self.assertEqual(body["terminationBehavior"], "terminate")
                self.assertIn("MALFORMED_PAYLOAD", body["injectSteps"][0]["errorMessage"]["userMessage"])

        oversized = "a" * (GUARD.MAX_STDIN_BYTES + 16)
        res_claude = _run_guard("claude", json.dumps({"prompt": oversized}))
        self.assertEqual(res_claude.returncode, 2)
        self.assertIn("INPUT_TOO_LARGE", res_claude.stderr)

        res_agy = _run_guard("agy", oversized)
        self.assertEqual(res_agy.returncode, 0)
        self.assertEqual(json.loads(res_agy.stdout)["terminationBehavior"], "terminate")

        res_redact = _run_guard("redact", oversized)
        self.assertEqual(res_redact.returncode, 2)
        self.assertEqual(res_redact.stdout, "")
        self.assertIn("INPUT_TOO_LARGE", res_redact.stderr)

        bad_utf8_claude = subprocess.run(
            ["/usr/bin/python3", "-I", "-B", str(SCRIPT_PATH), "--mode", "claude"],
            input=b'{"prompt": "AKIA\xff9876543210ZYXWVU"}',
            capture_output=True,
            check=False,
        )
        self.assertEqual(bad_utf8_claude.returncode, 2)
        self.assertIn(b"MALFORMED_PAYLOAD", bad_utf8_claude.stderr)

    def test_unicode_smuggling_and_base64url_and_db_dollar(self) -> None:
        zwsp_nric = "Contact S123\u200b4567D or fullwidth Ｓ１２３４５６７Ｄ."
        redacted = _run_guard("redact", zwsp_nric)
        self.assertEqual(redacted.returncode, 0)
        self.assertEqual(redacted.stdout, "Contact [REDACTED:SG_NRIC_FIN] or fullwidth [REDACTED:SG_NRIC_FIN].")

        b64url_unpadded = base64.urlsafe_b64encode(SYNTH_AWS.encode("utf-8")).decode("ascii").rstrip("=")
        url_enc_b64 = urllib.parse.quote(base64.b64encode(SYNTH_AWS.encode("utf-8")).decode("ascii"), safe="")
        self.assertTrue(any(f.rule_id == "AWS_ACCESS_KEY" for f in GUARD.scan_text(f"https://example.com/{b64url_unpadded}")))
        self.assertTrue(any(f.rule_id == "AWS_ACCESS_KEY" for f in GUARD.scan_text(f"token={url_enc_b64}")))
        self.assertEqual(
            _run_guard("redact", f"https://example.com/{b64url_unpadded}").stdout,
            "https://example.com/[REDACTED:AWS_ACCESS_KEY]",
        )

        real_dollar_db = "postgres://admin:$uperS3cret!99@db.prod.internal:5432/app"
        placeholder_dollar_db = "postgres://admin:$DB_PASS@db.prod.internal:5432/app"
        self.assertTrue(any(f.rule_id == "DB_CONNECTION_URI" for f in GUARD.scan_text(real_dollar_db)))
        self.assertEqual(GUARD.scan_text(placeholder_dollar_db), [])


if __name__ == "__main__":
    unittest.main()
