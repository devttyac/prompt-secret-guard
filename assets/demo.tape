Output assets/demo.gif
Set Shell "bash"
Set FontSize 14
Set Width 960
Set Height 520
Set Padding 20
Set TypingSpeed 35ms
Set Theme "Catppuccin Mocha"

Hide
Type "export PS1='$ '"
Enter
Type "clear"
Enter
Show

# 1. Layer 2: In-place clipboard redaction (synthetic NRIC + Visa test card)
Type `printf 'NRIC S1234567D | Card 4111-1111-1111-1111\n' | python3 prompt-secret-guard.py --mode redact`
Enter
Sleep 2s

# 2. Allowlisted official doc fixture passes untouched
Type `printf 'Doc AKIAIOSFODNN7EXAMPLE\n' | python3 prompt-secret-guard.py --mode redact`
Enter
Sleep 1.5s

# 3. Layer 1: Claude / Codex pre-prompt hook blocks with exit 2 and rule IDs
Type `printf '{"prompt":"Check S1234567D"}' | python3 prompt-secret-guard.py --mode claude; echo "exit=$?"`
Enter
Sleep 2s

# 4. Layer 1: Antigravity PreInvocation hook terminates fail-closed (exit 0 + JSON)
Type `printf '{"invocationNum":0,"lastUserInput":"S1234567D"}' | python3 prompt-secret-guard.py --mode agy`
Enter
Sleep 2s

# 5. Run full stdlib test suite
Type "python3 -m unittest test_prompt_secret_guard.py"
Enter
Sleep 3s
