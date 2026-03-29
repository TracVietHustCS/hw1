"""
Automated test runner for password_toolkit.py
Captures output for all tasks A, B, C, D, Bonus 1, Bonus 2
"""

import sys
import io
import time
import hashlib
sys.path.insert(0, "C:/Users/FPT-HIEU/Desktop/viet")

from password_toolkit import (
    dictionary_attack,
    dictionary_attack_rules,
    brute_force_attack,
    benchmark,
    generate_password,
    validate_password,
    _hash,
    BRUTE_CHARSET,
    UPPERCASE,
    SPECIAL,
)

WORDLIST = "C:/Users/FPT-HIEU/Desktop/viet/dictionary.txt"

SEP = "=" * 60

def section(title):
    print(f"\n{SEP}")
    print(f"  {title}")
    print(SEP)

# ─────────────────────────────────────────────
# TASK A – Dictionary Attack (plaintext)
# ─────────────────────────────────────────────
section("TASK A – Dictionary Attack (Plaintext)")

print("\n[Test 1] Target: 'password'  (common word, near top of list)")
dictionary_attack("password", WORDLIST)

print("\n[Test 2] Target: 'dragon'  (classic dictionary word)")
dictionary_attack("dragon", WORDLIST)

print("\n[Test 3] Target: 'notinlist'  (word NOT in dictionary)")
dictionary_attack("notinlist", WORDLIST)

# ─────────────────────────────────────────────
# TASK B – Brute-Force Attack (plaintext)
# ─────────────────────────────────────────────
section("TASK B – Brute-Force Attack (Plaintext)")

print("\n[Test 1] Target: 'a'  (single char)")
brute_force_attack("a", max_length=3, report_interval=999)

print("\n[Test 2] Target: 'abc'  (3 chars, lowercase)")
brute_force_attack("abc", max_length=4, report_interval=999)

print("\n[Test 3] Target: 'z9'  (2 chars, mixed)")
brute_force_attack("z9", max_length=3, report_interval=999)

print("\n[Test 4] Target: 'ab1'  (3 chars, hits at length 3)")
brute_force_attack("ab1", max_length=4, report_interval=999)

# ─────────────────────────────────────────────
# TASK C – Benchmark (5 test passwords)
# ─────────────────────────────────────────────
section("TASK C – Performance Benchmark (5 Passwords)")

test_passwords = [
    "password",    # common word → dictionary fast, brute-force slow
    "abc",         # short → both find it, brute-force viable
    "dragon",      # dictionary word
    "qwerty",      # near top of wordlist
    "zz9",         # unlikely in wordlist, short for brute-force
]

benchmark(WORDLIST, test_passwords)

# ─────────────────────────────────────────────
# TASK D – Module 1: Password Generator
# ─────────────────────────────────────────────
section("TASK D – Module 1: Secure Password Generator")

for length in [8, 12, 16, 20]:
    pw = generate_password(length)
    secure, _ = validate_password(pw)
    print(f"  Length {length:>2}: {pw}  ->  {'SECURE' if secure else 'INSECURE'}")

# ─────────────────────────────────────────────
# TASK D – Module 2: Password Validator
# ─────────────────────────────────────────────
section("TASK D – Module 2: Insecure Password Validator")

test_cases = [
    ("short",        "Too short"),
    ("alllowercase1!", "Missing uppercase"),
    ("NoDigitsHere!", "Missing digits"),
    ("NoSpecial1A",  "Missing special char"),
    ("password",     "Blacklisted"),
    ("aaaaaA1!",     "Repeated pattern"),
    ("121212Ab!",    "Repeating block pattern"),
    ("Str0ng!Pass",  "Should be SECURE"),
    ("Abc@1234XyZ!", "Should be SECURE"),
]

for pw, note in test_cases:
    secure, issues = validate_password(pw)
    status = "SECURE" if secure else "INSECURE"
    print(f"\n  Password : '{pw}'  ({note})")
    print(f"  Result   : {status}")
    if issues:
        for i in issues:
            print(f"    • {i}")

# ─────────────────────────────────────────────
# BONUS 1 – Rule-Based Dictionary Attack
# ─────────────────────────────────────────────
section("BONUS 1 – Rule-Based Dictionary Attack")

print("\n[Test 1] Target: 'Password'  (capitalised form of dictionary word)")
dictionary_attack_rules("Password", WORDLIST)

print("\n[Test 2] Target: 'dragon2024!'  (suffix applied to dictionary word)")
dictionary_attack_rules("dragon2024!", WORDLIST)

print("\n[Test 3] Target: 'p4ssw0rd'  (l33t speak of 'password')")
# Note: our l33t map: a→4, e→3, i→!, o→0, s→5, t→7 — check what maps apply
# _L33T_MAP maps: a→4, e→3, i→!, o→0, s→5, t→7
# 'password' → p4ssw0rd — a→4, o→0 should match
dictionary_attack_rules("p4ssw0rd", WORDLIST)

print("\n[Test 4] Target: 'abc123'  (suffix '123' applied to 'abc')")
dictionary_attack_rules("abc123", WORDLIST)

# ─────────────────────────────────────────────
# BONUS 2 – Hashed Password Cracking
# ─────────────────────────────────────────────
section("BONUS 2 – Hashed Password Cracking")

# Prepare hashes
targets = {
    "dragon":   ("MD5",    _hash("dragon",   "md5")),
    "abc":      ("SHA-1",  _hash("abc",      "sha1")),
    "password": ("SHA-256",_hash("password", "sha256")),
    "zz9":      ("MD5",    _hash("zz9",      "md5")),   # brute-force hashed
}

print("\n[Test 1] Dictionary + MD5  →  target='dragon'")
print(f"  Hash: {targets['dragon'][1]}")
dictionary_attack(targets["dragon"][1], WORDLIST, hashed=True, algorithm="md5")

print("\n[Test 2] Dictionary + SHA-256  →  target='password'")
print(f"  Hash: {targets['password'][1]}")
dictionary_attack(targets["password"][1], WORDLIST, hashed=True, algorithm="sha256")

print("\n[Test 3] Dictionary + SHA-1  →  target='abc'")
print(f"  Hash: {targets['abc'][1]}")
dictionary_attack(targets["abc"][1], WORDLIST, hashed=True, algorithm="sha1")

print("\n[Test 4] Brute-Force + MD5  →  target='zz9'")
print(f"  Hash: {targets['zz9'][1]}")
brute_force_attack(targets["zz9"][1], max_length=3, hashed=True, algorithm="md5", report_interval=999)

print(f"\n{SEP}")
print("  ALL TESTS COMPLETE")
print(SEP)
