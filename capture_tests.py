"""Capture all test output to a file."""
import sys, io, hashlib, time
sys.path.insert(0, "C:/Users/FPT-HIEU/Desktop/viet")

from password_toolkit import (
    dictionary_attack, dictionary_attack_rules,
    brute_force_attack, generate_password,
    validate_password, _hash, BRUTE_CHARSET, UPPERCASE,
)

WORDLIST = "C:/Users/FPT-HIEU/Desktop/viet/dictionary.txt"
OUT = open("C:/Users/FPT-HIEU/Desktop/viet/test_output.txt", "w", encoding="utf-8")

def write(msg=""):
    print(msg)
    OUT.write(msg + "\n")

def sep(title):
    line = "=" * 62
    write(f"\n{line}\n  {title}\n{line}")

# ── TASK A ──────────────────────────────────────────────────────────
sep("TASK A – Dictionary Attack (Plaintext)")

import sys
class Tee:
    def __init__(self, *files): self.files = files
    def write(self, obj):
        for f in self.files: f.write(obj)
    def flush(self):
        for f in self.files: f.flush()

sys.stdout = Tee(sys.__stdout__, OUT)

print("\n[Test 1] Target = 'password'  (near top of list)")
r_a1 = dictionary_attack("password", WORDLIST)

print("\n[Test 2] Target = 'dragon'")
r_a2 = dictionary_attack("dragon", WORDLIST)

print("\n[Test 3] Target = 'abc123'")
r_a3 = dictionary_attack("abc123", WORDLIST)

print("\n[Test 4] Target = 'notinlist'  (not in dictionary)")
r_a4 = dictionary_attack("notinlist", WORDLIST)

# ── TASK B ──────────────────────────────────────────────────────────
sep("TASK B – Brute-Force Attack (Plaintext)")

print("\n[Test 1] Target = 'a'  (length 1)")
r_b1 = brute_force_attack("a", max_length=2, report_interval=999)

print("\n[Test 2] Target = 'z9'  (length 2)")
r_b2 = brute_force_attack("z9", max_length=3, report_interval=999)

print("\n[Test 3] Target = 'abc'  (length 3, lowercase)")
r_b3 = brute_force_attack("abc", max_length=4, report_interval=999)

print("\n[Test 4] Target = 'ab1'  (length 3, alphanumeric)")
r_b4 = brute_force_attack("ab1", max_length=4, report_interval=999)

print("\n[Test 5] Target = 'zzzz'  (worst case length 4)")
r_b5 = brute_force_attack("zzzz", max_length=4, report_interval=5)

# ── TASK C – Manual benchmark table (max_length=4 for speed) ─────────
sep("TASK C – Performance Benchmark (5 Passwords)")

pw_suite = [
    ("password", "common dictionary word"),
    ("abc",      "short alphabetic"),
    ("dragon",   "dictionary word, rank #7"),
    ("qwerty",   "dictionary word, rank #5"),
    ("zz9",      "not in dict, short brute"),
]

results = []
print(f"\n{'Password':<12} {'Note':<30} {'Method':<22} {'Found':<7} {'Attempts':>10} {'Time(s)':>9}")
print("-" * 96)

for pw, note in pw_suite:
    d = dictionary_attack(pw, WORDLIST)
    b = brute_force_attack(pw, max_length=4, report_interval=999)
    results.append((pw, note, d, b))
    print(f"{pw:<12} {note:<30} {'Dictionary':<22} {str(d['found']):<7} {d['attempts']:>10,} {d['elapsed']:>9.4f}")
    print(f"{'':12} {'':30} {'Brute-Force':<22} {str(b['found']):<7} {b['attempts']:>10,} {b['elapsed']:>9.4f}")
    print("-" * 96)

# ── TASK D – Module 1: Password Generator ───────────────────────────
sep("TASK D – Module 1: Secure Password Generator")

print(f"\n{'Length':<8} {'Generated Password':<30} {'Validation'}")
print("-" * 56)
for l in [8, 12, 16, 20]:
    pw = generate_password(l)
    sec, _ = validate_password(pw)
    print(f"{l:<8} {pw:<30} {'SECURE' if sec else 'INSECURE'}")

# ── TASK D – Module 2: Validator ────────────────────────────────────
sep("TASK D – Module 2: Password Validator")

cases = [
    ("hi7!",         "< 8 chars"),
    ("alllower1!",   "no uppercase"),
    ("ALLUPPER1!",   "no lowercase"),
    ("NoDigits!",    "no digits"),
    ("NoSpecial1A",  "no special chars"),
    ("password",     "blacklisted word"),
    ("aaaaaA1!",     "repeated chars (aaaaa)"),
    ("121212Ab!",    "repeating block (1212)"),
    ("Str0ng!Pass",  "SECURE – all criteria met"),
    ("Abc@1234XyZ!", "SECURE – complex"),
]

for pw, note in cases:
    sec, issues = validate_password(pw)
    print(f"\n  [{note}]")
    print(f"  Password : '{pw}'")
    print(f"  Result   : {'SECURE' if sec else 'INSECURE'}")
    for i in issues:
        print(f"    • {i}")

# ── BONUS 1 – Rule-Based Attack ──────────────────────────────────────
sep("BONUS 1 – Rule-Based Dictionary Attack")

print("\n[Test 1] Target = 'Password'  (capitalised dictionary word)")
dictionary_attack_rules("Password", WORDLIST)

print("\n[Test 2] Target = 'dragon2024!'  (suffix rule)")
dictionary_attack_rules("dragon2024!", WORDLIST)

print("\n[Test 3] Target = 'p4ssw0rd'  (l33t speak of 'password')")
dictionary_attack_rules("p4ssw0rd", WORDLIST)

print("\n[Test 4] Target = 'abc123'  (suffix '123' on 'abc')")
dictionary_attack_rules("abc123", WORDLIST)

print("\n[Test 5] Target = 'notfound!'  (not findable by any rule)")
dictionary_attack_rules("notfound!", WORDLIST)

# ── BONUS 2 – Hashed Cracking ────────────────────────────────────────
sep("BONUS 2 – Hashed Password Cracking")

h_targets = [
    ("password", "md5",    "Dictionary"),
    ("dragon",   "sha256", "Dictionary"),
    ("abc123",   "sha1",   "Dictionary"),
    ("z9",       "md5",    "Brute-Force"),
    ("abc",      "sha256", "Brute-Force"),
]

for pw, algo, method in h_targets:
    digest = _hash(pw, algo)
    print(f"\n[{method} + {algo.upper()}]  plaintext='{pw}'")
    print(f"  Hash: {digest}")
    if method == "Dictionary":
        dictionary_attack(digest, WORDLIST, hashed=True, algorithm=algo)
    else:
        brute_force_attack(digest, max_length=4, hashed=True, algorithm=algo, report_interval=999)

print("\n" + "=" * 62)
print("  ALL TESTS COMPLETE")
print("=" * 62)

sys.stdout = sys.__stdout__
OUT.close()
print("\nOutput saved to test_output.txt")
