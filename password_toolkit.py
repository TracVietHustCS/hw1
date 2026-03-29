"""
Password Cracking & Security Toolkit
Homework 1 - Analysis and Implementation of Password Cracking Methodologies

Covers:
  Task A  - Dictionary Attack
  Task B  - Brute-Force Attack
  Task C  - Performance Benchmarking
  Task D  - Password Generator & Validator
  Bonus 1 - Rule-Based Attack Enhancement
  Bonus 2 - Hashed Password Cracking (MD5 / SHA-1 / SHA-256)
"""

import itertools
import hashlib
import secrets
import string
import time
import sys
import re
from pathlib import Path

# ---------------------------------------------------------------------------
# Constants
# ---------------------------------------------------------------------------

LOWERCASE  = string.ascii_lowercase          # a-z
DIGITS     = string.digits                   # 0-9
UPPERCASE  = string.ascii_uppercase          # A-Z
SPECIAL    = "!@#$%^&*()_+"

BRUTE_CHARSET = LOWERCASE + DIGITS           # default brute-force charset

COMMON_PASSWORDS_BLACKLIST = {
    "12345678", "password", "qwerty", "123456789", "11111111",
    "iloveyou", "admin", "welcome", "monkey", "dragon",
    "letmein", "baseball", "football", "master", "abc123",
    "password1", "superman", "batman", "trustno1", "sunshine",
}

# ---------------------------------------------------------------------------
# Utility helpers
# ---------------------------------------------------------------------------

def _hash(text: str, algorithm: str) -> str:
    """Return hex digest of *text* using the chosen hash algorithm."""
    algo = algorithm.lower().replace("-", "")
    h = hashlib.new(algo)
    h.update(text.encode())
    return h.hexdigest()


def _now() -> float:
    return time.perf_counter()


# ---------------------------------------------------------------------------
# Task A – Dictionary Attack
# ---------------------------------------------------------------------------

def dictionary_attack(
    target: str,
    wordlist_path: str,
    *,
    hashed: bool = False,
    algorithm: str = "md5",
) -> dict:
    """
    Iterate through *wordlist_path* line-by-line (buffered I/O) and compare
    each word against *target*.

    Parameters
    ----------
    target       : plaintext password OR hex hash string (when hashed=True)
    wordlist_path: path to a .txt dictionary file
    hashed       : if True, hash every candidate before comparing
    algorithm    : hash algorithm used when hashed=True

    Returns a result dict with keys: found, password, attempts, elapsed
    """
    path = Path(wordlist_path)
    if not path.is_file():
        print(f"[!] Dictionary file not found: {wordlist_path}")
        return {"found": False, "password": None, "attempts": 0, "elapsed": 0.0}

    attempts = 0
    start    = _now()

    # Normalise target for hashed mode
    target_cmp = target.lower() if hashed else target

    with path.open("r", encoding="utf-8", errors="ignore", buffering=65536) as fh:
        for line in fh:
            word = line.rstrip("\n\r")
            attempts += 1
            candidate = _hash(word, algorithm) if hashed else word
            if candidate == target_cmp:
                elapsed = _now() - start
                print(f"[+] Password FOUND: '{word}'  |  attempts={attempts:,}  |  time={elapsed:.4f}s")
                return {"found": True, "password": word, "attempts": attempts, "elapsed": elapsed}

    elapsed = _now() - start
    print(f"[-] Password NOT found.  |  attempts={attempts:,}  |  time={elapsed:.4f}s")
    return {"found": False, "password": None, "attempts": attempts, "elapsed": elapsed}


# ---------------------------------------------------------------------------
# Bonus 1 – Rule-Based Attack (augments dictionary attack)
# ---------------------------------------------------------------------------

_L33T_MAP = str.maketrans("aeiost", "43!057")   # simple leet substitutions

def _apply_rules(word: str):
    """
    Yield the original word plus common rule-based variants:
      - l33t speak
      - first-letter capitalisation
      - alternating caps
      - common year / symbol suffixes
    """
    yield word                                          # original
    yield word.capitalize()                            # First letter upper
    yield word.upper()                                 # ALL UPPER
    # Alternating caps: hElLo
    yield "".join(c.upper() if i % 2 == 0 else c.lower() for i, c in enumerate(word))
    # L33t speak
    yield word.translate(_L33T_MAP)
    yield word.capitalize().translate(_L33T_MAP)
    # Common suffixes
    for suffix in ("1", "123", "!", "2024", "2023", "2025", "!!", "#1"):
        yield word + suffix
        yield word.capitalize() + suffix
    # Common prefixes
    for prefix in ("1", "the", "my"):
        yield prefix + word


def dictionary_attack_rules(
    target: str,
    wordlist_path: str,
    *,
    hashed: bool = False,
    algorithm: str = "md5",
) -> dict:
    """
    Rule-enhanced dictionary attack: applies transformation rules to every
    word in the wordlist before comparing.
    """
    path = Path(wordlist_path)
    if not path.is_file():
        print(f"[!] Dictionary file not found: {wordlist_path}")
        return {"found": False, "password": None, "attempts": 0, "elapsed": 0.0}

    attempts = 0
    start    = _now()
    target_cmp = target.lower() if hashed else target

    with path.open("r", encoding="utf-8", errors="ignore", buffering=65536) as fh:
        for line in fh:
            base = line.rstrip("\n\r")
            for variant in _apply_rules(base):
                attempts += 1
                candidate = _hash(variant, algorithm) if hashed else variant
                if candidate == target_cmp:
                    elapsed = _now() - start
                    print(f"[+] Password FOUND (rules): '{variant}' (base='{base}')  |  attempts={attempts:,}  |  time={elapsed:.4f}s")
                    return {"found": True, "password": variant, "attempts": attempts, "elapsed": elapsed}

    elapsed = _now() - start
    print(f"[-] Password NOT found (rules).  |  attempts={attempts:,}  |  time={elapsed:.4f}s")
    return {"found": False, "password": None, "attempts": attempts, "elapsed": elapsed}


# ---------------------------------------------------------------------------
# Task B – Brute-Force Attack
# ---------------------------------------------------------------------------

def brute_force_attack(
    target: str,
    *,
    max_length: int = 6,
    charset: str = BRUTE_CHARSET,
    hashed: bool = False,
    algorithm: str = "md5",
    report_interval: float = 1.0,
) -> dict:
    """
    Exhaustive key-space search.

    Starts at length 1 and grows up to *max_length*, generating every
    possible string from *charset*.  Prints an "attempts/sec" counter
    every *report_interval* seconds.

    Parameters
    ----------
    target          : plaintext OR hex hash (when hashed=True)
    max_length      : upper bound on candidate length (prevents infinite run)
    charset         : character set to draw from
    hashed          : hash each candidate before comparing
    algorithm       : hash algorithm when hashed=True
    report_interval : seconds between progress reports
    """
    target_cmp   = target.lower() if hashed else target
    attempts     = 0
    start        = _now()
    last_report  = start

    print(f"[*] Brute-force started | charset={len(charset)} chars | max_len={max_length}")

    for length in range(1, max_length + 1):
        print(f"[*] Trying length {length} …")
        for combo in itertools.product(charset, repeat=length):
            candidate_plain = "".join(combo)
            attempts += 1

            # Progress report
            now = _now()
            if now - last_report >= report_interval:
                rate = attempts / (now - start) if (now - start) > 0 else 0
                print(f"    attempts={attempts:,}  |  {rate:,.0f} attempts/sec  |  last='{candidate_plain}'")
                last_report = now

            candidate = _hash(candidate_plain, algorithm) if hashed else candidate_plain
            if candidate == target_cmp:
                elapsed = now - start
                rate    = attempts / elapsed if elapsed > 0 else 0
                print(f"[+] Password FOUND: '{candidate_plain}'  |  attempts={attempts:,}  |  time={elapsed:.4f}s  |  {rate:,.0f}/s")
                return {"found": True, "password": candidate_plain, "attempts": attempts, "elapsed": elapsed}

    elapsed = _now() - start
    print(f"[-] Password NOT found within max_length={max_length}.  |  attempts={attempts:,}  |  time={elapsed:.4f}s")
    return {"found": False, "password": None, "attempts": attempts, "elapsed": elapsed}


# ---------------------------------------------------------------------------
# Task C – Performance Benchmarking
# ---------------------------------------------------------------------------

def benchmark(wordlist_path: str, test_passwords: list[str] | None = None) -> None:
    """
    Run both attacks against a suite of test passwords and print a
    comparison table.

    The suite covers easy → hard passwords to demonstrate the trade-offs.
    """
    if test_passwords is None:
        test_passwords = [
            "cat",          # very short, in any wordlist
            "abc",          # brute-force trivial
            "password",     # classic dictionary hit
            "hello123",     # dictionary + digit suffix
            "zzz9",         # short, unlikely in dictionary
        ]

    print("\n" + "=" * 72)
    print("PERFORMANCE BENCHMARK")
    print("=" * 72)
    header = f"{'Password':<14} {'Method':<20} {'Found':<7} {'Attempts':>12} {'Time (s)':>10}"
    print(header)
    print("-" * 72)

    for pw in test_passwords:
        # Dictionary
        d_res = dictionary_attack(pw, wordlist_path)
        print(
            f"{pw:<14} {'Dictionary':<20} {str(d_res['found']):<7} "
            f"{d_res['attempts']:>12,} {d_res['elapsed']:>10.4f}"
        )

        # Brute-force (cap at length 6 for benchmark speed)
        b_res = brute_force_attack(pw, max_length=6, report_interval=999)
        print(
            f"{pw:<14} {'Brute-Force':<20} {str(b_res['found']):<7} "
            f"{b_res['attempts']:>12,} {b_res['elapsed']:>10.4f}"
        )
        print("-" * 72)

    print("=" * 72 + "\n")


# ---------------------------------------------------------------------------
# Task D – Password Generator & Validator
# ---------------------------------------------------------------------------

def generate_password(length: int = 16) -> str:
    """
    Generate a cryptographically secure password using the `secrets` module.

    Guarantees at least one character from each of the four categories:
    lowercase, uppercase, digits, special characters.

    Parameters
    ----------
    length : total password length (minimum 8)
    """
    if length < 8:
        raise ValueError("Password length must be at least 8.")

    all_chars = LOWERCASE + UPPERCASE + DIGITS + SPECIAL

    # Guarantee one character from each category
    required = [
        secrets.choice(LOWERCASE),
        secrets.choice(UPPERCASE),
        secrets.choice(DIGITS),
        secrets.choice(SPECIAL),
    ]
    rest = [secrets.choice(all_chars) for _ in range(length - 4)]
    pool = required + rest

    # Shuffle in-place using secrets for unbiased permutation
    for i in range(len(pool) - 1, 0, -1):
        j = secrets.randbelow(i + 1)
        pool[i], pool[j] = pool[j], pool[i]

    return "".join(pool)


def _has_repeated_pattern(password: str) -> bool:
    """Return True if the password contains aaaaa-style or 121212-style patterns."""
    # 4+ repeated characters
    if re.search(r"(.)\1{3,}", password):
        return True
    # Repeating 2-char block 3+ times, e.g. 121212
    if re.search(r"(.{2,})\1{2,}", password):
        return True
    return False


def validate_password(password: str) -> tuple[bool, list[str]]:
    """
    Evaluate a password against security criteria.

    Returns (is_secure: bool, reasons: list[str])
    where *reasons* lists every criterion that failed.
    """
    issues: list[str] = []

    if len(password) < 8:
        issues.append("Too short (minimum 8 characters).")
    if not re.search(r"[a-z]", password):
        issues.append("Missing lowercase letters.")
    if not re.search(r"[A-Z]", password):
        issues.append("Missing uppercase letters.")
    if not re.search(r"\d", password):
        issues.append("Missing digits.")
    if not re.search(r"[!@#$%^&*()_+]", password):
        issues.append("Missing special characters.")
    if password.lower() in COMMON_PASSWORDS_BLACKLIST:
        issues.append("Password found in common-password blacklist.")
    if _has_repeated_pattern(password):
        issues.append("Contains predictable repeated pattern (e.g. 'aaaa' or '121212').")

    return (len(issues) == 0, issues)


# ---------------------------------------------------------------------------
# CLI – interactive menu
# ---------------------------------------------------------------------------

def _prompt(msg: str, default: str = "") -> str:
    val = input(msg).strip()
    return val if val else default


def _print_header():
    print("""
╔══════════════════════════════════════════════════════╗
║        Password Cracking & Security Toolkit          ║
║  Task A/B/C/D + Bonus 1 (Rules) + Bonus 2 (Hashes)  ║
╚══════════════════════════════════════════════════════╝""")


def _menu_attack():
    """Sub-menu for the attack modules."""
    print("\n--- Attack Modules ---")
    print("  1. Dictionary Attack          (Task A)")
    print("  2. Dictionary Attack + Rules  (Bonus 1)")
    print("  3. Brute-Force Attack         (Task B)")
    print("  4. Back")
    choice = _prompt("Select: ")

    wordlist = ""
    hashed   = False
    algo     = "md5"

    if choice in ("1", "2"):
        wordlist = _prompt("Wordlist path [dictionary.txt]: ", "dictionary.txt")
        hashed   = _prompt("Compare as hash? (y/N): ", "n").lower() == "y"
        if hashed:
            algo = _prompt("Algorithm (md5/sha1/sha256) [md5]: ", "md5")

    if choice == "1":
        target = _prompt("Target password/hash: ")
        dictionary_attack(target, wordlist, hashed=hashed, algorithm=algo)

    elif choice == "2":
        target = _prompt("Target password/hash: ")
        dictionary_attack_rules(target, wordlist, hashed=hashed, algorithm=algo)

    elif choice == "3":
        target     = _prompt("Target password/hash: ")
        max_len    = int(_prompt("Max length [6]: ", "6"))
        charset_ch = _prompt("Charset — (1) lowercase+digits  (2) +uppercase  (3) +special [1]: ", "1")
        charset    = BRUTE_CHARSET
        if charset_ch == "2":
            charset += UPPERCASE
        elif charset_ch == "3":
            charset += UPPERCASE + SPECIAL
        hashed = _prompt("Compare as hash? (y/N): ", "n").lower() == "y"
        if hashed:
            algo = _prompt("Algorithm (md5/sha1/sha256) [md5]: ", "md5")
        brute_force_attack(target, max_length=max_len, charset=charset, hashed=hashed, algorithm=algo)


def _menu_benchmark():
    wordlist = _prompt("Wordlist path [dictionary.txt]: ", "dictionary.txt")
    custom   = _prompt("Use custom passwords? (y/N): ", "n").lower() == "y"
    pws      = None
    if custom:
        raw = _prompt("Enter passwords separated by spaces: ")
        pws = raw.split()
    benchmark(wordlist, pws)


def _menu_generator():
    length = int(_prompt("Password length [16]: ", "16"))
    pw     = generate_password(length)
    print(f"\n[+] Generated password: {pw}")
    secure, issues = validate_password(pw)
    print(f"    Validation: {'SECURE' if secure else 'INSECURE'}")


def _menu_validator():
    pw = _prompt("Enter password to validate: ")
    secure, issues = validate_password(pw)
    if secure:
        print("[+] SECURE – password passes all criteria.")
    else:
        print("[!] INSECURE – password failed the following checks:")
        for issue in issues:
            print(f"    • {issue}")


def _menu_hash_demo():
    """Quick helper: hash a plaintext so users can test Bonus 2."""
    text = _prompt("Plaintext to hash: ")
    algo = _prompt("Algorithm (md5/sha1/sha256) [sha256]: ", "sha256")
    print(f"[+] {algo.upper()}: {_hash(text, algo)}")


def main():
    _print_header()
    while True:
        print("\n=== Main Menu ===")
        print("  1. Attack Modules  (Dictionary / Brute-Force)")
        print("  2. Benchmark       (Task C)")
        print("  3. Generate Secure Password  (Task D - Module 1)")
        print("  4. Validate Password         (Task D - Module 2)")
        print("  5. Hash a plaintext          (utility for Bonus 2)")
        print("  0. Exit")
        choice = _prompt("Select: ")

        if   choice == "1": _menu_attack()
        elif choice == "2": _menu_benchmark()
        elif choice == "3": _menu_generator()
        elif choice == "4": _menu_validator()
        elif choice == "5": _menu_hash_demo()
        elif choice == "0":
            print("Goodbye.")
            sys.exit(0)
        else:
            print("[!] Invalid option.")


if __name__ == "__main__":
    main()
