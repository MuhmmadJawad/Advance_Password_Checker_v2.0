"""
Advanced Password Strength Checker
For authorized penetration testing and security assessment use only.

Features:
- Entropy calculation (Shannon & NIST)
- Pattern detection (keyboard walks, repetitions, sequences)
- Common password dictionary matching
- Leet-speak substitution detection
- Character set composition analysis
- NIST SP 800-63B compliance scoring
- Real-time feedback with actionable recommendations
"""

import re
import math
import hashlib
import argparse
import sys
from typing import Tuple, List, Dict, Optional

# ──────────────────────────────────────────────────────────────────────────────
# COMMON PASSWORDS (top 10,000 from known breaches - truncated to 200 for demo)
# In a real deployment, load from rockyou.txt or HaveIBeenPwned API
# ──────────────────────────────────────────────────────────────────────────────
_COMMON_PASSWORDS = {
    "123456", "password", "12345678", "qwerty", "123456789", "12345", "1234",
    "111111", "1234567", "sunshine", "qwerty123", "iloveyou", "princess",
    "admin", "welcome", "666666", "abc123", "football", "123123", "monkey",
    "654321", "!@#$%^&*", "charlie", "aa123456", "donald", "password1",
    "qwerty12345", "1234567890", "letmein", "dragon", "baseball", "adobe123",
    "ashley", "michael", "shadow", "master", "thomas", "donald123",
    "jennifer", "joshua", "batman", "solo", "starwars", "trustno1",
    "hunter", "ranger", "george", "andrew", "passw0rd", "password123",
    "zaq1zaq1", "qwerty123456", "1q2w3e4r", "qwertyuiop", "pass1234",
    "123456789a", "987654321", "qwerty1", "qazwsx", "qwerty1234",
}

# ──────────────────────────────────────────────────────────────────────────────
# KEYBOARD WALK PATTERNS (adjacent keys on QWERTY)
# ──────────────────────────────────────────────────────────────────────────────
_KEYBOARD_ROWS = [
    set("qwertyuiop[]"),
    set("asdfghjkl;'"),
    set("zxcvbnm,./"),
    set("QWERTYUIOP{}"),
    set("ASDFGHJKL:\""),
    set("ZXCVBNM<>?"),
]

_NUMBER_PAD_WALKS = {
    "147", "741", "258", "852", "369", "963", "123", "321", "456", "654",
    "789", "987", "159", "951", "357", "753", "012", "210", "0147", "0258",
    "0369", "0123", "1234", "2345", "3456", "4567", "5678", "6789",
}

# ──────────────────────────────────────────────────────────────────────────────
# LEET-SPEAK SUBSTITUTION MAP
# ──────────────────────────────────────────────────────────────────────────────
_LEET_MAP = {
    "0": "o", "1": "l", "2": "z", "3": "e", "4": "a", "5": "s",
    "6": "g", "7": "t", "8": "b", "9": "g", "@": "a", "$": "s",
    "!": "i", "+": "t", "#": "h",
}

# ──────────────────────────────────────────────────────────────────────────────
# COMMON SEQUENCES
# ──────────────────────────────────────────────────────────────────────────────
_COMMON_SEQUENCES = [
    "abcdefghijklmnopqrstuvwxyz",
    "zyxwvutsrqponmlkjihgfedcba",
    "0123456789",
    "9876543210",
    "qwertyuiop", "asdfghjkl", "zxcvbnm",
    "qwertzuiopü", "asdfghjklöä", "yxcvbnm",  # QWERTZ
    "azertyuiop", "qsdfghjklm", "wxcvbn",      # AZERTY
]

_MAX_SEQUENCE_LENGTH = 6  # min chars to flag as sequence


def entropy_shannon(password: str) -> float:
    """Shannon entropy in bits."""
    if not password:
        return 0.0
    freq = {}
    for c in password:
        freq[c] = freq.get(c, 0) + 1
    entropy = 0.0
    length = len(password)
    for count in freq.values():
        p = count / length
        entropy -= p * math.log2(p)
    return entropy * length


def entropy_nist(password: str) -> float:
    """
    NIST SP 800-63B entropy estimation:
    First 8 chars: 4 bits each
    Next 8 chars:  2 bits each
    Beyond 16:     1.5 bits each
    Bonus for mixed case, digits, symbols.
    """
    length = len(password)
    if length == 0:
        return 0.0

    bits = 0.0
    if length <= 8:
        bits = length * 4
    elif length <= 16:
        bits = 8 * 4 + (length - 8) * 2
    else:
        bits = 8 * 4 + 8 * 2 + (length - 16) * 1.5

    # Complexity bonuses
    if re.search(r'[a-z]', password) and re.search(r'[A-Z]', password):
        bits += 6
    if re.search(r'\d', password):
        bits += 6
    if re.search(r'[^a-zA-Z0-9]', password):
        bits += 8

    # Penalty for common patterns
    if _is_keyboard_walk(password):
        bits -= 20
    if _is_repeating_pattern(password):
        bits -= 15
    if _is_sequence(password):
        bits -= 10

    return max(bits, 0.0)


def _is_keyboard_walk(password: str) -> bool:
    """Detect simple adjacent-key walks (e.g. 'qwerty', '1qaz2wsx')."""
    if len(password) < 4:
        return False
    lower = password.lower()
    # Check if whole password exists in any keyboard row
    for row in _KEYBOARD_ROWS:
        filtered = "".join(c for c in lower if c in row)
        if len(filtered) >= 4 and filtered in lower:
            return True
    # Check number pad walks
    for walk in _NUMBER_PAD_WALKS:
        if walk in password:
            return True
    return False


def _is_repeating_pattern(password: str) -> bool:
    """Detect repeated characters and common repeats like 'aaa', 'abab'."""
    # Repeated same char 3+
    if re.search(r'(.)\1{2,}', password):
        return True
    # Repeated substrings (e.g. 'abcabc', '123123')
    for i in range(1, min(len(password) // 2, 6) + 1):
        pattern = password[:i]
        if password == pattern * (len(password) // i):
            return True
    return False


def _is_sequence(password: str) -> bool:
    """Detect sequential patterns like 'abcdef', '987654'."""
    if len(password) < 4:
        return False
    lower = password.lower()
    for seq in _COMMON_SEQUENCES:
        for i in range(len(seq) - _MAX_SEQUENCE_LENGTH + 1):
            sub = seq[i:i + _MAX_SEQUENCE_LENGTH]
            if sub in lower:
                return True
    return False


def _reverse_leet(word: str) -> str:
    """Convert leet-speak characters back to normal characters."""
    return "".join(_LEET_MAP.get(c, c) for c in word)


def _is_common_password(password: str) -> bool:
    """Check against common password list with leet-speak normalization."""
    if password.lower() in _COMMON_PASSWORDS:
        return True
    # Check leet-reversed version
    reversed_leet = _reverse_leet(password.lower())
    if reversed_leet in _COMMON_PASSWORDS:
        return True
    return False


def character_set_stats(password: str) -> Dict[str, int]:
    """Return counts of character types in the password."""
    return {
        "lowercase": len(re.findall(r'[a-z]', password)),
        "uppercase": len(re.findall(r'[A-Z]', password)),
        "digits":    len(re.findall(r'\d', password)),
        "symbols":   len(re.findall(r'[^a-zA-Z0-9]', password)),
        "total":     len(password),
    }


def evaluate_password(password: str) -> dict:
    """
    Full password strength evaluation.
    Returns a dict with all metrics, score (0-100), and recommendations.
    """
    result = {}
    result["length"] = len(password)
    result["charset"] = character_set_stats(password)

    # Character set diversity
    char_types = sum(1 for v in result["charset"].values() if v > 0 and v != "total")
    result["character_set_diversity"] = char_types

    # Entropy
    result["entropy_shannon"] = round(entropy_shannon(password), 2)
    result["entropy_nist"] = round(entropy_nist(password), 2)

    # Pattern detection
    result["is_keyboard_walk"] = _is_keyboard_walk(password)
    result["is_repeating"] = _is_repeating_pattern(password)
    result["is_sequence"] = _is_sequence(password)
    result["is_common"] = _is_common_password(password)

    # ★ Core strength score (0-100)
    score = 0.0
    issues = []

    if result["length"] >= 12:
        score += 20
    elif result["length"] >= 8:
        score += 10
    else:
        issues.append("Password is too short (< 8 characters)")

    # Character diversity bonus
    score += min(char_types * 10, 30)

    # Entropy bonus (Shannon)
    if result["entropy_shannon"] >= 60:
        score += 20
    elif result["entropy_shannon"] >= 40:
        score += 10
    elif result["entropy_shannon"] >= 20:
        score += 5

    # NIST entropy consideration
    if result["entropy_nist"] >= 60:
        score += 10
    elif result["entropy_nist"] >= 40:
        score += 5

    # Penalties
    if result["is_common"]:
        score -= 40
        issues.append("Password is in common/breach dictionary")
    if result["is_keyboard_walk"]:
        score -= 20
        issues.append("Contains keyboard walk pattern")
    if result["is_repeating"]:
        score -= 15
        issues.append("Contains repeating pattern")
    if result["is_sequence"]:
        score -= 10
        issues.append("Contains sequential pattern")

    # Bonus: no clear patterns AND good length
    if not any([result["is_common"], result["is_keyboard_walk"],
                result["is_repeating"], result["is_sequence"]]) and result["length"] >= 12:
        score += 10

    result["score"] = max(0, min(100, round(score, 1)))

    # Strength label
    if result["score"] >= 80:
        result["strength"] = "Very Strong"
        result["color"] = "green"
    elif result["score"] >= 60:
        result["strength"] = "Strong"
        result["color"] = "light_green"
    elif result["score"] >= 40:
        result["strength"] = "Moderate"
        result["color"] = "yellow"
    elif result["score"] >= 20:
        result["strength"] = "Weak"
        result["color"] = "orange"
    else:
        result["strength"] = "Very Weak"
        result["color"] = "red"

    # Recommendations
    recommendations = []
    if result["length"] < 12:
        recommendations.append(f"Increase length to at least 12 characters (currently {result['length']})")

    if char_types < 4:
        missing = []
        if result["charset"]["lowercase"] == 0:
            missing.append("lowercase")
        if result["charset"]["uppercase"] == 0:
            missing.append("uppercase")
        if result["charset"]["digits"] == 0:
            missing.append("digits")
        if result["charset"]["symbols"] == 0:
            missing.append("symbols")
        if missing:
            recommendations.append(f"Add characters from: {', '.join(missing)}")

    if result["is_common"]:
        recommendations.append("Avoid any password found in breach dictionaries")
    if result["is_keyboard_walk"]:
        recommendations.append("Remove adjacent keyboard patterns (e.g. 'qwerty', '1qaz')")
    if result["is_repeating"]:
        recommendations.append("Avoid repeated characters or patterns (e.g. 'aaa', 'abcabc')")
    if result["is_sequence"]:
        recommendations.append("Avoid sequential patterns (e.g. '123456', 'abcdef')")

    if not recommendations:
        recommendations.append("Password meets all basic strength criteria")

    result["recommendations"] = recommendations
    result["issues"] = issues

    # Estimated crack time (rough, offline GPU @ 100B hashes/sec for NTLM)
    crack_time_seconds = 0
    char_space = 0
    if result["charset"]["lowercase"] > 0:
        char_space += 26
    if result["charset"]["uppercase"] > 0:
        char_space += 26
    if result["charset"]["digits"] > 0:
        char_space += 10
    if result["charset"]["symbols"] > 0:
        char_space += 33

    if char_space > 0:
        combinations = char_space ** result["length"]
        # Rough estimate: 100 billion guesses/sec for NTLM on modern GPU
        crack_time_seconds = combinations / 100e9
        # Pattern-aware reduction
        if result["is_common"]:
            crack_time_seconds = 1  # cracked instantly from dictionary
        elif result["is_keyboard_walk"] or result["is_sequence"]:
            crack_time_seconds /= 10000

    result["crack_time_seconds"] = crack_time_seconds
    result["crack_time_human"] = _humanize_time(crack_time_seconds)

    return result


def _humanize_time(seconds: float) -> str:
    """Convert seconds to human-readable timeframe."""
    if seconds < 1:
        return "instantly"
    if seconds < 60:
        return f"{seconds:.1f} seconds"
    minutes = seconds / 60
    if minutes < 60:
        return f"{minutes:.1f} minutes"
    hours = minutes / 60
    if hours < 24:
        return f"{hours:.1f} hours"
    days = hours / 24
    if days < 30:
        return f"{days:.1f} days"
    if days < 365:
        months = days / 30
        return f"{months:.1f} months"
    years = days / 365
    if years < 100:
        return f"{years:.1f} years"
    return "centuries"


def _colorize(text: str, color: str) -> str:
    """ANSI color wrapper for terminal output."""
    codes = {
        "red":        "\033[91m",
        "green":      "\033[92m",
        "yellow":     "\033[93m",
        "orange":     "\033[38;5;208m",
        "light_green": "\033[92m",
        "bold":       "\033[1m",
        "reset":      "\033[0m",
    }
    return f"{codes.get(color, '')}{text}{codes['reset']}"


def pretty_print(result: dict) -> None:
    """Formatted terminal output."""
    strength_color = result["color"]
    print("\n" + "=" * 60)
    print(f"  PASSWORD STRENGTH ASSESSMENT")
    print("=" * 60)
    print(f"  Score:        {_colorize(f'{result['score']}/100', strength_color)}")
    print(f"  Strength:     {_colorize(result['strength'], strength_color)}")
    print(f"  Length:       {result['length']} characters")
    print(f"  Character Set: {result['charset']['lowercase']} lower, {result['charset']['uppercase']} upper, "
          f"{result['charset']['digits']} digits, {result['charset']['symbols']} symbols")
    print(f"  Diversity:    {result['character_set_diversity']}/4 character types")
    print(f"  Shannon Entropy:  {result['entropy_shannon']} bits")
    print(f"  NIST Entropy:     {result['entropy_nist']} bits")
    print(f"  Est. Crack Time:  {result['crack_time_human']}")
    print("-" * 60)

    print(f"  Patterns Detected:")
    for check in ["is_common", "is_keyboard_walk", "is_repeating", "is_sequence"]:
        label = check.replace("is_", "").replace("_", " ").title()
        val = result[check]
        icon = _colorize("⚠ DETECTED", "red") if val else _colorize("✓ None", "green")
        print(f"    {label:20s} {icon}")

    if result["issues"]:
        print(f"\n  {_colorize('Issues:', 'red')}")
        for issue in result["issues"]:
            print(f"    • {issue}")

    print(f"\n  {_colorize('Recommendations:', 'yellow')}")
    for rec in result["recommendations"]:
        print(f"    → {rec}")

    print("=" * 60 + "\n")


# ──────────────────────────────────────────────────────────────────────────────
# BATCH MODE
# ──────────────────────────────────────────────────────────────────────────────
def batch_check(input_file: str, output_file: Optional[str] = None) -> List[dict]:
    """Read passwords from a file (one per line) and evaluate each."""
    results = []
    try:
        with open(input_file, 'r', encoding='utf-8', errors='ignore') as f:
            passwords = [line.strip() for line in f if line.strip()]
    except FileNotFoundError:
        print(f"[-] File not found: {input_file}")
        sys.exit(1)

    print(f"[*] Checking {len(passwords)} passwords...")
    for pwd in passwords:
        res = evaluate_password(pwd)
        results.append(res)

    if output_file:
        with open(output_file, 'w', encoding='utf-8') as f:
            f.write("Password,Score,Strength,Length,CrackTime\n")
            for pwd, res in zip(passwords, results):
                f.write(f"{pwd},{res['score']},{res['strength']},{res['length']},{res['crack_time_human']}\n")
        print(f"[+] Results written to {output_file}")

    return results


# ──────────────────────────────────────────────────────────────────────────────
# CLI ENTRY POINT
# ──────────────────────────────────────────────────────────────────────────────
def main():
    parser = argparse.ArgumentParser(
        description="Advanced Password Strength Checker — Authorized Security Testing",
        formatter_class=argparse.RawDescriptionHelpFormatter,
        epilog="""
Examples:
  python3 passcheck.py                         # Interactive mode
  python3 passcheck.py -p "MyP@ssw0rd!"       # Check a single password
  python3 passcheck.py -p "P@ssw0rd" --quiet   # Quiet mode
  python3 passcheck.py -f passwords.txt        # Batch check from file
  python3 passcheck.py -f passwords.txt -o results.csv
        """
    )
    parser.add_argument("-p", "--password", help="Password to check (omit for interactive prompt)")
    parser.add_argument("-f", "--file", help="File containing passwords (one per line)")
    parser.add_argument("-o", "--output", help="Output CSV file for batch results")
    parser.add_argument("-q", "--quiet", action="store_true", help="Minimal output (score only)")
    args = parser.parse_args()

    # ── Batch mode ──
    if args.file:
        batch_check(args.file, args.output)
        return

    # ── Single password mode ──
    password = args.password
    if not password:
        import getpass
        password = getpass.getpass("Enter password to assess: ")

    result = evaluate_password(password)

    if args.quiet:
        print(f"{result['score']}/100 - {result['strength']}")
    else:
        pretty_print(result)


if __name__ == "__main__":
    main()