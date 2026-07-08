# Advanced Password Strength Checker v2.0

Python CLI tool for authorized security assessment of password strength.

## Features
- Shannon & NIST SP 800-63B entropy calculation
- Pattern detection: keyboard walks, repetitions, sequences
- Common password / breach dictionary matching (with leet-speak normalization)
- Character set composition analysis
- Score (0–100), strength rating, and estimated crack time
- Actionable recommendations
- Single, interactive, and batch (CSV) modes

## Requirements
Python 3.7+, no external dependencies.

## Usage
```bash
python3 Advance_Password_checker_v2_0.py                     # interactive
python3 Advance_Password_checker_v2_0.py -p "MyP@ssw0rd!"     # single password
python3 Advance_Password_checker_v2_0.py -p "P@ssw0rd" -q     # quiet (score only)
python3 Advance_Password_checker_v2_0.py -f passwords.txt     # batch check
python3 Advance_Password_checker_v2_0.py -f passwords.txt -o results.csv
```

## CLI Options
| Flag | Description |
|------|-------------|
| `-p, --password` | Password to check |
| `-f, --file` | File of passwords, one per line |
| `-o, --output` | CSV output path for batch results |
| `-q, --quiet` | Print only score/strength |

## Notes
- Bundled common-password list is a small demo set — swap in `rockyou.txt` or HaveIBeenPwned for production use.
- Crack-time estimate assumes offline GPU attack (~100B hashes/sec, NTLM).

## Disclaimer
For authorized penetration testing and security assessment only.
