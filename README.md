# Password Strength Analyzer

A Python CLI tool that evaluates password security using character complexity rules, Shannon-style bit entropy calculation, common breach dictionary checks, cryptographically secure password generation, and salted SHA-256 history tracking via SQLite.

## Features
- **Length & Complexity Scoring:** Evaluates character length, uppercase/lowercase mix, digits, and special symbols.
- **Uniqueness & Pattern Detection:** Flags common passwords, repeated characters, and sequential/keyboard patterns.
- **Information Entropy Calculation:** Computes password entropy in bits ($E = L \times \log_2(R)$).
- **Cryptographic Password Suggestions:** Generates strong 16-character alternatives using Python's `secrets` module.
- **Reuse Prevention (SQLite + SHA-256):** Stores salted SHA-256 password hashes in a local SQLite database (`password_history.db`) without ever storing plaintext passwords.

## How to Run
No external dependencies are required—only Python 3.8+ standard libraries.

```bash
python analyzer.py