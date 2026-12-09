import hashlib
import math
import re
import secrets
import sqlite3
import string
from datetime import datetime

DB_NAME = "password_history.db"

COMMON_PASSWORDS = {
    "123456", "password", "12345678", "qwerty", "123456789", "12345",
    "1234", "111111", "1234567", "dragon", "123123", "baseball",
    "abc123", "football", "monkey", "letmein", "shadow", "master",
    "666666", "qwertyuiop", "123321", "mustang", "1234567890",
    "michael", "654321", "superman", "1qaz2wsx", "7777777", "fuckyou",
    "121212", "000000", "qazwsx", "123qwe", "killer", "trustno1",
    "jordan", "jennifer", "zxcvbnm", "asdfgh", "hunter", "buster",
    "soccer", "harley", "batman", "andrew", "tigger", "sunshine",
    "iloveyou", "2000", "charlie", "robert", "thomas", "hockey",
    "ranger", "daniel", "starwars", "klaster", "112233", "george",
    "computer", "michelle", "jessica", "pepper", "1111", "zxcvbn",
    "555555", "11111111", "131313", "freedom", "777777", "pass",
    "maggie", "159753", "aaaaaa", "ginger", "princess", "joshua",
    "cheese", "amanda", "summer", "love", "ashley", "nicole", "chelsea",
    "biteme", "matthew", "access", "yankees", "987654321", "dallas",
    "austin", "thunder", "taylor", "matrix", "admin", "welcome"
}


def init_db():
    """Initialize SQLite database to store salted SHA-256 password hashes."""
    conn = sqlite3.connect(DB_NAME)
    cursor = conn.cursor()
    cursor.execute("""
        CREATE TABLE IF NOT EXISTS password_history (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            salt TEXT NOT NULL,
            password_hash TEXT NOT NULL,
            created_at TEXT NOT NULL
        )
    """)
    conn.commit()
    conn.close()


def hash_password(password: str, salt: str) -> str:
    """Generate a cryptographic SHA-256 hash using a salt."""
    salted_input = (salt + password).encode("utf-8")
    return hashlib.sha256(salted_input).hexdigest()


def is_password_reused(password: str) -> bool:
    """Check if the password matches any previously stored hash in the database."""
    conn = sqlite3.connect(DB_NAME)
    cursor = conn.cursor()
    cursor.execute("SELECT salt, password_hash FROM password_history")
    records = cursor.fetchall()
    conn.close()

    for salt, stored_hash in records:
        if secrets.compare_digest(hash_password(password, salt), stored_hash):
            return True
    return False


def save_password_to_history(password: str):
    """Store a newly accepted password securely as a salted SHA-256 hash."""
    salt = secrets.token_hex(16)
    pwd_hash = hash_password(password, salt)
    timestamp = datetime.now().isoformat(timespec="seconds")

    conn = sqlite3.connect(DB_NAME)
    cursor = conn.cursor()
    cursor.execute(
        "INSERT INTO password_history (salt, password_hash, created_at) VALUES (?, ?, ?)",
        (salt, pwd_hash, timestamp),
    )
    conn.commit()
    conn.close()


def calculate_entropy(password: str) -> float:
    """Calculate password information entropy in bits: E = L * log2(R)."""
    pool_size = 0
    if re.search(r"[a-z]", password):
        pool_size += 26
    if re.search(r"[A-Z]", password):
        pool_size += 26
    if re.search(r"[0-9]", password):
        pool_size += 10
    if re.search(r"[^a-zA-Z0-9]", password):
        pool_size += 32

    if pool_size == 0 or len(password) == 0:
        return 0.0
    return round(len(password) * math.log2(pool_size), 2)


def generate_strong_password(length: int = 16) -> str:
    """Generate a cryptographically secure random password."""
    alphabet = string.ascii_letters + string.digits + "!@#$%^&*()-_=+"
    while True:
        pwd = "".join(secrets.choice(alphabet) for _ in range(length))
        if (
            any(c.islower() for c in pwd)
            and any(c.isupper() for c in pwd)
            and any(c.isdigit() for c in pwd)
            and any(c in "!@#$%^&*()-_=+" for c in pwd)
        ):
            return pwd


def evaluate_password(password: str) -> dict:
    """Analyze password length, complexity, uniqueness, entropy, and reuse."""
    score = 0
    feedback = []

    # 1. Length check
    length = len(password)
    if length >= 16:
        score += 3
    elif length >= 12:
        score += 2
    elif length >= 8:
        score += 1
        feedback.append("Increase length to at least 12-16 characters.")
    else:
        feedback.append("Too short: use at least 8 characters (12+ recommended).")

    # 2. Complexity checks
    has_upper = bool(re.search(r"[A-Z]", password))
    has_lower = bool(re.search(r"[a-z]", password))
    has_digit = bool(re.search(r"\d", password))
    has_special = bool(re.search(r"[^A-Za-z0-9]", password))

    complexity_count = sum([has_upper, has_lower, has_digit, has_special])
    score += complexity_count

    if not has_upper:
        feedback.append("Add uppercase letters (A-Z).")
    if not has_lower:
        feedback.append("Add lowercase letters (a-z).")
    if not has_digit:
        feedback.append("Add numbers (0-9).")
    if not has_special:
        feedback.append("Add special characters (e.g., !@#$%^&*).")

    # 3. Uniqueness & pattern checks
    unique_chars = len(set(password))
    if length > 0 and (unique_chars / length) < 0.6:
        score -= 1
        feedback.append("Avoid excessive repeated characters.")

    if password.lower() in COMMON_PASSWORDS:
        score = 0
        feedback.append("Critical: This is a commonly leaked password.")

    if re.search(r"(012|123|234|345|456|567|678|789|abc|bcd|cde|qwerty|asdf)", password.lower()):
        score -= 1
        feedback.append("Avoid predictable keyboard or sequential patterns.")

    # 4. Database reuse check
    reused = is_password_reused(password)
    if reused:
        score = min(score, 2)
        feedback.append("Password Reuse Detected: You have used this password before.")

    entropy = calculate_entropy(password)
    score = max(0, min(score, 7))

    if score <= 2:
        rating = "Weak"
    elif score <= 4:
        rating = "Moderate"
    elif score <= 6:
        rating = "Strong"
    else:
        rating = "Very Strong"

    return {
        "rating": rating,
        "score": f"{score}/7",
        "entropy_bits": entropy,
        "reused": reused,
        "feedback": feedback,
        "suggestions": [generate_strong_password(16) for _ in range(3)],
    }


def main():
    init_db()
    print("=" * 55)
    print("         CRYPTOGRAPHIC PASSWORD STRENGTH ANALYZER")
    print("=" * 55)

    while True:
        pwd = input("\nEnter a password to evaluate (or 'q' to quit): ").strip()
        if pwd.lower() == "q":
            print("Exiting analyzer.")
            break
        if not pwd:
            print("Password cannot be empty.")
            continue

        result = evaluate_password(pwd)

        print(f"\nStrength Rating : {result['rating']} ({result['score']})")
        print(f"Entropy         : {result['entropy_bits']} bits")
        print(f"Previously Used : {'Yes' if result['reused'] else 'No'}")

        if result["feedback"]:
            print("\nRecommendations:")
            for item in result["feedback"]:
                print(f"  - {item}")

        if result["rating"] in ("Weak", "Moderate") or result["reused"]:
            print("\nStronger Alternatives:")
            for idx, suggestion in enumerate(result["suggestions"], 1):
                print(f"  {idx}. {suggestion}")
        else:
            save_choice = input("\nSave this password hash to history DB? (y/n): ").strip().lower()
            if save_choice == "y":
                save_password_to_history(pwd)
                print("Saved securely using salted SHA-256 hashing.")


if __name__ == "__main__":
    main()