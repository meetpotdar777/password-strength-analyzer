# 🔐 Password Strength Analyzer: CLI Security & Entropy Evaluator

![Python](https://img.shields.io/badge/python-3670A0?style=for-the-badge&logo=python&logoColor=ffdd54)
![SQLite](https://img.shields.io/badge/sqlite-%2307405e.svg?style=for-the-badge&logo=sqlite&logoColor=white)
![License](https://img.shields.io/badge/license-MIT-blue.svg?style=for-the-badge)

**Password Strength Analyzer** is a lightweight Python CLI security tool that evaluates password resilience using character complexity rules, Shannon-style bit entropy calculation, and common breach dictionary checks. Built with **Python 3.8+** and **SQLite**, it features cryptographically secure password generation and salted SHA-256 history tracking without ever storing plaintext credentials.

## 🚀 Features

- **Length & Complexity Scoring:** Evaluates character length, uppercase/lowercase mix, digits, and special symbols.
- **Uniqueness & Pattern Detection:** Flags common breach passwords, repeated characters, and sequential/keyboard patterns.
- **Information Entropy Calculation:** Computes password entropy in bits ($E = L \times \log_2(R)$) based on character pool size and length.
- **Cryptographic Password Suggestions:** Generates strong 16-character alternatives using Python's `secrets` module.
- **Reuse Prevention (SQLite + SHA-256):** Stores salted SHA-256 password hashes in a local SQLite database (`password_history.db`) without ever saving plaintext passwords.
- **Zero External Dependencies:** Runs natively using only Python standard libraries.

---

## 🛠️ Tech Stack

| Layer        | Technology                                      |
| :----------- | :---------------------------------------------- |
| **Language** | Python 3.8+                                     |
| **Security** | `hashlib` (Salted SHA-256), `secrets` (CSPRNG)  |
| **Database** | SQLite3 (`password_history.db`)                 |
| **Interface**| Command Line Interface (CLI)                    |

---

## 📂 Project Structure

```text
Password-Strength-Analyzer/
├── analyzer.py              (Main CLI Application, Entropy & Hashing Logic)
├── password_history.db      (Auto-generated Local SQLite Hash Store)
├── .gitignore               (Git Ignore Rules)
└── README.md                (Project Documentation)

```

---

## ⚙️ How to Run

1. Clone the project to your local machine:

```bash
git clone [https://github.com/meetpotdar777/Password-Strength-Analyzer.git](https://github.com/meetpotdar777/Password-Strength-Analyzer.git)

```

2. Ensure you have **Python 3.8+** installed.
3. Open a terminal, navigate to the project root, and run:

```bash
python analyzer.py

```

---

## 📊 Entropy & Strength Scale Reference

Password strength is evaluated using bit entropy ($E = L \times \log_2(R)$):

🔴 **< 28 bits:** Very Weak (Instantly crackable)

🟠 **28 – 35 bits:** Weak (Vulnerable to basic brute-force)

🟡 **36 – 59 bits:** Reasonable (Fair for low-risk accounts)

🟢 **60 – 127 bits:** Strong (Resistant to standard attacks)

🔵 **128+ bits:** Very Strong (Cryptographically resilient)

---

## 👨‍💻 Author

**Meet Potdar**
*Full-Stack & Python Developer*
---

*Built with ❤️ using Python and SQLite*

---

## 🎯 Output
<p align="center">
  <img src="demo.png" width="1000" title="Password Strength Analyzer">
</p>
