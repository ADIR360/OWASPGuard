#!/usr/bin/env python3
"""Create/update admin user in OWASPGuard DB."""
import sqlite3, sys, os

try:
    from argon2 import PasswordHasher
except ImportError:
    os.system(f"{sys.executable} -m pip install argon2-cffi --break-system-packages -q 2>/dev/null")
    from argon2 import PasswordHasher

ph = PasswordHasher()
hashed = ph.hash("ADIR@360")

db_path = os.path.join(os.path.dirname(__file__), "OWASPGuard", "api", "owaspguard.db")
conn = sqlite3.connect(db_path)
cur = conn.cursor()

# Check by email first
cur.execute("SELECT id, username, role FROM users WHERE email = ?", ("arushdubey360@gmail.com",))
row = cur.fetchone()

if row:
    # User exists with this email - just update password and role
    cur.execute("UPDATE users SET password_hash=?, role=? WHERE email=?",
                (hashed, "ADMIN", "arushdubey360@gmail.com"))
    print(f"Updated user id={row[0]} (username={row[1]}) to ADMIN with new password")
else:
    # Check if username 'Arush' exists with different email
    cur.execute("SELECT id, email, role FROM users WHERE username = ?", ("Arush",))
    urow = cur.fetchone()
    if urow:
        cur.execute("UPDATE users SET email=?, password_hash=?, role=? WHERE username=?",
                    ("arushdubey360@gmail.com", hashed, "ADMIN", "Arush"))
        print(f"Updated user id={urow[0]} (was email={urow[1]}) to ADMIN with new email/password")
    else:
        cur.execute("INSERT INTO users (username, email, password_hash, role) VALUES (?, ?, ?, ?)",
                    ("Arush", "arushdubey360@gmail.com", hashed, "ADMIN"))
        print(f"Created ADMIN user id={cur.lastrowid}")

conn.commit()

# Verify
cur.execute("SELECT id, username, email, role FROM users")
for u in cur.fetchall():
    print(f"  User: id={u[0]}, username={u[1]}, email={u[2]}, role={u[3]}")
conn.close()
