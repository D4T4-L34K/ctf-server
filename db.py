import os
import sqlite3

def db_path() -> str:
    # On Render: set DATABASE_PATH=/var/data/ctf.sqlite (and attach disk to /var/data)
    return os.getenv("DATABASE_PATH", "./ctf.sqlite")

def connect():
    conn = sqlite3.connect(db_path(), check_same_thread=False)
    conn.row_factory = sqlite3.Row
    return conn

def init_db():
    conn = connect()
    cur = conn.cursor()

    cur.execute("""
    CREATE TABLE IF NOT EXISTS books (
      id INTEGER PRIMARY KEY AUTOINCREMENT,
      title TEXT NOT NULL,
      available INTEGER NOT NULL DEFAULT 1
    )
    """)

    # "secret" table exists, but we won't expose real SQLi to query it
    cur.execute("""
    CREATE TABLE IF NOT EXISTS secret (
      id INTEGER PRIMARY KEY AUTOINCREMENT,
      flag TEXT NOT NULL
    )
    """)

    # seed data (only if empty)
    cur.execute("SELECT COUNT(*) AS c FROM books")
    if cur.fetchone()["c"] == 0:
        cur.executemany(
            "INSERT INTO books(title, available) VALUES (?, ?)",
            [
                ("Kotlin for CTF", 1),
                ("Practical Crypto 101", 1),
                ("Web Hacking Basics", 1),
                ("SQLite Pocket Guide", 1),
            ]
        )

    cur.execute("SELECT COUNT(*) AS c FROM secret")
    if cur.fetchone()["c"] == 0:
        cur.execute("INSERT INTO secret(flag) VALUES (?)", ("CTF{FLAG3_W31d0ne_U_G0t_The_S3cr3t_table}",))

    conn.commit()
    conn.close()
