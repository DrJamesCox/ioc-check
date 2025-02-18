"""SQLite storage for ioc-check."""

import sqlite3

conn = None


def connect(path):
    global conn
    conn = sqlite3.connect(path)


def create_table():
    cur = conn.cursor()
    cur.execute(
        "CREATE TABLE IF NOT EXISTS iocs (indicator TEXT, ports TEXT)"
    )
    conn.commit()
