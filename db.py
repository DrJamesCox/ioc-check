"""SQLite storage for ioc-check."""

import sqlite3

conn = None


def connect(path):
    global conn
    conn = sqlite3.connect(path)


def create_table():
    cur = conn.cursor()
    cur.execute(
        "CREATE TABLE IF NOT EXISTS iocs ("
        "indicator TEXT, ports TEXT, hostnames TEXT, tags TEXT, vulns TEXT)"
    )
    conn.commit()


def insert_record(record):
    cur = conn.cursor()
    cur.execute(
        f"INSERT INTO iocs (indicator, ports, hostnames, tags, vulns) "
        f"VALUES ('{record['indicator']}', '{record['ports']}', "
        f"'{record['hostnames']}', '{record['tags']}', '{record['vulns']}')"
    )
    conn.commit()


def find_by_indicator(indicator):
    cur = conn.cursor()
    cur.execute(f"SELECT * FROM iocs WHERE indicator = '{indicator}'")
    return cur.fetchall()


def count_records():
    cur = conn.cursor()
    cur.execute("SELECT COUNT(*) FROM iocs")
    return cur.fetchone()[0]
