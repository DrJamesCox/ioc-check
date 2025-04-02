import os
import sys

sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))

import db  # noqa: E402
import ioc_check  # noqa: E402


FAKE = {
    "ip": "8.8.8.8",
    "ports": [53, 443],
    "hostnames": ["dns.google"],
    "tags": ["cdn"],
    "vulns": [],
}


def write_file(tmp_path, lines):
    p = tmp_path / "indicators.txt"
    p.write_text("\n".join(lines) + "\n")
    return str(p)


def test_read_indicators_skips_comments_and_blanks(tmp_path):
    path = write_file(tmp_path, ["# header", "8.8.8.8", "", "1.1.1.1"])
    assert ioc_check.read_indicators(path) == ["8.8.8.8", "1.1.1.1"]


def test_format_ports_handles_missing_ports():
    assert ioc_check.format_ports({}) == "none"
    assert ioc_check.format_ports({"ports": [53, 443]}) == "53, 443"


def test_insert_and_find_roundtrip(tmp_path):
    db.connect(str(tmp_path / "t.db"))
    db.create_table()
    db.insert_record(
        {
            "indicator": "8.8.8.8",
            "ports": "53, 443",
            "hostnames": "dns.google",
            "tags": "cdn",
            "vulns": "",
        }
    )
    rows = db.find_by_indicator("8.8.8.8")
    assert len(rows) == 1
    assert rows[0][0] == "8.8.8.8"


def test_malformed_indicators_are_skipped(tmp_path):
    """The feed contains junk. It should never reach the API."""
    path = write_file(
        tmp_path, ["8.8.8.8", "198.51.100.", "999.999.999.999", "1.1.1.1"]
    )
    assert ioc_check.read_indicators(path) == ["8.8.8.8", "1.1.1.1"]


def test_writes_all_records(tmp_path, monkeypatch, capsys):
    """Every indicator in the file should land in the table."""
    monkeypatch.setattr(ioc_check, "lookup_internetdb", lambda i: dict(FAKE, ip=i))
    monkeypatch.chdir(tmp_path)
    path = write_file(tmp_path, ["8.8.8.8", "1.1.1.1", "8.8.8.8", "9.9.9.9"])
    monkeypatch.setattr(sys, "argv", ["ioc_check.py", path])

    ioc_check.main()

    assert db.count_records() == 4
