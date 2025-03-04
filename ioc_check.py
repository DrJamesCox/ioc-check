"""ioc-check — enrich a list of indicators against public threat intel.

Usage:
    python ioc_check.py indicators.txt

Reads newline-delimited indicators, looks each one up, stores the result,
prints a summary.
"""

import sys

import requests

import db

INTERNETDB_URL = "https://internetdb.shodan.io/"


def read_indicators(path):
    """Read indicators from a file, one per line."""
    lines = []
    with open(path) as f:
        for line in f:
            line = line.strip()
            if line and not line.startswith("#"):
                lines.append(line)
    return lines


def lookup_internetdb(indicator):
    """Look up an indicator in Shodan InternetDB.

    Returns the parsed JSON body.
    """
    resp = requests.get(INTERNETDB_URL + indicator, timeout=10)
    return resp.json()


def main():
    if len(sys.argv) < 2:
        print("usage: python ioc_check.py <indicator file>")
        sys.exit(1)

    path = sys.argv[1]

    # read the file
    indicators = read_indicators(path)
    if not indicators:
        print("no indicators found in " + path)
        sys.exit(1)

    db.connect("iocs.db")
    db.create_table()

    results = {}

    for indicator in indicators:
        data = lookup_internetdb(indicator)
        ports = ", ".join(str(p) for p in data["ports"])
        tags = ", ".join(data["tags"])
        print("Checking " + indicator + " ... ports: " + ports + "  tags: " + tags)

        results[indicator] = {
            "indicator": indicator,
            "ports": ports,
            "hostnames": ", ".join(data["hostnames"]),
            "tags": tags,
            "vulns": ", ".join(data["vulns"]),
        }

    written = 0
    for indicator in results:
        db.insert_record(results[indicator])
        written = written + 1

    print("Wrote " + str(written) + " records to iocs.db")


if __name__ == "__main__":
    main()
