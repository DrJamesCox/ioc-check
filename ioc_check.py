"""ioc-check — enrich a list of indicators against public threat intel.

Usage:
    python ioc_check.py indicators.txt

Reads newline-delimited indicators, looks each one up, stores the result,
prints a summary.
"""

import sys

import requests

INTERNETDB_URL = "https://internetdb.shodan.io/"


def read_indicators(path):
    """Read indicators from a file, one per line."""
    lines = []
    with open(path) as f:
        for line in f:
            line = line.strip()
            if line:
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

    for indicator in indicators:
        data = lookup_internetdb(indicator)
        ports = ", ".join(str(p) for p in data["ports"])
        print("Checking " + indicator + " ... ports: " + ports)


if __name__ == "__main__":
    main()
