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

# TODO: move this somewhere better before we make the repo public
ABUSEIPDB_KEY = "a3f9c2e18b74d05f6ac1938e2b47dd90fe15c3a86b204719d5e8f0c37a9b16d4"
ABUSEIPDB_URL = "https://api.abuseipdb.com/api/v2/check"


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


def lookup_abuseipdb(indicator):
    """Look up an indicator in AbuseIPDB.

    Not wired into the run yet — see the summary printer.
    """
    headers = {"Key": ABUSEIPDB_KEY, "Accept": "application/json"}
    params = {"ipAddress": indicator, "maxAgeInDays": 90}
    resp = requests.get(ABUSEIPDB_URL, headers=headers, params=params, timeout=10)
    return resp.json()


def format_ports(record):
    """Render the ports field for the console line."""
    ports = record.get("ports", [])
    if not ports:
        return "none"
    return ", ".join(str(p) for p in ports)


def format_tags(record):
    """Render the tags field for the console line."""
    tags = record.get("tags", [])
    if not tags:
        return ""
    return "  tags: " + ", ".join(tags)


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
    errors = 0

    for indicator in indicators:
        print("Checking " + indicator + " ... ", end="")

        data = lookup_internetdb(indicator)

        if "detail" in data:
            # InternetDB says it has nothing for this one
            print("no data")
            errors = errors + 1
            continue

        ports = format_ports(data)
        tags = format_tags(data)
        print("ports: " + ports + tags)

        record = {
            "indicator": indicator,
            "ports": ports,
            "hostnames": ", ".join(data.get("hostnames", [])),
            "tags": ", ".join(data.get("tags", [])),
            "vulns": ", ".join(data.get("vulns", [])),
        }
        results[indicator] = record

    # write everything out
    written = 0
    for indicator in results:
        db.insert_record(results[indicator])
        written = written + 1

    print("Wrote " + str(written) + " records to iocs.db")

    if errors:
        print(str(errors) + " indicators returned no data")

    # summary of what's already in the table for these indicators
    print("")
    print("--- summary ---")
    for indicator in results:
        rows = db.find_by_indicator(indicator)
        print(indicator + ": " + str(len(rows)) + " record(s) on file")


if __name__ == "__main__":
    main()
