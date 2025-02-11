import sys

import requests

INTERNETDB_URL = "https://internetdb.shodan.io/"


def lookup(ip):
    resp = requests.get(INTERNETDB_URL + ip)
    return resp.json()


if __name__ == "__main__":
    print(lookup(sys.argv[1]))
