# ioc-check

Enriches a list of indicators against public threat intel and stores the
results locally so we can grep them later.

## Setup

```
pip install -r requirements.txt
python ioc_check.py indicators.txt
```

Results go into `iocs.db` (SQLite). Use any SQLite browser to read it.

## Notes

- Feed export from the SIEM lands in `indicators.txt`. Overwrite it, don't append.
- Second source (AbuseIPDB) is half-wired — needs finishing.
- Run it from the repo root or the db path gets weird.

## TODO

- swap SQLite for the MySQL box once ops gives us credentials
- handle the domains in the feed, not just IPs
- tests
