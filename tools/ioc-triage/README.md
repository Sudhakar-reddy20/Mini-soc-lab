# ioc-triage (planned — Week 3)

A small offline-first Python CLI used during investigations to triage indicator lists.

## Planned behavior

- Input: `.txt` or `.csv` list of IPs, domains, URLs, hashes (MD5/SHA1/SHA256)
- Validate and deduplicate; classify indicator type; defang for safe copy/paste
- Offline enrichment: private/reserved IP ranges, known-bad local watchlist (`watchlist.txt`), suspicious TLD notes
- Optional `--online` mode using free APIs (env vars: `ABUSEIPDB_API_KEY`, `VIRUSTOTAL_API_KEY`) — never committed, default off
- Output: JSON + Markdown summary to stdout / file
- Exit codes: 0 ok, 1 usage error, 2 input error

## Planned layout

```
ioc-triage/
├── ioc_triage.py
├── watchlist.txt
├── tests/
└── README.md
```

> TODO — implementation + `pytest` suite in Week 3.
