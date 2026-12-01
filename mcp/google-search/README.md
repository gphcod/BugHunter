# Public advisory lookup

Run the stdio server from a BugHunter checkout:

```sh
claude mcp add --scope user google-search -- python3 /path/to/BugHunter/mcp/google-search/server.py
```

The `lookup_advisories` tool accepts a CVE ID, GHSA ID, package and ecosystem,
or a keyword query. Keyword queries use NVD and return matching English
descriptions. A publisher failure appears in `warnings`. If CISA KEV is
unavailable, `in_cisa_kev` is `null` for unknown membership. A previous
catalog match returns `true` with a stale-cache warning. Public lookups work
without credentials. Supply optional `NVD_API_KEY` or `GITHUB_TOKEN` in the
server's runtime environment.
