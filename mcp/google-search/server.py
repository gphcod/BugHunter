#!/usr/bin/env python3
"""BugHunter public advisory lookup over JSON-RPC stdio."""
import json
import os
import re
import sys
import time
import urllib.error
import urllib.parse
import urllib.request
from datetime import datetime, timezone
from typing import NamedTuple, Optional

PROTOCOL_VERSION = "2025-06-18"
SUPPORTED_PROTOCOLS = {"2025-06-18", "2025-03-26", "2024-11-05"}
SERVER_INFO = {"name": "google-search", "version": "1.0.0"}

TIMEOUT = 25
MAX_RESPONSE_BYTES = 5 * 1024 * 1024
OSV_QUERY_URL = "https://api.osv.dev/v1/query"
OSV_VULN_URL = "https://api.osv.dev/v1/vulns"
GHSA_API_URL = "https://api.github.com/advisories"
NVD_API_URL = "https://services.nvd.nist.gov/rest/json/cves/2.0"
CISA_KEV_URL = "https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json"
USER_AGENT = "BugHunter-MCP/1.0 (+https://github.com/gphcod/BugHunter)"

_CVE_RE = re.compile(r"^CVE-\d{4}-\d{4,}$", re.I)
_GHSA_RE = re.compile(r"^GHSA-[a-z0-9]{4}-[a-z0-9]{4}-[a-z0-9]{4}$", re.I)
_KEV_CACHE = {"fetched_at": None, "by_cve": {}}
_KEV_TTL_S = 3600


class ToolError(Exception):
    """A failure the caller should see as a tool result, not a protocol error."""


class InvalidParams(Exception):
    """Bad params for an existing method (JSON-RPC -32602)."""


def _utc_now():
    return datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def _http_json(url, method="GET", payload=None, headers=None, timeout=TIMEOUT):
    hdrs = {"User-Agent": USER_AGENT, "Accept": "application/json"}
    data = None
    if payload is not None:
        data = json.dumps(payload).encode("utf-8")
        hdrs.setdefault("Content-Type", "application/json")
    req = urllib.request.Request(url, data=data, headers=hdrs, method=method)
    for name, value in (headers or {}).items():
        req.add_unredirected_header(name, value)
    try:
        with urllib.request.urlopen(req, timeout=timeout) as resp:
            raw = resp.read(MAX_RESPONSE_BYTES + 1)
            if len(raw) > MAX_RESPONSE_BYTES:
                raise ToolError(f"Upstream response exceeded {MAX_RESPONSE_BYTES} byte safety cap")
            return json.loads(raw.decode("utf-8", "replace"))
    except urllib.error.HTTPError as e:
        raise ToolError(f"Upstream returned HTTP {e.code} for {urllib.parse.urlparse(url).hostname}")
    except (urllib.error.URLError, TimeoutError, OSError, ValueError) as e:
        raise ToolError(f"Upstream request failed ({urllib.parse.urlparse(url).hostname}): {type(e).__name__}: {e}")


class _KevCatalog(NamedTuple):
    by_cve: dict
    warning: Optional[str] = None

    def fields_for(self, cve_ids):
        for cve_id in cve_ids:
            if cve_id in self.by_cve:
                return {"in_cisa_kev": True, "kev": self.by_cve[cve_id]}
        return {"in_cisa_kev": None if self.warning else False, "kev": None}


def _load_kev():
    now = time.monotonic()
    fetched_at = _KEV_CACHE["fetched_at"]
    if fetched_at is not None and now - fetched_at < _KEV_TTL_S:
        return _KevCatalog(_KEV_CACHE["by_cve"])
    try:
        data = _http_json(CISA_KEV_URL, timeout=TIMEOUT)
        entries = data.get("vulnerabilities") if isinstance(data, dict) else None
        if not isinstance(entries, list):
            raise ToolError("missing vulnerabilities list")
        by_cve = {}
        for v in entries:
            cid = v.get("cveID") if isinstance(v, dict) else None
            if not isinstance(cid, str) or not _CVE_RE.fullmatch(cid):
                raise ToolError("invalid catalog entry")
            by_cve[cid.upper()] = {
                "vendor": v.get("vendorProject"),
                "product": v.get("product"),
                "name": v.get("vulnerabilityName"),
                "date_added": v.get("dateAdded"),
                "due_date": v.get("dueDate"),
                "known_ransomware": v.get("knownRansomwareCampaignUse"),
            }
    except ToolError as exc:
        detail = ("KEV membership is unknown" if fetched_at is None else
                  "using a stale catalog for matches. Other KEV membership is unknown")
        return _KevCatalog(_KEV_CACHE["by_cve"], f"CISA KEV unavailable ({exc}): {detail}")
    _KEV_CACHE.update(fetched_at=now, by_cve=by_cve)
    return _KevCatalog(by_cve)


def _normalize_osv_vuln(v, catalog):
    vid = v.get("id") or ""
    aliases = list(v.get("aliases") or [])
    cve_ids = [a.upper() for a in [vid] + aliases if _CVE_RE.match(a)]
    affected_ranges = []
    for aff in (v.get("affected") or [])[:5]:
        pkg = aff.get("package") or {}
        fixed = []
        for r in aff.get("ranges") or []:
            for ev in r.get("events") or []:
                if ev.get("fixed"):
                    fixed.append(ev["fixed"])
        affected_ranges.append({
            "ecosystem": pkg.get("ecosystem"),
            "package": pkg.get("name"),
            "fixed_versions": sorted(set(fixed))[:6],
        })
    refs = [r.get("url") for r in (v.get("references") or []) if isinstance(r, dict) and r.get("url")][:5]
    return {
        "id": vid,
        "aliases": aliases[:6],
        "summary": (v.get("summary") or v.get("details") or "")[:300],
        "published": v.get("published"),
        "modified": v.get("modified"),
        "affected": affected_ranges,
        **catalog.fields_for(cve_ids),
        "references": refs,
        "source": "osv.dev",
    }


def _normalize_ghsa(a, catalog):
    cve_id = (a.get("cve_id") or "").upper()
    vulns = []
    for v in (a.get("vulnerabilities") or [])[:5]:
        pkg = v.get("package") or {}
        vulns.append({
            "ecosystem": pkg.get("ecosystem"),
            "package": pkg.get("name"),
            "vulnerable_range": v.get("vulnerable_version_range"),
            "patched_version": v.get("first_patched_version"),
        })
    return {
        "id": a.get("ghsa_id") or cve_id,
        "cve_id": cve_id or None,
        "severity": a.get("severity"),
        "cvss_score": (a.get("cvss") or {}).get("score"),
        "summary": (a.get("summary") or "")[:300],
        "published": a.get("published_at"),
        "affected": vulns,
        **catalog.fields_for([cve_id]),
        "url": a.get("html_url"),
        "source": "github-advisory",
    }


def _lookup_nvd(params, catalog, limit):
    headers = {}
    if os.environ.get("NVD_API_KEY"):
        headers["apiKey"] = os.environ["NVD_API_KEY"]
    url = NVD_API_URL + "?" + urllib.parse.urlencode(params)
    data = _http_json(url, headers=headers, timeout=TIMEOUT)
    out = []
    for item in (data.get("vulnerabilities") or [])[:limit]:
        cve = item.get("cve") or {}
        cid = (cve.get("id") or "").upper()
        descs = [d.get("value", "") for d in (cve.get("descriptions") or []) if d.get("lang") == "en"]
        text = " ".join(descs).casefold()
        if not all(term in text for term in params.get("keywordSearch", "").casefold().split()):
            continue
        if not cid or ("cveId" in params and cid != params["cveId"]):
            continue
        metrics = cve.get("metrics") or {}
        cvss = None
        for key in ("cvssMetricV31", "cvssMetricV30", "cvssMetricV40"):
            mlist = metrics.get(key) or []
            if mlist and isinstance(mlist[0], dict):
                cvss = (mlist[0].get("cvssData") or {}).get("baseScore")
                break
        refs = [r.get("url") for r in (cve.get("references") or []) if isinstance(r, dict) and r.get("url")][:5]
        out.append({
            "id": cid,
            "cvss_score": cvss,
            "summary": (descs[0] if descs else "")[:300],
            "published": cve.get("published"),
            **catalog.fields_for([cid]),
            "references": refs,
            "url": f"https://nvd.nist.gov/vuln/detail/{cid}",
            "source": "nvd",
        })
    return out


def lookup_advisories(args):
    cve_id = (args.get("cve_id") or "").strip().upper()
    ghsa_id = (args.get("ghsa_id") or "").strip()
    ecosystem = (args.get("ecosystem") or "").strip()
    package = (args.get("package") or "").strip()
    version = (args.get("version") or "").strip()
    query = (args.get("query") or "").strip()
    limit = max(1, min(int(args.get("limit", 10)), 25))

    if not any((cve_id, ghsa_id, package, query)):
        raise ToolError("provide at least one of: cve_id, ghsa_id, package (with ecosystem), or query")
    if cve_id and not _CVE_RE.match(cve_id):
        raise ToolError(f"invalid CVE identifier: {cve_id!r} (expected CVE-YYYY-NNNN)")
    if ghsa_id and not _GHSA_RE.match(ghsa_id):
        raise ToolError(f"invalid GHSA identifier: {ghsa_id!r} (expected GHSA-xxxx-xxxx-xxxx)")

    if query and any((package, cve_id, ghsa_id)):
        raise ToolError("Use keyword search or an advisory identifier/package separately")

    catalog = _load_kev()
    advisories = []
    warnings = [catalog.warning] if catalog.warning else []

    gh_headers = {"Accept": "application/vnd.github+json", "X-GitHub-Api-Version": "2022-11-28"}
    if os.environ.get("GITHUB_TOKEN"):
        gh_headers["Authorization"] = f"Bearer {os.environ['GITHUB_TOKEN']}"

    if cve_id:
        try:
            osv = _http_json(f"{OSV_VULN_URL}/{urllib.parse.quote(cve_id)}")
            if osv and osv.get("id"):
                advisories.append(_normalize_osv_vuln(osv, catalog))
        except ToolError as e:
            warnings.append(f"osv: {e}")
        try:
            advisories.extend(_lookup_nvd({"cveId": cve_id}, catalog, limit))
        except ToolError as e:
            warnings.append(f"nvd: {e}")
        try:
            gh = _http_json(f"{GHSA_API_URL}?cve_id={urllib.parse.quote(cve_id)}&per_page=5", headers=gh_headers)
            if isinstance(gh, list):
                advisories.extend(_normalize_ghsa(a, catalog) for a in gh[:5])
        except ToolError as e:
            warnings.append(f"ghsa: {e}")

    if ghsa_id:
        try:
            osv = _http_json(f"{OSV_VULN_URL}/{urllib.parse.quote(ghsa_id)}")
            if osv and osv.get("id"):
                advisories.append(_normalize_osv_vuln(osv, catalog))
        except ToolError as e:
            warnings.append(f"osv: {e}")
        try:
            gh = _http_json(f"{GHSA_API_URL}/{urllib.parse.quote(ghsa_id)}", headers=gh_headers)
            if isinstance(gh, dict) and gh.get("ghsa_id"):
                advisories.append(_normalize_ghsa(gh, catalog))
        except ToolError as e:
            warnings.append(f"ghsa: {e}")

    if package:
        osv_body = {"package": {"name": package}}
        if ecosystem:
            osv_body["package"]["ecosystem"] = ecosystem
        if version:
            osv_body["version"] = version
        try:
            osv_res = _http_json(OSV_QUERY_URL, method="POST", payload=osv_body)
            for v in (osv_res.get("vulns") or [])[:limit]:
                advisories.append(_normalize_osv_vuln(v, catalog))
        except ToolError as e:
            warnings.append(f"osv: {e}")

    if query:
        try:
            advisories.extend(_lookup_nvd({"keywordSearch": query, "resultsPerPage": limit}, catalog, limit))
        except ToolError as e:
            warnings.append(f"nvd: {e}")

    return {
        "retrieved_at": _utc_now(),
        "count": len(advisories[:limit]),
        "advisories": advisories[:limit],
        "warnings": warnings,
        "verification_note": (
            "Advisory/version matches are recon hypotheses ONLY (never confirmed findings). "
            "Check the installed package, version and vendor guidance before acting."
        ),
    }


_RO = {"readOnlyHint": True, "openWorldHint": True}

TOOLS = [
    ({
        "name": "lookup_advisories",
        "description": (
            "Query vetted public vulnerability publishers directly (OSV.dev, GitHub Advisory API, "
            "CISA KEV, NVD API v2) by CVE ID, GHSA ID, ecosystem+package, or keyword. Keyless and "
            "machine-safe. Returns affected ranges, fixed versions, CISA KEV status, and publisher URLs."
        ),
        "inputSchema": {
            "type": "object",
            "properties": {
                "cve_id": {"type": "string", "description": "CVE identifier, e.g. 'CVE-2025-29927'."},
                "ghsa_id": {"type": "string", "description": "GitHub Security Advisory ID, e.g. 'GHSA-xxxx-xxxx-xxxx'."},
                "ecosystem": {"type": "string", "description": "OSV ecosystem, e.g. 'npm', 'PyPI', 'Go', 'Maven'."},
                "package": {"type": "string", "description": "Package name, e.g. 'next', 'django', 'spring-core'."},
                "version": {"type": "string", "description": "Optional exact package version to filter OSV results."},
                "query": {"type": "string", "description": "Keywords matched against English NVD advisory descriptions."},
                "limit": {"type": "integer", "minimum": 1, "maximum": 25, "default": 10},
            },
        },
        "annotations": _RO,
    }, lookup_advisories),
]


# ─── JSON-RPC over stdio ─────────────────────────────────────────────────────

def _send(message):
    sys.stdout.write(json.dumps(message, ensure_ascii=False) + "\n")
    sys.stdout.flush()


def _handle_request(msg):
    method, params = msg.get("method"), msg.get("params") or {}
    if method == "initialize":
        asked = params.get("protocolVersion")
        version = asked if asked in SUPPORTED_PROTOCOLS else PROTOCOL_VERSION
        return {"protocolVersion": version,
                "capabilities": {"tools": {}}, "serverInfo": SERVER_INFO}
    if method == "ping":
        return {}
    if method == "tools/list":
        return {"tools": [spec for spec, _ in TOOLS]}
    if method == "tools/call":
        name, args = params.get("name"), params.get("arguments") or {}
        fn = next((f for spec, f in TOOLS if spec["name"] == name), None)
        if fn is None:
            raise InvalidParams(f"Unknown tool: {name}")
        try:
            result = fn(args)
            return {"content": [{"type": "text", "text": json.dumps(result, ensure_ascii=False, indent=1)}],
                    "isError": False}
        except ToolError as e:
            return {"content": [{"type": "text", "text": str(e)}], "isError": True}
    raise LookupError(f"Method not found: {method}")


def main():
    sys.stdout.reconfigure(encoding="utf-8")
    sys.stdin.reconfigure(encoding="utf-8")
    for line in sys.stdin:
        line = line.strip()
        if not line:
            continue
        try:
            msg = json.loads(line)
        except ValueError:
            _send({"jsonrpc": "2.0", "id": None, "error": {"code": -32700, "message": "Parse error"}})
            continue
        if not isinstance(msg, dict):
            continue
        if "id" not in msg:
            continue
        try:
            _send({"jsonrpc": "2.0", "id": msg["id"], "result": _handle_request(msg)})
        except InvalidParams as e:
            _send({"jsonrpc": "2.0", "id": msg["id"], "error": {"code": -32602, "message": str(e)}})
        except LookupError as e:
            _send({"jsonrpc": "2.0", "id": msg["id"], "error": {"code": -32601, "message": str(e)}})
        except Exception as e:
            _send({"jsonrpc": "2.0", "id": msg["id"], "error": {"code": -32603, "message": str(e)}})


if __name__ == "__main__":
    main()
