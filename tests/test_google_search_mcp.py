import importlib.util
import json
import urllib.parse
import unittest
from pathlib import Path
from unittest.mock import patch

REPO = Path(__file__).resolve().parents[1]
SERVER_PATH = REPO / "mcp" / "google-search" / "server.py"
_spec = importlib.util.spec_from_file_location("cbh_google_search_mcp", SERVER_PATH)
srv = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(srv)


class GoogleSearchProtocolTests(unittest.TestCase):
    def test_initialize_and_tools_list(self):
        init = srv._handle_request({"method": "initialize", "params": {"protocolVersion": "2025-06-18"}})
        self.assertEqual(init["protocolVersion"], "2025-06-18")
        self.assertEqual(init["serverInfo"]["name"], "google-search")

        tools = srv._handle_request({"method": "tools/list", "params": {}})["tools"]
        names = [t["name"] for t in tools]
        self.assertEqual(names, ["lookup_advisories"])

    def test_install_example_points_at_current_checkout(self):
        text = SERVER_PATH.with_name("README.md").read_text(encoding="utf-8")
        self.assertIn("/path/to/BugHunter/mcp/google-search/server.py", text)

    def test_unknown_tool_raises_invalid_params(self):
        with self.assertRaises(srv.InvalidParams):
            srv._handle_request({"method": "tools/call", "params": {"name": "nope", "arguments": {}}})


class AdvisoryLookupTests(unittest.TestCase):
    def test_lookup_package_and_kev_enrichment(self):
        fake_osv = {
            "vulns": [{
                "id": "GHSA-aaaa-bbbb-cccc",
                "aliases": ["CVE-2025-29927"],
                "summary": "Middleware auth bypass",
                "published": "2025-03-21T00:00:00Z",
                "affected": [{
                    "package": {"ecosystem": "npm", "name": "next"},
                    "ranges": [{"events": [{"introduced": "14.0.0"}, {"fixed": "14.2.25"}]}],
                }],
                "references": [{"url": "https://github.com/advisories/GHSA-aaaa-bbbb-cccc"}],
            }]
        }
        fake_kev = {
            "CVE-2025-29927": {
                "vendor": "Vercel", "product": "Next.js", "name": "Auth Bypass",
                "date_added": "2025-03-25", "due_date": "2025-04-15", "known_ransomware": "Unknown",
            }
        }
        with patch.object(srv, "_load_kev", return_value=srv._KevCatalog(fake_kev)), \
             patch.object(srv, "_http_json", return_value=fake_osv):
            res = srv.lookup_advisories({"ecosystem": "npm", "package": "next", "version": "14.2.3"})
        self.assertEqual(res["count"], 1)
        adv = res["advisories"][0]
        self.assertTrue(adv["in_cisa_kev"])
        self.assertEqual(adv["affected"][0]["fixed_versions"], ["14.2.25"])
        self.assertIn("hypotheses ONLY", res["verification_note"])

    def test_failed_catalog_is_unknown_for_each_publisher_then_recovers(self):
        cve = "CVE-2026-12345"
        publishers = [{"id": cve}, {"vulnerabilities": [{"cve": {"id": cve}}]},
                      [{"cve_id": cve}]]
        for failure in (srv.ToolError("offline"), {"error": "unavailable"},
                        {"vulnerabilities": [{"cveID": None}]}):
            with self.subTest(failure=failure), patch.dict(srv._KEV_CACHE, fetched_at=None, by_cve={}), \
                 patch.object(srv, "_http_json", side_effect=[
                     failure, *publishers, {"vulnerabilities": []}, *publishers, *publishers,
                 ]) as fetch:
                first = srv.lookup_advisories({"cve_id": cve})
                self.assertEqual({a["source"] for a in first["advisories"]},
                                 {"osv.dev", "nvd", "github-advisory"})
                self.assertEqual([a["in_cisa_kev"] for a in first["advisories"]], [None] * 3)
                self.assertIn("CISA KEV", first["warnings"][0])
                for _ in range(2):
                    result = srv.lookup_advisories({"cve_id": cve})
                    self.assertEqual(result["warnings"], [])
                    self.assertEqual([a["in_cisa_kev"] for a in result["advisories"]], [False] * 3)
                self.assertEqual(sum(c.args[0] == srv.CISA_KEV_URL for c in fetch.call_args_list), 2)

    def test_failed_refresh_preserves_cached_match_and_marks_miss_unknown(self):
        cve = "CVE-2026-12345"
        cached = {cve: {"vendor": "Example"}}
        osv = {"vulns": [{"id": cve}, {"id": "CVE-2026-12346"}]}
        with patch.dict(srv._KEV_CACHE, fetched_at=1, by_cve=cached), \
             patch.object(srv.time, "monotonic", return_value=2 + srv._KEV_TTL_S), \
             patch.object(srv, "_http_json", side_effect=[srv.ToolError("offline"), osv]):
            result = srv.lookup_advisories({"package": "example", "ecosystem": "PyPI"})
            self.assertEqual(srv._KEV_CACHE["fetched_at"], 1)
        hit, miss = result["advisories"]
        self.assertIs(hit["in_cisa_kev"], True)
        self.assertEqual(hit["kev"], cached[cve])
        self.assertIsNone(miss["in_cisa_kev"])
        self.assertIn("stale", result["warnings"][0])

    def test_invalid_cve_rejected(self):
        with self.assertRaises(srv.ToolError):
            srv.lookup_advisories({"cve_id": "not-a-cve"})


class KeywordTests(unittest.TestCase):
    def test_unknown_terms_never_return_unrelated_feed(self):
        data = {"vulnerabilities": [{"cve": {"id": "CVE-2026-12345", "descriptions": [
            {"lang": "en", "value": "Example product failed to save a document"}]}}]}
        with patch.object(srv, "_load_kev", return_value=srv._KevCatalog({})), patch.object(srv, "_http_json", return_value=data) as fetch:
            for query, count in [("unrelated fixture", 0), ("another fixture", 0), ("example product", 1)]:
                result = srv.lookup_advisories({"query": query})
                self.assertEqual(result["warnings"], [])
                self.assertEqual(result["count"], count)
                url = urllib.parse.urlsplit(fetch.call_args.args[0])
                self.assertEqual(url.hostname, "services.nvd.nist.gov")
                self.assertEqual(urllib.parse.parse_qs(url.query)["keywordSearch"], [query])

    def test_failed_publisher_is_distinct_from_no_matches(self):
        with patch.object(srv, "_load_kev", return_value=srv._KevCatalog({})), patch.object(srv, "_http_json", side_effect=srv.ToolError("offline")):
            result = srv.lookup_advisories({"query": "example"})
        self.assertEqual(result["count"], 0)
        self.assertTrue(result["warnings"])


if __name__ == "__main__":
    unittest.main()
