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
        with patch.object(srv, "_load_kev", return_value=fake_kev), \
             patch.object(srv, "_http_json", return_value=fake_osv):
            res = srv.lookup_advisories({"ecosystem": "npm", "package": "next", "version": "14.2.3"})
        self.assertEqual(res["count"], 1)
        adv = res["advisories"][0]
        self.assertTrue(adv["in_cisa_kev"])
        self.assertEqual(adv["affected"][0]["fixed_versions"], ["14.2.25"])
        self.assertIn("hypotheses ONLY", res["verification_note"])

    def test_invalid_cve_rejected(self):
        with self.assertRaises(srv.ToolError):
            srv.lookup_advisories({"cve_id": "not-a-cve"})


class KeywordTests(unittest.TestCase):
    def test_unknown_terms_never_return_unrelated_feed(self):
        data = {"vulnerabilities": [{"cve": {"id": "CVE-2026-12345", "descriptions": [
            {"lang": "en", "value": "Example product failed to save a document"}]}}]}
        with patch.object(srv, "_load_kev", return_value={}), patch.object(srv, "_http_json", return_value=data) as fetch:
            for query, count in [("unrelated fixture", 0), ("another fixture", 0), ("example product", 1)]:
                result = srv.lookup_advisories({"query": query})
                self.assertEqual(result["warnings"], [])
                self.assertEqual(result["count"], count)
                url = urllib.parse.urlsplit(fetch.call_args.args[0])
                self.assertEqual(url.hostname, "services.nvd.nist.gov")
                self.assertEqual(urllib.parse.parse_qs(url.query)["keywordSearch"], [query])

    def test_failed_publisher_is_distinct_from_no_matches(self):
        with patch.object(srv, "_load_kev", return_value={}), patch.object(srv, "_http_json", side_effect=srv.ToolError("offline")):
            result = srv.lookup_advisories({"query": "example"})
        self.assertEqual(result["count"], 0)
        self.assertTrue(result["warnings"])


if __name__ == "__main__":
    unittest.main()
