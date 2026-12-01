import io
import json
import os
import tempfile
import unittest
import urllib.error
from pathlib import Path
from unittest.mock import patch

import agent
import engine


class _FakeHTTPResponse:
    def __init__(self, payload):
        self._raw = json.dumps(payload).encode("utf-8")

    def read(self):
        return self._raw

    def __enter__(self):
        return self

    def __exit__(self, *args):
        return False


class ProviderInferenceTests(unittest.TestCase):
    def test_auto_infers_claude_for_claude_models(self):
        with patch.object(agent.shutil, "which", return_value="/usr/bin/claude"):
            prov, _ = agent.infer_provider("claude-sonnet-4-6", "auto")
        self.assertEqual(prov, "claude")

    def test_unknown_provider_returns_config_error(self):
        res = agent.run_agent("task", provider="bogus")
        self.assertTrue(res["error"].startswith("config:"))


class BoundedProviderTests(unittest.TestCase):
    def test_cli_refusal_precedes_all_external_calls(self):
        for provider in ("agy", "gemini", "auto"):
            with self.subTest(provider=provider), patch.object(agent.subprocess, "run") as launch, patch.object(agent.urllib.request, "urlopen") as network:
                result = agent.run_agent("fixture", model="gemini-test", max_turns=1, provider=provider)
                self.assertIn("cannot be enforced", result["error"])
                launch.assert_not_called()
                network.assert_not_called()

    def test_no_budget_means_no_api_request(self):
        with patch.object(agent.urllib.request, "urlopen") as network:
            result = agent.run_agent("fixture", model="gemini-test", max_turns=0, provider="gemini-api", require_shell=False)
        self.assertIn("budget", result["error"])
        network.assert_not_called()


class GeminiApiProviderTests(unittest.TestCase):
    def test_rejects_active_shell_hunt(self):
        res = agent.run_agent("probe", model="gemini-2.5-pro", provider="gemini-api", require_shell=True)
        self.assertIn("gemini-api-no-shell", res["error"])

    def test_filters_thought_parts_and_uses_header_auth(self):
        payload = {
            "candidates": [{
                "finishReason": "STOP",
                "content": {"parts": [
                    {"thought": True, "text": "chain of thought"},
                    {"text": '{"real": true, "severity": "high", "reason": "verified"}'},
                ]},
            }]
        }
        seen_req = {}

        def fake_urlopen(req, timeout=None):
            seen_req["timeout"] = timeout
            seen_req["url"] = req.full_url
            seen_req["headers"] = dict(req.header_items())
            self.assertNotIn("X-goog-api-key", req.headers)
            seen_req["body"] = json.loads(req.data.decode("utf-8"))
            return _FakeHTTPResponse(payload)

        with patch.dict(os.environ, {"GEMINI_API_KEY": "test-key-123"}), \
             patch.object(agent.urllib.request, "urlopen", side_effect=fake_urlopen):
            res = agent.run_agent("verify", model="gemini-2.5-pro", provider="gemini-api", require_shell=False, timeout=4)
        self.assertIsNone(res["error"])
        self.assertEqual(seen_req["timeout"], 4)
        self.assertEqual(json.loads(res["result"])["real"], True)
        self.assertNotIn("test-key-123", seen_req["url"])
        self.assertEqual(seen_req["headers"].get("X-goog-api-key"), "test-key-123")
        self.assertEqual(seen_req["body"]["generationConfig"]["responseMimeType"], "application/json")

    def test_handles_safety_block_and_429(self):
        blocked = {"promptFeedback": {"blockReason": "PROHIBITED_CONTENT"}}
        with patch.dict(os.environ, {"GEMINI_API_KEY": "k"}), \
             patch.object(agent.urllib.request, "urlopen", return_value=_FakeHTTPResponse(blocked)):
            res = agent.run_agent("verify", model="gemini-2.5-pro", provider="gemini-api", require_shell=False)
        self.assertEqual(res["error"], "safety-blocked:PROHIBITED_CONTENT")

        err_429 = urllib.error.HTTPError("https://x", 429, "Too Many Requests", {}, io.BytesIO(b""))
        with patch.dict(os.environ, {"GEMINI_API_KEY": "k"}), \
             patch.object(agent.urllib.request, "urlopen", side_effect=err_429):
            res = agent.run_agent("verify", model="gemini-2.5-pro", provider="gemini-api", require_shell=False)
        self.assertEqual(res["error"], "rate-limited")

    def test_engine_cross_model_static_validator(self):
        with tempfile.TemporaryDirectory() as tmp:
            scope_path = Path(tmp) / "scope.json"
            scope_path.write_text(json.dumps({
                "name": "xmodel",
                "in_scope": ["example.com"],
                "out_of_scope": [],
                "seeds": ["https://example.com"],
            }), encoding="utf-8")
            eng = engine.Engine(
                str(scope_path), tmp, "claude-sonnet-4-6", 1, 5, 60,
                mock=False, provider="claude",
                validator_provider="gemini-api", validator_model="gemini-2.5-pro",
            )
            cand = {"param": "private_param", "vuln_class": "idor",
                    "request": "Authorization: Bearer private_request",
                    "url": "https://example.com/?token=private_url",
                    "evidence": "private_note", "proof_note": "private_note"}
            with patch.object(engine.A, "run_agent") as dispatch:
                self.assertTrue(eng._validate_agent(cand)["errored"])
                for status in (0, None, False, "200", 99, 600):
                    cand["exchange"] = {"replayed": True, "status": status}
                    self.assertTrue(eng._validate_agent(cand)["errored"])
                dispatch.assert_not_called()
            cand["exchange"] = {
                "replayed": True, "status": 200,
                "body_excerpt": '{"api_key": "private_key", "password": "first private_word"}',
                "response_headers": {"Set-Cookie": "private_header"}, "final_url": "private_final_url",
            }
            reply = {"candidates": [{"content": {"parts": [
                {"text": '{"real": false, "reason": "Insufficient evidence"}'}]}}]}
            with patch.dict(os.environ, {"GEMINI_API_KEY": "fixture"}), \
                 patch.object(agent.urllib.request, "urlopen", return_value=_FakeHTTPResponse(reply)) as send:
                for category, expected in (("idor", "idor"), ("private_category", "unknown")):
                    cand["vuln_class"] = category
                    verdict = eng._validate_agent(cand)
                    self.assertTrue(verdict["errored"])
                    req = send.call_args.args[0]
                    self.assertIn("/models/gemini-2.5-pro:", req.full_url)
                    wire = req.data.decode()
                    self.assertNotIn("private_", wire)
                    self.assertNotIn("example.com", wire)
                    task = json.loads(wire)["contents"][0]["parts"][0]["text"]
                    self.assertEqual(agent.extract_json(task), {"category": expected, "status": 200})

    def test_static_review_resume_preserves_pending_candidate(self):
        with tempfile.TemporaryDirectory() as tmp:
            scope = Path(tmp) / "scope.json"
            scope.write_text(json.dumps({"name": "fixture", "in_scope": ["example.test"]}))

            def resume():
                return engine.Engine(str(scope), tmp, "fixture", 1, 1, 1, provider="claude",
                                     validator_provider="gemini-api", validator_model="gemini-test")

            runner = resume()
            runner.eng.add_candidate({"url": "https://example.test/", "vuln_class": "idor",
                                      "exchange": {"replayed": True, "status": 0}})
            reply = {"result": '{"real": true, "reason": "Metadata only"}'}
            with patch.object(engine.A, "run_agent", return_value=reply) as send:
                runner.validate()
                send.assert_not_called()
                runner = resume()
                self.assertEqual(runner.eng.state["rejected"], [])
                candidate = runner.eng.state["candidates"][0]
                candidate["exchange"] = {"replayed": True, "status": 403}
                runner.eng.save()
                runner.validate()
                resume().validate()
                send.assert_called_once()
            saved = resume().eng.state
            self.assertEqual(saved["confirmed"], [])
            self.assertEqual(saved["rejected"], [])
            self.assertEqual(saved["candidates"][0]["static_review"]["reason"], "Metadata only")


if __name__ == "__main__":
    unittest.main()
