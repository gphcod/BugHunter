#!/usr/bin/env python3
"""
agent.py — the engine's multi-provider LLM dispatch. Only recon/hunt/validate are
model-driven; the orchestrator, scope, and state are deterministic code.

Claude handles existing tasks. The Gemini API supports explicit tool-free review.

Agents are asked to end with a fenced ```json``` block which we parse into structured data.
"""
import json
import os
import re
import shutil
import subprocess
import time
import urllib.error
import urllib.parse
import urllib.request

ENGINE = os.path.dirname(os.path.abspath(__file__))
MCP_CONFIG = os.path.join(ENGINE, "burp-mcp.json")
BURP_TOOLS = [
    "mcp__burp__send_http1_request", "mcp__burp__send_http2_request",
    "mcp__burp__get_collaborator_interactions", "mcp__burp__generate_collaborator_payload",
]
SHELL_TOOLS = ["Bash(curl:*)", "Bash(python3:*)", "Bash(jq:*)", "Bash(openssl:*)", "Bash(base64:*)"]

PROVIDERS = ("auto", "claude", "agy", "gemini", "gemini-api")
GEMINI_API_BASE = "https://generativelanguage.googleapis.com/v1beta"
_AUTHORIZED_SYSTEM_INSTRUCTION = (
    "You are a skeptical security verification reviewer assisting an authorized, "
    "scope-bounded bug bounty or penetration test. Evaluate supplied evidence strictly "
    "for factual accuracy and non-destructive, in-scope proof of impact. Do not invent "
    "findings, do not treat version banners or search snippets alone as confirmed bugs, "
    "and return only the requested JSON object."
)
def is_gemini_model(model):
    m = (model or "").strip().lower()
    return m.startswith("gemini") or m.startswith("models/gemini")


def infer_provider(model, provider=None, require_shell=True):
    """Resolve provider from explicit flag or model prefix.

    Returns (resolved_provider, binary_or_endpoint_or_None).
    """
    p = (provider or "auto").strip().lower()
    if p not in PROVIDERS:
        raise ValueError(f"unknown provider {provider!r}; choose from {', '.join(PROVIDERS)}")
    if p != "auto":
        if p in ("agy", "gemini"):
            return p, None
        if p == "gemini-api":
            return p, GEMINI_API_BASE
        return p, shutil.which(p)
    if is_gemini_model(model):
        return "gemini", None
    return "claude", shutil.which("claude")


def _claude_argv(task, skills_on, model, max_turns):
    has_burp = os.path.exists(MCP_CONFIG)
    config = MCP_CONFIG if has_burp else '{"mcpServers":{}}'
    allowed_tools = SHELL_TOOLS + (BURP_TOOLS if has_burp else [])
    cmd = ["claude", "-p", task,
           "--mcp-config", config, "--strict-mcp-config",
           "--permission-mode", "bypassPermissions",
           "--allowedTools", " ".join(allowed_tools),
           "--max-turns", str(max_turns), "--model", model,
           "--output-format", "json"]
    if not skills_on:
        cmd.append("--disable-slash-commands")
    return cmd


def _run_claude(task, skills_on, model, max_turns, timeout):
    # skills OFF by default: the eval showed they add ~0 capability but cost ~12-15k tokens/agent.
    cmd = _claude_argv(task, skills_on, model, max_turns)
    t0 = time.time()
    try:
        p = subprocess.run(cmd, capture_output=True, text=True, timeout=timeout)
    except subprocess.TimeoutExpired:
        return {"result": "", "error": "timeout", "duration_s": round(time.time() - t0, 1)}
    except (FileNotFoundError, OSError) as e:
        # e.g. the `claude` CLI isn't installed / not on PATH — return a structured
        # error instead of raising, so a single missing binary can't crash the phase.
        return {"result": "", "error": f"exec:{e}", "duration_s": round(time.time() - t0, 1)}
    try:
        d = json.loads(p.stdout)
        res = d.get("result") or ""
        # usage-limit / API errors come back as a short result with no real work
        if "usage limit" in res.lower() or "session limit" in res.lower():
            return {"result": res, "error": "rate-limited", "duration_s": round(time.time() - t0, 1)}
        error = None
        if d.get("is_error"):
            error = d.get("subtype") or "agent-error"
        elif p.returncode:
            error = f"exit:{p.returncode}"
        return {"result": res, "cost_usd": d.get("total_cost_usd"),
                "num_turns": d.get("num_turns"), "error": error,
                "duration_s": round(time.time() - t0, 1)}
    except Exception as e:
        return {"result": p.stdout[:300], "error": f"parse:{e}", "duration_s": round(time.time() - t0, 1)}


def _extract_gemini_api_text(payload):
    """Extract non-thought text from Gemini generateContent JSON; return (text, error)."""
    if not isinstance(payload, dict):
        return "", "parse:non-object-response"
    fb = payload.get("promptFeedback") or {}
    if fb.get("blockReason"):
        return "", f"safety-blocked:{fb['blockReason']}"
    cands = payload.get("candidates") or []
    if not cands:
        return "", "empty-candidates"
    cand = cands[0] or {}
    finish = cand.get("finishReason")
    if finish in ("SAFETY", "PROHIBITED_CONTENT", "RECITATION", "BLOCKLIST", "SPII"):
        return "", f"safety-blocked:{finish}"
    parts = (cand.get("content") or {}).get("parts") or []
    # Filter out internal thinking parts (`{"thought": true}`) emitted by Gemini 2.5+/3/4 models.
    visible = [p["text"] for p in parts if isinstance(p, dict) and isinstance(p.get("text"), str) and not p.get("thought")]
    text = "".join(visible).strip()
    if finish == "MAX_TOKENS":
        return text, "truncated:MAX_TOKENS"
    if not text:
        return "", f"empty-response:{finish or 'unknown'}"
    return text, None


def _run_gemini_api(task, model, timeout, require_shell=True):
    t0 = time.time()
    if require_shell:
        return {
            "result": "",
            "error": "unsupported:gemini-api-no-shell; use for tool-free validation only",
            "duration_s": 0.0,
            "provider": "gemini-api",
        }
    api_key = os.environ.get("GEMINI_API_KEY") or os.environ.get("GOOGLE_API_KEY")
    if not api_key:
        return {
            "result": "",
            "error": "missing-api-key: set GEMINI_API_KEY for provider=gemini-api",
            "duration_s": 0.0,
            "provider": "gemini-api",
        }
    model_id = model.strip()
    if model_id.startswith("models/"):
        model_id = model_id[len("models/"):]
    if not re.fullmatch(r"[A-Za-z0-9._-]+", model_id):
        return {
            "result": "",
            "error": f"invalid-model:{model_id}",
            "duration_s": 0.0,
            "provider": "gemini-api",
        }
    url = f"{GEMINI_API_BASE}/models/{urllib.parse.quote(model_id, safe='')}:generateContent"
    body = {
        "systemInstruction": {"parts": [{"text": _AUTHORIZED_SYSTEM_INSTRUCTION}]},
        "contents": [{"role": "user", "parts": [{"text": task}]}],
        "generationConfig": {
            "temperature": 0.2,
            "maxOutputTokens": 8192,
            "responseMimeType": "application/json",
        },
    }
    req = urllib.request.Request(
        url,
        data=json.dumps(body).encode("utf-8"),
        headers={"Content-Type": "application/json"},
        method="POST",
    )
    req.add_unredirected_header("x-goog-api-key", api_key)
    try:
        with urllib.request.urlopen(req, timeout=timeout) as resp:
            payload = json.loads(resp.read().decode("utf-8", "replace"))
    except urllib.error.HTTPError as e:
        dur = round(time.time() - t0, 1)
        if e.code == 429:
            return {"result": "", "error": "rate-limited", "duration_s": dur, "provider": "gemini-api"}
        return {"result": "", "error": f"http:{e.code}", "duration_s": dur, "provider": "gemini-api"}
    except (urllib.error.URLError, TimeoutError, OSError) as e:
        return {"result": "", "error": f"network:{type(e).__name__}",
                "duration_s": round(time.time() - t0, 1), "provider": "gemini-api"}
    except ValueError as e:
        return {"result": "", "error": f"parse:{e}",
                "duration_s": round(time.time() - t0, 1), "provider": "gemini-api"}
    dur = round(time.time() - t0, 1)
    text, err = _extract_gemini_api_text(payload)
    return {
        "result": text,
        "cost_usd": None,
        "num_turns": 1,
        "error": err,
        "duration_s": dur,
        "provider": "gemini-api",
    }


def run_agent(task, skills_on=False, model="claude-sonnet-4-6", max_turns=40, timeout=600,
              provider="auto", require_shell=True):
    try:
        resolved, _ = infer_provider(model, provider=provider, require_shell=require_shell)
    except ValueError as e:
        return {"result": "", "error": f"config:{e}", "duration_s": 0.0}
    if resolved == "claude":
        return _run_claude(task, skills_on, model, max_turns, timeout)
    if resolved in ("agy", "gemini"):
        return {"result": "", "error": "unsupported: CLI tool permissions and turn limit cannot be enforced",
                "duration_s": 0.0, "provider": resolved}
    if resolved == "gemini-api":
        if max_turns < 1 or timeout <= 0:
            return {"result": "", "error": "config: positive time and turn budgets required"}
        return _run_gemini_api(task, model, timeout, require_shell=require_shell)
    return {"result": "", "error": f"config:unsupported provider {resolved}", "duration_s": 0.0}


def extract_json(text):
    """Pull the last valid JSON array/object out of an agent reply."""
    if not text:
        return None
    blocks = re.findall(r"```(?:json\s*|\s*)(.*?)```", text, re.S)
    for block in reversed(blocks):
        try:
            value = json.loads(block.strip())
        except json.JSONDecodeError:
            continue
        if isinstance(value, (dict, list)):
            return value
    # No fence: scan every top-level JSON value and keep the last. A greedy
    # {.*} span breaks on any earlier brace (e.g. a curl payload in the prose).
    dec = json.JSONDecoder()
    last = None
    i = 0
    n = len(text)
    while i < n:
        if text[i] in "[{":
            try:
                value, end = dec.raw_decode(text, i)
            except (ValueError, RecursionError):
                # A top-level bracket that won't parse is either a garbled example
                # in the prose or a truncated container. If it has a matching close
                # bracket, skip past it and keep scanning — a valid verdict after it
                # must not be lost. If it has no close bracket it is genuinely
                # truncated, so stop rather than descend and mistake an inner
                # fragment for the verdict. (ValueError covers JSONDecodeError;
                # RecursionError comes from deeply nested input in the C scanner.)
                close = "}" if text[i] == "{" else "]"
                end = text.find(close, i + 1)
                if end == -1:
                    break
                i = end + 1
                continue
            if isinstance(value, (dict, list)):
                last = value
            i = end
        else:
            i += 1
    return last


if __name__ == "__main__":
    # offline self-test of the JSON extractor and provider inference (no agent call)
    assert extract_json('blah ```json\n[{"a":1}]\n``` end') == [{"a": 1}]
    assert extract_json('text {"x": "y"} more') == {"x": "y"}
    assert extract_json("no json here") is None
    assert extract_json('first {"a":1} then ```json\n{"b":2}\n```') == {"b": 2}  # prefers fenced/last
    assert _extract_gemini_api_text({
        "candidates": [{"finishReason": "STOP", "content": {"parts": [
            {"thought": True, "text": "internal reasoning"},
            {"text": '{"real": true}'},
        ]}}]
    }) == ('{"real": true}', None)
    assert infer_provider("claude-sonnet-4-6", "auto")[0] == "claude"
    assert infer_provider("gemini-2.5-pro", "gemini-api", require_shell=False)[0] == "gemini-api"
    print("agent.py extractor & provider self-test: PASS")
