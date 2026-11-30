"""Tests offline del router MCP (Fase 3, cambios de protocolo): inputSchema junto a input_schema,
ping, 202 en notificaciones. No llaman a OpenAI ni a Supabase (todo stub)."""

import os
import sys

import pytest
from fastapi.testclient import TestClient

os.environ.setdefault("OPENAI_API_KEY", "stub")
os.environ.setdefault("SUPABASE_URL", "http://stub.invalid")
os.environ.setdefault("SUPABASE_KEY", "stub")
os.environ.setdefault("HELIUS_API_KEY", "stub")
os.environ.setdefault("PAYMENT_WALLET", "stub")

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
import main  # noqa: E402
import mcp_router  # noqa: E402


def _rpc(method, params=None, id_=1, **kw):
    body = {"jsonrpc": "2.0", "method": method}
    if id_ is not None:
        body["id"] = id_
    if params is not None:
        body["params"] = params
    with TestClient(main.app) as c:
        return c.post("/mcp", json=body, **kw)


def test_tools_list_has_both_schema_keys_and_same_content():
    r = _rpc("tools/list")
    assert r.status_code == 200
    tool = r.json()["result"]["tools"][0]
    assert tool["name"] == "sanitize_pii"
    assert tool["input_schema"] == tool["inputSchema"]
    assert tool["inputSchema"]["type"] == "object"
    assert tool["inputSchema"]["required"] == ["text"]


def test_get_manifest_keeps_legacy_key_and_adds_new():
    with TestClient(main.app) as c:
        tool = c.get("/mcp").json()["tools"][0]
    assert "input_schema" in tool and "inputSchema" in tool


def test_ping_returns_empty_result_with_same_id():
    r = _rpc("ping", id_=7)
    assert r.status_code == 200
    assert r.json() == {"jsonrpc": "2.0", "id": 7, "result": {}}


@pytest.mark.parametrize("method", ["notifications/initialized", "notifications/cancelled"])
def test_notifications_return_202_without_body(method):
    r = _rpc(method, id_=None)
    assert r.status_code == 202
    assert r.content == b""


def test_initialize_and_unknown_method_unchanged():
    r = _rpc("initialize")
    assert r.json()["result"]["serverInfo"]["name"] == "trustboost"
    r = _rpc("does/not/exist")
    assert r.json()["error"]["code"] == -32601


def test_tools_call_trial_path_unchanged(monkeypatch):
    calls = {"inc": 0}

    async def fake_count(w): return 0
    async def fake_inc(w): calls["inc"] += 1
    async def fake_gpt(text, *a, **k): return {"entities": [], "cleaned_text": text}

    monkeypatch.setattr(main, "get_trial_count", fake_count)
    monkeypatch.setattr(main, "increment_trial", fake_inc)
    monkeypatch.setattr(main, "gpt_sanitize", fake_gpt)
    r = _rpc("tools/call", {"name": "sanitize_pii", "arguments": {"text": "hola mundo"}})
    assert r.status_code == 200
    assert "result" in r.json()
    assert calls["inc"] == 1


def test_legacy_simple_format_unchanged_for_unknown_tool():
    with TestClient(main.app) as c:
        r = c.post("/mcp", json={"tool": "nope", "input": {}})
    assert r.status_code == 400
