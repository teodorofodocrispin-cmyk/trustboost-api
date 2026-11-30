"""Tests offline del cierre del bypass de pago en MCP: un tx_hash distinto de TRIAL ya no se salta
la verificacion. Todo stub: sin OpenAI, sin Supabase, sin RPC."""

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

BASE_TX = "0x" + "ab" * 32
SOL_TX = "5Kq" + "Zx" * 40  # mixto: las firmas Solana distinguen mayusculas


@pytest.fixture
def state(monkeypatch):
    st = {"gpt": 0, "paid_inc": 0, "registered": [], "verified": [], "known": set(), "count": 0, "valid": False}

    async def gpt(text, *a, **k):
        st["gpt"] += 1
        return {"entities": [], "cleaned_text": text}

    async def replay(tx): return tx in st["known"]
    async def count(tx): return st["count"]
    async def register(tx): st["registered"].append(tx); st["known"].add(tx)
    async def inc(tx): st["paid_inc"] += 1
    async def bverify(tx): st["verified"].append(("base", tx)); return st["valid"], 149.0
    async def hverify(tx): st["verified"].append(("sol", tx)); return st["valid"], 149.0
    async def tcount(w): return 0
    async def tinc(w): pass

    for name, fn in [("gpt_sanitize", gpt), ("check_replay", replay), ("get_paid_count", count),
                     ("register_tx_hash", register), ("increment_paid", inc), ("base_verify", bverify),
                     ("helius_verify", hverify), ("get_trial_count", tcount), ("increment_trial", tinc)]:
        monkeypatch.setattr(main, name, fn)
    return st


def _call(tx):
    body = {"jsonrpc": "2.0", "id": 1, "method": "tools/call",
            "params": {"name": "sanitize_pii", "arguments": {"text": "hola", "tx_hash": tx}}}
    with TestClient(main.app) as c:
        return c.post("/mcp", json=body).json()


def test_fake_tx_hash_is_rejected_and_sanitizer_not_called(state):
    r = _call("fake-hash-123")
    assert r["error"]["code"] == -32000
    assert "payment_address" in r["error"]["data"]
    assert "payment_address_base" in r["error"]["data"]
    assert "Payment not verified" in r["error"]["message"]
    assert "TRIAL" not in r["error"]["message"]
    assert state["gpt"] == 0 and state["paid_inc"] == 0 and state["registered"] == []


def test_valid_first_use_base_registers_and_counts(state):
    state["valid"] = True
    r = _call(BASE_TX)
    assert "result" in r
    assert state["verified"] == [("base", BASE_TX)]
    assert state["registered"] == [BASE_TX] and state["paid_inc"] == 1 and state["gpt"] == 1


def test_solana_signature_keeps_original_case(state):
    state["valid"] = True
    _call(SOL_TX)
    assert state["verified"] == [("sol", SOL_TX)]


def test_known_tx_with_quota_left_skips_onchain(state):
    state["known"].add(BASE_TX); state["count"] = 5
    r = _call(BASE_TX)
    assert "result" in r and state["verified"] == [] and state["paid_inc"] == 1


def test_known_tx_with_quota_exhausted_is_rejected(state):
    state["known"].add(BASE_TX); state["count"] = main.PAID_QUOTA
    r = _call(BASE_TX)
    assert r["error"]["code"] == -32000 and state["gpt"] == 0
    assert "Paid quota exhausted" in r["error"]["message"]


def test_empty_tx_hash_falls_back_to_trial_not_free_pass(state):
    r = _call("")
    assert "result" in r and state["verified"] == [] and state["paid_inc"] == 0


def test_trial_exhausted_keeps_original_message(monkeypatch, state):
    async def full(w): return main.TRIAL_QUOTA
    monkeypatch.setattr(main, "get_trial_count", full)
    r = _call("TRIAL")
    assert r["error"]["code"] == -32000
    assert r["error"]["message"] == "TRIAL quota exhausted. Send 149 USDC on Solana."
    assert r["error"]["data"] == {"payment_address": main.PAYMENT_WALLET}


def test_legacy_format_returns_402_with_clear_message(state):
    with TestClient(main.app) as c:
        r = c.post("/mcp", json={"tool": "sanitize_pii", "input": {"text": "hola", "tx_hash": "falso-1"}})
    assert r.status_code == 402
    assert "Payment not verified" in r.json()["error"]
    assert "payment_address" in r.json()


def test_payment_address_falls_back_to_historic_constant_when_env_missing(monkeypatch):
    import mcp_router
    monkeypatch.setattr(main, "PAYMENT_WALLET", None)
    assert mcp_router._solana_address() == mcp_router._SOLANA_ADDRESS
