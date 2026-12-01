"""Arreglos urgentes de la revision del 2026-12-01 (offline, sin credenciales):

1. Un pago on-chain DIRECTO (transactionHash) vale UNA sola llamada y falla cerrado.
2. /sanitize/preview: tope de caracteres, sin sleep de 4 h, tope global y memoria acotada.
"""

import asyncio
import base64
import json
import os
import sys
import time

import pytest
from fastapi.testclient import TestClient

os.environ.setdefault("OPENAI_API_KEY", "stub")
os.environ.setdefault("SUPABASE_URL", "http://stub.invalid")
os.environ.setdefault("SUPABASE_KEY", "stub")
os.environ.setdefault("HELIUS_API_KEY", "stub")
os.environ.setdefault("PAYMENT_WALLET", "stub")

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
import main  # noqa: E402
import demo_router  # noqa: E402
import x402_direct_verify as xdv  # noqa: E402

GPT_OK = {
    "status": "success",
    "cleaned_text": "mail [REDACTED]",
    "entities": [{"type": "email", "category": "PRIVATE", "redacted_text": "a@b.c"}],
}
TX = "0x" + "ab" * 32


def _hdr(tx=TX):
    env = {"x402Version": 2, "network": "eip155:8453", "transactionHash": tx}
    return base64.b64encode(json.dumps(env).encode()).decode()


class _FakeResp:
    def __init__(self, status):
        self.status_code = status
        self.text = ""


def _fake_client(status=None, exc=None, seen=None):
    class _C:
        def __init__(self, *a, **k):
            pass

        async def __aenter__(self):
            return self

        async def __aexit__(self, *a):
            return False

        async def post(self, url, **kw):
            if seen is not None:
                seen.append((url, kw.get("json")))
            if exc:
                raise exc
            return _FakeResp(status)

    return _C


# ── 1. Pago directo de un solo uso ────────────────────────────────────────────
def test_claim_first_use_true_and_conflict_false(monkeypatch):
    seen = []
    monkeypatch.setattr(main.httpx, "AsyncClient", _fake_client(201, seen=seen))
    assert asyncio.run(main.claim_direct_payment(TX)) is True
    assert seen[0][0].endswith("/rest/v1/usdc_used_hashes")
    monkeypatch.setattr(main.httpx, "AsyncClient", _fake_client(409))
    assert asyncio.run(main.claim_direct_payment(TX)) is False


@pytest.mark.parametrize("status", [401, 403, 404, 500, 503])
def test_claim_fails_closed_on_supabase_errors(monkeypatch, status):
    monkeypatch.setattr(main.httpx, "AsyncClient", _fake_client(status))
    assert asyncio.run(main.claim_direct_payment(TX)) is False


def test_claim_fails_closed_when_supabase_unreachable(monkeypatch):
    monkeypatch.setattr(main.httpx, "AsyncClient", _fake_client(exc=RuntimeError("down")))
    assert asyncio.run(main.claim_direct_payment(TX)) is False


def test_normalize_direct_tx():
    h = "ab" * 32
    assert main._normalize_direct_tx("0x" + h.upper()) == h
    assert main._normalize_direct_tx(h) == h
    sol = "5" * 44 + "aB" + "9" * 42  # base58: distingue mayusculas, no se toca
    assert main._normalize_direct_tx(sol) == sol


@pytest.fixture
def paid_client(monkeypatch):
    calls = {"openai": 0, "chain": 0}

    async def fake_base(tx, pay_to, amount_micro):
        calls["chain"] += 1
        return True, "0xPAYER"

    async def fake_gpt(text, *a, **k):
        calls["openai"] += 1
        return GPT_OK

    async def fake_log(*a, **k):
        return None

    monkeypatch.setattr(xdv, "_verify_base", fake_base)
    monkeypatch.setattr(main, "gpt_sanitize", fake_gpt)
    monkeypatch.setattr(main, "log_audit", fake_log)
    return TestClient(main.app), calls


def test_same_direct_payment_cannot_be_replayed(paid_client, monkeypatch):
    c, calls = paid_client
    used = set()

    async def fake_claim(tx):
        k = main._normalize_direct_tx(tx)
        if k in used:
            return False
        used.add(k)
        return True

    monkeypatch.setattr(main, "claim_direct_payment", fake_claim)
    codes = [c.post("/sanitize/quick", json={"text": f"mail a@b.c {i}"},
                    headers={"PAYMENT-SIGNATURE": _hdr()}).status_code for i in range(3)]
    assert codes == [200, 402, 402], codes
    assert calls["openai"] == 1, "solo la primera llamada debe llegar a OpenAI"
    # un hash distinto sigue siendo una compra nueva y valida
    other = c.post("/sanitize/quick", json={"text": "mail a@b.c"},
                   headers={"PAYMENT-SIGNATURE": _hdr("0x" + "cd" * 32)})
    assert other.status_code == 200


def test_direct_payment_rejected_if_claim_cannot_be_recorded(paid_client, monkeypatch):
    c, calls = paid_client
    monkeypatch.setattr(main.httpx, "AsyncClient", _fake_client(500))  # Supabase rechaza la escritura
    r = c.post("/sanitize/quick", json={"text": "mail a@b.c"}, headers={"PAYMENT-SIGNATURE": _hdr()})
    assert r.status_code == 402
    assert calls["openai"] == 0


# ── 2. /sanitize/preview ──────────────────────────────────────────────────────
@pytest.fixture
def preview(monkeypatch):
    demo_router._rate_store.clear()
    demo_router._global.update({"start": None, "n": 0})
    state = {"openai": 0}

    async def fake_gpt(text, *a, **k):
        state["openai"] += 1
        return GPT_OK

    monkeypatch.setattr(main, "gpt_sanitize", fake_gpt)
    yield TestClient(main.app), state
    demo_router._rate_store.clear()
    demo_router._global.update({"start": None, "n": 0})


def test_preview_rejects_text_over_limit_without_calling_openai(preview):
    c, state = preview
    r = c.post("/sanitize/preview", json={"text": "x" * (demo_router.PREVIEW_MAX_CHARS + 1)})
    assert r.status_code == 413 and state["openai"] == 0
    ok = c.post("/sanitize/preview", json={"text": "mail a@b.c"})
    assert ok.status_code == 200


def test_preview_cooldown_answers_immediately_not_after_hours(preview):
    c, _ = preview
    h = {"X-Forwarded-For": "9.9.9.9"}
    codes = [c.post("/sanitize/preview", json={"text": "mail a@b.c"}, headers=h).status_code for _ in range(3)]
    assert codes == [200, 200, 200]
    assert c.post("/sanitize/preview", json={"text": "mail a@b.c"}, headers=h).status_code == 429  # entra en cooldown
    t0 = time.time()
    r = c.post("/sanitize/preview", json={"text": "mail a@b.c"}, headers=h)
    assert r.status_code == 429 and (time.time() - t0) < 3, "en cooldown NO debe dormir"
    assert r.headers.get("retry-after") == str(demo_router.COOLDOWN_HOURS * 3600)


def test_preview_global_cap_stops_spoofed_ip_rotation(preview, monkeypatch):
    c, state = preview
    monkeypatch.setattr(demo_router, "PREVIEW_GLOBAL_PER_HOUR", 5)
    codes = [c.post("/sanitize/preview", json={"text": "mail a@b.c"},
                    headers={"X-Forwarded-For": f"10.0.0.{i}"}).status_code for i in range(12)]
    assert codes.count(200) == 5 and codes.count(429) == 7, codes
    assert state["openai"] == 5, "con IPs falsas distintas el gasto en OpenAI queda acotado"


def test_preview_store_is_bounded(preview, monkeypatch):
    monkeypatch.setattr(demo_router, "_STORE_MAX", 50)
    for i in range(500):
        demo_router._check_rate_limit(f"1.1.{i // 250}.{i % 250}")
    assert len(demo_router._rate_store) <= 50


def test_preview_does_not_log_raw_ip(preview, caplog):
    import logging
    c, _ = preview
    with caplog.at_level(logging.INFO, logger="trustboost.preview"):
        c.post("/sanitize/preview", json={"text": "mail a@b.c"}, headers={"X-Forwarded-For": "203.0.113.77"})
    assert "203.0.113.77" not in caplog.text
