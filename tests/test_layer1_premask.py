"""Tests offline del pre-enmascarado (layer1_premask.py): apagado por defecto, el modelo no recibe los
documentos, la salida final es la misma que sin pre-enmascarar, y nunca empeora ante errores."""

import os
import sys

import pytest
from fastapi.testclient import TestClient

os.environ.setdefault("OPENAI_API_KEY", "stub")
os.environ.setdefault("SUPABASE_URL", "http://stub.invalid")
os.environ.setdefault("SUPABASE_KEY", "stub")
os.environ.setdefault("HELIUS_API_KEY", "stub")
os.environ.setdefault("PAYMENT_WALLET", "stub")
os.environ.setdefault("TRIAL_QUOTA", "1000")

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
import layer1_premask as pm  # noqa: E402
import main  # noqa: E402

CPF = "529.982.247-25"
CARD = "4111111111111111"
TEXT = f"Hola, soy Ana Pérez. Mi CPF es {CPF} y mi tarjeta {CARD}."


@pytest.fixture(autouse=True)
def _clean_env(monkeypatch):
    monkeypatch.delenv("PREMASK_L1_MODE", raising=False)
    monkeypatch.delenv("SHADOW_L1_ENABLED", raising=False)


def test_off_by_default_returns_text_untouched():
    assert pm.prepare(TEXT, {}) == (TEXT, [])


def test_header_mode_needs_header(monkeypatch):
    monkeypatch.setenv("PREMASK_L1_MODE", "header")
    assert pm.prepare(TEXT, {}) == (TEXT, [])
    masked, ents = pm.prepare(TEXT, {"x-tb-premask": "1"})
    assert CPF not in masked and CARD not in masked and masked.count("[REDACTED]") == 2
    assert {e["type"] for e in ents} == {"cpf", "credit_card"}


def test_all_mode_masks_without_header(monkeypatch):
    monkeypatch.setenv("PREMASK_L1_MODE", "all")
    masked, ents = pm.prepare(TEXT, {})
    assert "Ana Pérez" in masked  # nombres NO se tocan: siguen yendo al modelo
    assert len(ents) == 2


def test_categories_match_engine_prompt(monkeypatch):
    monkeypatch.setenv("PREMASK_L1_MODE", "all")
    cats = {e["type"]: e["category"] for e in pm.prepare(TEXT, {})[1]}
    assert cats == {"cpf": "PRIVATE", "credit_card": "CRITICAL"}


def test_unknown_mode_is_off(monkeypatch):
    monkeypatch.setenv("PREMASK_L1_MODE", "banana")
    assert pm.prepare(TEXT, {"x-tb-premask": "1"}) == (TEXT, [])


def test_no_documents_no_change(monkeypatch):
    monkeypatch.setenv("PREMASK_L1_MODE", "all")
    t = "pedido 12345678901 procesado a las 14:30"
    assert pm.prepare(t, {}) == (t, [])


def test_fails_open_to_original_on_error(monkeypatch):
    monkeypatch.setenv("PREMASK_L1_MODE", "all")
    monkeypatch.setattr(pm.shadow_layer1, "scan_spans", lambda t: (_ for _ in ()).throw(RuntimeError("x")))
    assert pm.prepare(TEXT, {}) == (TEXT, [])


def test_merge_drops_echoed_tag():
    l1 = [{"type": "cpf", "category": "PRIVATE", "redacted_text": CPF}]
    model = [{"type": "x", "category": "PRIVATE", "redacted_text": "[REDACTED]"},
             {"type": "name", "category": "PRIVATE", "redacted_text": "Ana Pérez"}]
    out = pm.merge(l1, model)
    assert [e["redacted_text"] for e in out] == [CPF, "Ana Pérez"]


# ---- a traves de /sanitize, con el modelo falso ----

def _client(monkeypatch, seen):
    async def zero(*a, **k):
        return 0

    async def none(*a, **k):
        return None

    monkeypatch.setattr(main, "get_trial_count", zero)
    monkeypatch.setattr(main, "increment_trial", none)
    monkeypatch.setattr(main, "log_audit", none)

    async def fake_gpt(text, *a, **k):
        seen.append(text)
        ents, cleaned = [], text
        for needle, typ, cat in [("Ana Pérez", "full_name", "PRIVATE"), (CPF, "cpf", "PRIVATE"), (CARD, "credit_card", "CRITICAL")]:
            if needle in cleaned:
                ents.append({"type": typ, "category": cat, "redacted_text": needle})
                cleaned = cleaned.replace(needle, "[REDACTED]")
        return {"status": "success", "cleaned_text": cleaned, "entities": ents}

    monkeypatch.setattr(main, "gpt_sanitize", fake_gpt)
    return TestClient(main.app)


def _post(client, text, headers=None):
    r = client.post("/sanitize", json={"text": text, "tx_hash": "TRIAL", "wallet_address": "w"}, headers=headers or {})
    assert r.status_code == 200, r.text
    return r.json()["data"]


def test_model_never_sees_documents_but_output_is_identical(monkeypatch):
    seen = []
    c = _client(monkeypatch, seen)
    off = _post(c, TEXT)
    assert CPF in seen[-1] and CARD in seen[-1]  # sin pre-enmascarar, el modelo ve todo
    monkeypatch.setenv("PREMASK_L1_MODE", "header")
    on = _post(c, TEXT, {"X-TB-Premask": "1"})
    assert CPF not in seen[-1] and CARD not in seen[-1] and "Ana Pérez" in seen[-1]
    for k in ("sanitized_content", "safety_score", "risk_category", "entities_removed"):
        assert off[k] == on[k], k
    key = lambda e: e["redacted_text"]
    assert sorted(off["entities"], key=key) == sorted(on["entities"], key=key)
    assert CPF not in on["sanitized_content"] and CARD not in on["sanitized_content"]


def test_header_mode_without_header_changes_nothing(monkeypatch):
    seen = []
    c = _client(monkeypatch, seen)
    monkeypatch.setenv("PREMASK_L1_MODE", "header")
    _post(c, TEXT)
    assert CPF in seen[-1]


def test_failsafe_still_redacts_everything(monkeypatch):
    c = _client(monkeypatch, [])

    async def failing(text, *a, **k):
        return main._failsafe_result(text)

    monkeypatch.setattr(main, "gpt_sanitize", failing)
    monkeypatch.setenv("PREMASK_L1_MODE", "all")
    d = _post(c, TEXT)
    assert d["sanitized_content"] == "[REDACTED]"
    assert d["redaction_source"] == "fallback_full_redaction"
