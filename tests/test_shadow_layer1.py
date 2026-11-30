"""Tests offline de la capa 1 en sombra (shadow_layer1.py): apagada por defecto, no guarda texto ni
valores, no altera la respuesta de /sanitize, respeta la politica de contexto y los topes."""

import asyncio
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
import main  # noqa: E402
import shadow_layer1 as sh  # noqa: E402

CPF = "529.982.247-25"  # CPF de prueba valido (digitos verificadores correctos)
CNPJ = "11.222.333/0001-81"  # CNPJ de prueba valido
CARD = "4111111111111111"  # tarjeta de prueba (Luhn valido)


def test_scan_finds_valid_documents_with_check_digit():
    found = dict((t, v) for t, v in sh.scan(f"Mi CPF es {CPF} y el CNPJ {CNPJ}."))
    assert found["BR_CPF"] == CPF
    assert found["BR_CNPJ"] == CNPJ


def test_scan_rejects_wrong_check_digit():
    assert sh.scan("Mi CPF es 529.982.247-26") == []


def test_pure_digit_types_need_context():
    assert sh.scan(f"pedido {CARD} procesado") == []  # numero suelto: no cuenta
    assert [t for t, _ in sh.scan(f"tarjeta {CARD}")] == ["CARD"]


def test_office_numbers_are_not_flagged():
    for t in ["pedido 12345678901 procesado", "factura 12345678901234 emitida", "ticket 1234567890 abierto"]:
        assert sh.scan(t) == []


def test_compare_counts_only_and_no_values():
    rec = sh.compare(f"Mi CPF es {CPF}.", [{"redacted_text": CPF}], "general")
    assert rec["l1_count"] == 1 and rec["l1_covered"] == 1 and rec["l1_only"] == 0
    s = str(rec)
    assert CPF not in s and "529982247" not in s and "Mi CPF" not in s


def test_compare_flags_what_the_engine_missed():
    rec = sh.compare(f"Mi CPF es {CPF}.", [{"redacted_text": "otra cosa"}])
    assert rec["l1_only"] == 1
    assert rec["by_type"]["BR_CPF"] == {"found": 1, "covered": 0}


def test_coverage_ignores_formatting_differences():
    rec = sh.compare(f"Mi CPF es {CPF}.", [{"redacted_text": "52998224725"}])
    assert rec["l1_covered"] == 1


@pytest.fixture
def captured(monkeypatch):
    records = []

    async def fake_insert(record):
        records.append(record)

    monkeypatch.setattr(sh, "_insert", fake_insert)
    monkeypatch.setattr(sh, "_disabled", {"v": False})
    monkeypatch.setattr(sh, "_window", {"start": 0.0, "n": 0})
    monkeypatch.delenv("SHADOW_L1_ENABLED", raising=False)
    return records


def _observe(text, ents):
    async def run():
        sh.observe(text, ents, "general")
        await asyncio.sleep(0.05)

    asyncio.run(run())


def test_off_by_default(captured):
    _observe(f"Mi CPF es {CPF}", [])
    assert captured == []


def test_enabled_records_once(captured, monkeypatch):
    monkeypatch.setenv("SHADOW_L1_ENABLED", "true")
    _observe(f"Mi CPF es {CPF}", [])
    assert len(captured) == 1 and captured[0]["l1_only"] == 1


def test_hourly_cap(captured, monkeypatch):
    monkeypatch.setenv("SHADOW_L1_ENABLED", "true")
    monkeypatch.setattr(sh, "_MAX_PER_HOUR", 1)

    async def run():
        for _ in range(3):
            sh.observe("hola", [], "general")
        await asyncio.sleep(0.05)

    asyncio.run(run())
    assert len(captured) == 1


def test_observe_swallows_errors(monkeypatch):
    monkeypatch.setenv("SHADOW_L1_ENABLED", "true")
    monkeypatch.setattr(sh, "compare", lambda *a, **k: (_ for _ in ()).throw(RuntimeError("boom")))
    sh.observe("texto", [], "general")  # no debe lanzar


def _client(monkeypatch):
    async def zero(*a, **k):
        return 0

    async def none(*a, **k):
        return None

    monkeypatch.setattr(main, "get_trial_count", zero)
    monkeypatch.setattr(main, "increment_trial", none)
    monkeypatch.setattr(main, "log_audit", none)

    async def fake_gpt(text, *a, **k):
        return {"status": "success", "cleaned_text": "Mi correo es [REDACTED]",
                "entities": [{"type": "email", "category": "PRIVATE", "redacted_text": "a@b.c"}]}

    monkeypatch.setattr(main, "gpt_sanitize", fake_gpt)
    return TestClient(main.app)


def _post(client, text):
    r = client.post("/sanitize", json={"text": text, "tx_hash": "TRIAL", "wallet_address": "w"})
    assert r.status_code == 200, r.text
    return r.json()["data"]


def test_response_identical_with_shadow_on_and_off(captured, monkeypatch):
    c = _client(monkeypatch)
    text = f"Mi correo es a@b.c y mi CPF es {CPF}"
    off = _post(c, text)
    monkeypatch.setenv("SHADOW_L1_ENABLED", "true")
    on = _post(c, text)
    for k in ("sanitized_content", "safety_score", "risk_category", "entities", "redaction_source", "entities_removed"):
        assert off[k] == on[k], k
    assert len(captured) == 1  # solo la llamada con el interruptor encendido registro algo
    assert captured[0]["l1_only"] == 1 and CPF not in str(captured[0])


def test_response_unchanged_when_insert_fails(monkeypatch):
    async def boom(record):
        raise RuntimeError("db down")

    monkeypatch.setattr(sh, "_insert", boom)
    monkeypatch.setattr(sh, "_window", {"start": 0.0, "n": 0})
    monkeypatch.setenv("SHADOW_L1_ENABLED", "true")
    d = _post(_client(monkeypatch), "Mi correo es a@b.c")
    assert d["sanitized_content"] == "Mi correo es [REDACTED]"
