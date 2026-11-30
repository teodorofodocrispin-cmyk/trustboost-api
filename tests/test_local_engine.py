"""Tests offline del modo local (local_engine.py + su conexion en /sanitize). Sin OpenAI, sin Supabase."""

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
import local_engine  # noqa: E402
import main  # noqa: E402

CPF = "529.982.247-25"
CNPJ = "11.222.333/0001-81"
CARD = "4111111111111111"
IBAN = "GB82 WEST 1234 5698 7654 32"


@pytest.fixture(autouse=True)
def no_ner(monkeypatch):
    # los tests de reglas no dependen de que spaCy este instalado
    monkeypatch.setattr(local_engine, "_ner", lambda: None)


def _out(text):
    r = local_engine.sanitize(text)
    return r["cleaned_text"], {e["type"] for e in r["entities"]}


@pytest.mark.parametrize("text,needle,etype", [
    (f"Mi CPF es {CPF}.", CPF, "cpf"),
    (f"CNPJ: {CNPJ}", CNPJ, "cnpj"),
    (f"Adjunto {CARD} para el trámite.", CARD, "credit_card"),          # sin palabra de contexto
    ("Tarjeta 4111 1111 1111 1111 vence pronto", "4111 1111 1111 1111", "credit_card"),
    ("Escribe a ana.perez@correo.co por favor", "ana.perez@correo.co", "email"),
    ("Mi celular: +57 300 123 4567", "+57 300 123 4567", "phone"),
    ("Llámame, tel: 300 123 4567", "300 123 4567", "phone"),
    (f"Cuenta {IBAN} del cliente", IBAN, "iban"),
    ("la llave sk-proj-abcdefghijklmnopqrstuvwx1234", "sk-proj-abcdefghijklmnopqrstuvwx1234", "api_key"),
    ("password: Tr0ub4dor&3", "Tr0ub4dor&3", "password"),
    ("contraseña es hunter2022", "hunter2022", "password"),
    ("SSN 123-45-6789 en el formulario", "123-45-6789", "ssn"),
    ("tok eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxMjM0NTY3ODkwIn0.abcdefghijk1234", "eyJhbGciOiJIUzI1NiJ9", "jwt"),
])
def test_detects_and_removes(text, needle, etype):
    out, types = _out(text)
    assert needle not in out
    assert etype in types
    assert "[REDACTED]" in out


def test_private_key_block_is_removed():
    pem = "-----BEGIN PRIVATE KEY-----\nMIIEvQIBADANBgkq\n-----END PRIVATE KEY-----"
    out, types = _out(f"llave:\n{pem}\nfin")
    assert "MIIEvQ" not in out and "private_key" in types


@pytest.mark.parametrize("text", [
    "El pedido 12345678901 fue procesado a las 14:30.",
    "Total cobrado $ 45,230 en la factura interna.",
    "La reunión del equipo es el martes a las 10:00 en la sala 3.",
    "Ticket 98765432109 abierto por el área de soporte.",
    "El lote 20261130 salió de la bodega con 240 unidades.",
    "Versión 3.11.2 publicada el 2026-11-30.",
    "Referencia 1234567890123456 de la orden",           # 16 digitos sin prefijo/Luhn de tarjeta
])
def test_controls_not_flagged(text):
    out, types = _out(text)
    assert out == text and not types


def test_bare_twelve_digits_without_context_is_not_my_number():
    out, types = _out("Código 123456789018 del lote")
    assert "jp_my_number" not in types


def test_overlap_keeps_one_redaction_per_value():
    out, _ = _out(f"{CPF} y {CPF}")
    assert out == "[REDACTED] y [REDACTED]"


def test_info_is_honest_when_names_layer_missing():
    info = local_engine.info()
    assert info["llm_used"] is False and info["text_sent_to_third_party"] is False
    assert "street_addresses" in info["does_not_cover"] and "person_names" in info["does_not_cover"]


def test_info_lists_names_when_layer_available(monkeypatch):
    monkeypatch.setattr(local_engine, "_ner", lambda: object())
    info = local_engine.info()
    assert "person_names_latin_scripts" in info["covers"] and "person_names" not in info["does_not_cover"]


def test_requested_by_header_or_query():
    class R:  # objeto minimo con la forma de Request
        def __init__(self, h=None, q=None): self.headers, self.query_params = h or {}, q or {}
    assert local_engine.requested(R({"x-tb-mode": "local"}))
    assert local_engine.requested(R(q={"mode": "LOCAL"}))
    assert not local_engine.requested(R({"x-tb-mode": "other"}))
    assert not local_engine.requested(R())
    assert not local_engine.requested(object())          # nunca lanza


# ── conexion con /sanitize ────────────────────────────────────────────────
@pytest.fixture
def stubs(monkeypatch):
    st = {"gpt": 0, "audit": []}

    async def gpt(text, *a, **k):
        st["gpt"] += 1
        return {"entities": [], "cleaned_text": text}

    async def tcount(w): return 0
    async def tinc(w): pass
    async def audit(*a, **k): st["audit"].append(a); return 1

    monkeypatch.setattr(main, "gpt_sanitize", gpt)
    monkeypatch.setattr(main, "get_trial_count", tcount)
    monkeypatch.setattr(main, "increment_trial", tinc)
    monkeypatch.setattr(main, "log_audit", audit)
    return st


def _post(headers=None, params=None, text=f"Mi CPF es {CPF} y mi correo es a@b.co"):
    with TestClient(main.app) as c:
        return c.post("/sanitize", json={"text": text, "tx_hash": "TRIAL", "wallet_address": "w-test"},
                      headers=headers or {}, params=params or {})


def test_local_mode_never_calls_llm_and_redacts(stubs):
    r = _post(headers={"X-TB-Mode": "local"})
    assert r.status_code == 200, r.text
    d = r.json()["data"]
    assert stubs["gpt"] == 0
    assert CPF not in d["sanitized_content"] and "a@b.co" not in d["sanitized_content"]
    assert d["redaction_source"] == "local"
    assert d["engine"]["llm_used"] is False
    assert d["entities_removed"] is True and d["safety_score"] > 0


def test_local_mode_via_query_param(stubs):
    r = _post(params={"mode": "local"})
    assert r.status_code == 200 and stubs["gpt"] == 0
    assert r.json()["data"]["engine"]["mode"] == "local"


def test_default_path_unchanged_still_uses_llm(stubs):
    r = _post()
    assert r.status_code == 200
    assert stubs["gpt"] == 1
    d = r.json()["data"]
    assert "engine" not in d and d["redaction_source"] != "local"


def test_local_mode_still_enforces_trial_quota(stubs, monkeypatch):
    async def full(w): return main.TRIAL_QUOTA
    monkeypatch.setattr(main, "get_trial_count", full)
    r = _post(headers={"X-TB-Mode": "local"})
    assert r.status_code == 402 and stubs["gpt"] == 0


def test_names_layer_with_real_model_if_installed(monkeypatch):
    spacy = pytest.importorskip("spacy")
    try:
        spacy.load("es_core_news_sm")
    except Exception:
        pytest.skip("modelo es_core_news_sm no instalado")
    monkeypatch.undo()  # quita el stub de _ner del fixture autouse
    monkeypatch.setattr(local_engine, "_ner_state", {"nlp": None, "tried": False})
    out, types = _out("Hola, soy Valentina Rojas Quintero y escribo por mi pedido.")
    assert "Valentina" not in out and "person_name" in types


# ── filtro de falsos positivos de nombres (saludos, tratamientos, minusculas) ──
@pytest.mark.parametrize("text,start,end,expected", [
    ("Hola, soy Camilo", 0, 4, None),                                   # "Hola" solo
    ("Hola Valentina Rojas", 0, 20, "Valentina Rojas"),                  # recorta el saludo inicial
    ("Estimada Juliana Mendoza", 0, 24, "Juliana Mendoza"),
    ("Sr. Andrés Vargas", 0, 17, "Andrés Vargas"),
    ("your order", 0, 4, None),                                          # minuscula: no es nombre propio
    ("Gracias", 0, 7, None),
    ("Valentina Rojas Quintero", 0, 24, "Valentina Rojas Quintero"),     # nombre normal intacto
    ("Al", 0, 2, None),                                                  # demasiado corto
])
def test_clean_person(text, start, end, expected):
    span = local_engine._clean_person(text, start, end)
    assert (text[span[0]:span[1]] if span else None) == expected


def test_greeting_not_redacted_when_ner_flags_it(monkeypatch):
    class Ent:
        def __init__(self, t, s, e): self.text, self.start_char, self.end_char, self.label_ = t, s, e, "PER"

    class Doc:
        ents = [Ent("Hola", 0, 4), Ent("Valentina Rojas", 10, 25)]

    monkeypatch.setattr(local_engine, "_ner", lambda: (lambda t: Doc()))
    out, types = _out("Hola, soy Valentina Rojas y escribo.")
    assert out.startswith("Hola,") and "Valentina" not in out and "person_name" in types
