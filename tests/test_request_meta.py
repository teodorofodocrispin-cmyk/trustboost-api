"""Tests offline del registro de metadatos (request_meta.py): no guarda IP en claro ni query,
no registra /health, no altera la respuesta y se apaga con el interruptor o el tope por hora."""

import hashlib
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
import request_meta  # noqa: E402


@pytest.fixture
def captured(monkeypatch):
    records = []

    async def fake_insert(record):
        records.append(record)

    monkeypatch.setattr(request_meta, "_insert", fake_insert)
    monkeypatch.setattr(request_meta, "_disabled", {"v": False})
    monkeypatch.setattr(request_meta, "_window", {"start": 0.0, "n": 0})
    monkeypatch.delenv("REQUEST_META_ENABLED", raising=False)
    monkeypatch.delenv("IP_HASH_SALT", raising=False)
    return records


def _call(path, **kw):
    with TestClient(main.app) as c:
        resp = c.get(path, **kw)
        time.sleep(0.1)  # deja correr la tarea en segundo plano
    return resp


def test_records_hashed_ip_and_no_query(captured):
    resp = _call("/mcp?secret=abc", headers={"x-forwarded-for": "203.0.113.7, 10.0.0.1", "user-agent": "unit-test/1.0"})
    assert resp.status_code == 200
    assert len(captured) == 1
    rec = captured[0]
    assert rec["route"] == "/mcp"
    assert "secret" not in str(rec)
    assert "203.0.113.7" not in str(rec)
    assert rec["ip_hash"] == hashlib.sha256(b"203.0.113.7").hexdigest()[:16]
    assert rec["user_agent"] == "unit-test/1.0"
    assert rec["has_payment"] is False


def test_records_duration_ms(captured):
    _call("/mcp")
    assert isinstance(captured[0]["duration_ms"], int)
    assert 0 <= captured[0]["duration_ms"] < 5000


def test_build_record_without_duration_has_no_key():
    from starlette.requests import Request as R

    req = R({"type": "http", "method": "GET", "path": "/x", "headers": [], "query_string": b""})
    assert "duration_ms" not in request_meta.build_record(req, 200)


def test_salt_changes_hash(captured, monkeypatch):
    monkeypatch.setenv("IP_HASH_SALT", "s3")
    _call("/mcp", headers={"x-forwarded-for": "203.0.113.7"})
    assert captured[0]["ip_hash"] == hashlib.sha256(b"s3203.0.113.7").hexdigest()[:16]


def test_payment_header_flag(captured):
    _call("/mcp", headers={"payment-signature": "x"})
    assert captured[0]["has_payment"] is True


def test_health_not_logged(captured):
    _call("/health")
    assert captured == []


def test_kill_switch(captured, monkeypatch):
    monkeypatch.setenv("REQUEST_META_ENABLED", "false")
    _call("/mcp")
    assert captured == []


def test_hourly_cap(captured, monkeypatch):
    monkeypatch.setattr(request_meta, "_MAX_PER_HOUR", 2)
    with TestClient(main.app) as c:
        for _ in range(4):
            c.get("/mcp")
        time.sleep(0.2)
    assert len(captured) == 2


def test_response_unchanged_when_insert_fails(monkeypatch):
    async def boom(record):
        raise RuntimeError("db down")

    monkeypatch.setattr(request_meta, "_insert", boom)
    monkeypatch.setattr(request_meta, "_window", {"start": 0.0, "n": 0})
    with TestClient(main.app) as c:
        resp = c.get("/mcp")
        time.sleep(0.1)
    assert resp.status_code == 200
