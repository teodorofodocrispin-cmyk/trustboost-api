"""Los textos publicos (llms.txt, agent cards, pricing, portada, MCP) no deben afirmar cosas que no medimos
ni cumplimos: retencion automatica de 90 dias, precision/recall 1.000, 200 ms, "compliant", "never stored"."""

import json
import os
import sys

from fastapi.testclient import TestClient

os.environ.setdefault("OPENAI_API_KEY", "stub")
os.environ.setdefault("SUPABASE_URL", "http://stub.invalid")
os.environ.setdefault("SUPABASE_KEY", "stub")
os.environ.setdefault("HELIUS_API_KEY", "stub")
os.environ.setdefault("PAYMENT_WALLET", "stub")

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
import main  # noqa: E402

FORBIDDEN = [
    "90-day", "90 days", '"retention_days": 90', "Precision: 1.000", '"precision": 1.0', "Avg latency: ~200ms",
    "never stored", "Raw input never stored", "EU AI Act compliant", "EU-AI-Act compliant", "latency_ms\": 200",
    "only PII sanitizer", "The only PII", "Every paid sanitization", "Every sanitization anchored",
    "verifiable forever", "Verifiable forever", "forever.", "uptime_percent", "99.9",
    "enforcement August 2, 2026", "2026-08-02", "Immutable proof", "immutable audit trail", "hash commits input to output",
    # preview = 3 por IP cada 24 h (el codigo); /demo es otro endpoint (3/hora), no un alias
    "3 requests per IP per hour", "3 per IP per hour", "3/IP/hour. 500", "Free (3/IP/hour)", "Alias for /sanitize/preview",
    # el recibo en Solana es opcional y de mejor esfuerzo, no una prueba garantizada
    "with on-chain proof", "sanitizations + on-chain proof", "proof_of_sanitization_solana",
]


def _public_paths():
    out = []
    for r in main.app.routes:
        path, methods = getattr(r, "path", ""), getattr(r, "methods", set()) or set()
        if "GET" in methods and "{" not in path and (path.endswith((".txt", ".md", ".json")) or path in ("/", "/mcp")):
            out.append(path)
    return sorted(set(out))


def test_public_docs_have_no_unverified_claims():
    paths = _public_paths()
    assert "/llms.txt" in paths and "/pricing.md" in paths
    bad = []
    with TestClient(main.app) as c:
        for p in paths:
            r = c.get(p)
            if r.status_code != 200:
                continue
            for f in FORBIDDEN:
                if f in r.text:
                    bad.append((p, f))
    assert not bad, bad


def test_agent_description_receipt_flags_and_preview_scope_are_honest():
    with TestClient(main.app) as c:
        raw = c.get("/.well-known/agent-description.json").text
        j = json.loads(raw)
        pol = c.get("/policy").json()
    # el recibo de Solana es opcional y de mejor esfuerzo: no hay claves que lo presenten como garantizado
    assert '"on_chain_proof"' not in raw and '"on_chain_anchor"' not in raw
    assert j["capabilities"]["flags"]["on_chain_receipt_best_effort"] is True
    assert j["trust"]["audit_trail"]["on_chain_receipt_best_effort"] is True
    assert j["payment"]["tiers"]["paid"]["on_chain_receipt_best_effort"] is True
    # /sanitize/preview limita 3 por IP cada 24 h y 500 caracteres (demo_router.py)
    prev = j["payment"]["tiers"]["preview"]
    assert prev["scope"] == "per_ip_per_24h" and prev["endpoint"] == "/sanitize/preview" and prev["max_chars"] == 500
    assert pol["last_updated"] >= "2026-12-01"


def test_agent_card_declares_third_party_processing_and_measured_numbers():
    with TestClient(main.app) as c:
        j = c.get("/.well-known/agent-description.json").json()
    comp = j["compliance"]["data_handling"]
    assert comp["raw_input_stored"] is False and comp["retention_days"] is None
    assert "OpenAI" in comp["third_party_processing"]["default_mode"]
    assert j["performance"]["benchmarks"]["planted_pii_redacted"] == "89/90"
