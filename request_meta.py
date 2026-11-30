"""Registro de metadatos de peticiones (ADITIVO).

Objetivo: poder distinguir uso interno de uso externo. Guarda, por petición, solo
método, path (sin query), status, hash de IP, user-agent, referer y si traía cabecera
de pago. NUNCA guarda el body ni la IP en claro. No modifica ninguna respuesta ni
ninguna tabla existente; escribe en la tabla nueva `request_meta` en segundo plano.

Seguridad operativa:
- Si la escritura falla, solo se imprime un aviso; la petición del usuario no se ve afectada.
- Si la tabla no existe (404), se desactiva sola hasta el próximo reinicio.
- Tope por hora (REQUEST_META_MAX_PER_HOUR, 3000 por defecto) para que un flood no llene la BD.
- Interruptor: REQUEST_META_ENABLED=false.
"""
import asyncio
import hashlib
import os
import time

import httpx
from starlette.requests import Request

_SKIP_PATHS = {"/health", "/favicon.ico"}
_PAYMENT_HEADERS = {"x-payment", "payment-signature", "x402-payment", "authorization"}
_MAX_PER_HOUR = int(os.getenv("REQUEST_META_MAX_PER_HOUR", "3000"))
_window = {"start": 0.0, "n": 0}
_disabled = {"v": False}
_tasks: set = set()


def _client_ip(request: Request) -> str:
    forwarded = request.headers.get("x-forwarded-for")
    if forwarded:
        return forwarded.split(",")[0].strip()
    return request.client.host if request.client else "unknown"


def _hash_ip(ip: str) -> str:
    # Sin sal por defecto = mismo método que demo_requests. Con IP_HASH_SALT es más privado.
    salt = os.getenv("IP_HASH_SALT", "")
    return hashlib.sha256((salt + ip).encode()).hexdigest()[:16]


def build_record(request: Request, status: int, duration_ms: int | None = None) -> dict:
    h = request.headers
    rec = {
        "method": request.method,
        "route": request.url.path[:200],
        "status": status,
        "ip_hash": _hash_ip(_client_ip(request)),
        "user_agent": (h.get("user-agent") or "")[:200],
        "referer": (h.get("referer") or "")[:200],
        "has_payment": any(k in h for k in _PAYMENT_HEADERS),
    }
    if duration_ms is not None:  # columna nullable duration_ms (migracion 2026-11-30_request_meta_duration)
        rec["duration_ms"] = duration_ms
    return rec


def _allow() -> bool:
    now = time.time()
    if now - _window["start"] > 3600:
        _window["start"], _window["n"] = now, 0
    _window["n"] += 1
    return _window["n"] <= _MAX_PER_HOUR


async def _insert(record: dict) -> None:
    try:
        from main import SUPABASE_URL, SUPABASE_HEADERS, _warn_write_failure
        async with httpx.AsyncClient(timeout=5) as client:
            r = await client.post(f"{SUPABASE_URL}/rest/v1/request_meta", headers=SUPABASE_HEADERS, json=record)
        if r.status_code == 404:
            _disabled["v"] = True
            print("[request_meta] table not found: logging disabled until restart")
        else:
            _warn_write_failure("request_meta", r)
    except Exception as e:  # nunca debe afectar al usuario
        print(f"[request_meta] insert error: {type(e).__name__}")


def install(app) -> None:
    @app.middleware("http")
    async def request_meta_middleware(request: Request, call_next):
        _t0 = time.perf_counter()
        response = await call_next(request)
        _ms = int((time.perf_counter() - _t0) * 1000)
        try:
            if (
                request.url.path not in _SKIP_PATHS
                and not _disabled["v"]
                and os.getenv("REQUEST_META_ENABLED", "true").lower() != "false"
                and _allow()
            ):
                task = asyncio.create_task(_insert(build_record(request, response.status_code, _ms)))
                _tasks.add(task)
                task.add_done_callback(_tasks.discard)
        except Exception:
            pass
        return response
