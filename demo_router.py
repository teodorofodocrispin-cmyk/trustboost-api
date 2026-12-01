# demo_router.py
# Marketing endpoint — /sanitize/preview
# Zero changes to core model. Read-only addition.

from datetime import datetime, timedelta
from fastapi import APIRouter, Request, HTTPException
from pydantic import BaseModel
import os

router = APIRouter()

_rate_store: dict = {}

PREVIEW_LIMIT = 3
WINDOW_HOURS = 24
COOLDOWN_HOURS = 4

# Topes de seguridad (aditivos). La IP sale de X-Forwarded-For, que un cliente puede falsificar:
# por eso, ademas del limite por IP, hay un tope GLOBAL por hora que acota el gasto en OpenAI
# aunque alguien rote IPs falsas, y un maximo de entradas en memoria.
PREVIEW_MAX_CHARS = int(os.getenv("PREVIEW_MAX_CHARS", "500"))          # lo que promete la documentacion publica
PREVIEW_GLOBAL_PER_HOUR = int(os.getenv("PREVIEW_GLOBAL_PER_HOUR", "200"))
_STORE_MAX = 5000
_global = {"start": None, "n": 0}

TRIAL_URL = "https://github.com/teodorofodocrispin-cmyk/TrustBoost-PII-Sanitizer#trial"


class PreviewRequest(BaseModel):
    text: str


def _get_client_ip(request: Request) -> str:
    forwarded = request.headers.get("x-forwarded-for")
    if forwarded:
        return forwarded.split(",")[0].strip()
    return request.client.host


def _global_allow() -> bool:
    """Tope global de previews por hora (independiente de la IP declarada)."""
    now = datetime.utcnow()
    if _global["start"] is None or now - _global["start"] > timedelta(hours=1):
        _global["start"], _global["n"] = now, 0
    if _global["n"] >= PREVIEW_GLOBAL_PER_HOUR:
        return False
    _global["n"] += 1
    return True


def _prune_store(now) -> None:
    """Evita que _rate_store crezca sin limite (una entrada por IP vista)."""
    if len(_rate_store) < _STORE_MAX:
        return
    for k in [k for k, v in _rate_store.items() if now - v["window_start"] > timedelta(hours=WINDOW_HOURS)]:
        _rate_store.pop(k, None)
    while len(_rate_store) >= _STORE_MAX:  # si aun asi esta lleno, sale la mas antigua
        _rate_store.pop(min(_rate_store, key=lambda k: _rate_store[k]["window_start"]), None)


def _check_rate_limit(ip: str) -> tuple[bool, bool]:
    now = datetime.utcnow()
    record = _rate_store.get(ip)

    if record is None:
        _prune_store(now)
        import hashlib, logging  # la IP nunca se escribe en claro en los logs
        logging.getLogger("trustboost.preview").info(
            f"[PREVIEW] new IP hash: {hashlib.sha256(ip.encode()).hexdigest()[:8]}")
        _rate_store[ip] = {"count": 1, "window_start": now, "cooldown_until": None}
        return True, False

    if record["cooldown_until"] and now < record["cooldown_until"]:
        return False, True

    if now - record["window_start"] > timedelta(hours=WINDOW_HOURS):
        _rate_store[ip] = {"count": 1, "window_start": now, "cooldown_until": None}
        return True, False

    if record["count"] < PREVIEW_LIMIT:
        record["count"] += 1
        return True, False

    record["cooldown_until"] = now + timedelta(hours=COOLDOWN_HOURS)
    return False, True


@router.post("/sanitize/preview")
async def sanitize_preview(payload: PreviewRequest, request: Request):
    from main import gpt_sanitize, enforce_redaction, compute_score

    if len(payload.text) > PREVIEW_MAX_CHARS:
        raise HTTPException(status_code=413, detail={
            "message": f"Preview accepts at most {PREVIEW_MAX_CHARS} characters.",
            "next": TRIAL_URL
        })

    ip = _get_client_ip(request)
    allowed, in_cooldown = _check_rate_limit(ip)

    if in_cooldown or not allowed:
        # Antes, en cooldown la peticion dormia 4 horas (asyncio.sleep(14400)) manteniendo la
        # conexion y la memoria ocupadas: un vector de agotamiento de recursos. Ahora responde ya.
        raise HTTPException(status_code=429, detail={
            "message": "Preview limit reached.",
            "next": TRIAL_URL
        }, headers={"Retry-After": str(COOLDOWN_HOURS * 3600)} if in_cooldown else None)

    if not _global_allow():
        raise HTTPException(status_code=429, detail={
            "message": "Preview is temporarily busy. Try again later or use the trial.",
            "next": TRIAL_URL
        }, headers={"Retry-After": "3600"})

    try:
        result = await gpt_sanitize(payload.text)
        entities = result.get("entities", [])
        sanitized, _, _ = enforce_redaction(payload.text, result.get("cleaned_text", ""), entities)
        score, category = compute_score(entities)
    except Exception:
        raise HTTPException(status_code=503, detail="Service temporarily unavailable.")

    ip_record = _rate_store.get(ip, {})
    remaining = max(0, PREVIEW_LIMIT - ip_record.get("count", 0))

    return {
        "sanitized_content": sanitized,
        "safety_score": score,
        "risk_category": category,
        "demo": True,
        "requests_remaining": remaining,
        "next": TRIAL_URL
    }
