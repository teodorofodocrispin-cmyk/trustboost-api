"""Capa 1 en SOMBRA (ADITIVO, apagada por defecto).

Que hace: despues de que el motor actual (gpt-4o-mini) responde en /sanitize, esta capa corre sobre el
mismo texto con reglas deterministas (forma + digito verificador, via python-stdnum) y compara lo que
encontro con las entidades del motor. Guarda SOLO conteos por tipo en la tabla `engine_shadow`.
NUNCA guarda el texto, ni los valores encontrados, ni nada que permita reconstruirlos.
NO modifica ninguna respuesta: no toca sanitized_content, entities, score ni el audit trail.

Para que sirve: medir con trafico real cuantos identificadores el motor actual NO detecta (l1_only) y
cuantos coinciden, antes de decidir si la capa local puede ser el motor por defecto (plan, fases 1 y 2).

Seguridad operativa:
- Interruptor: SHADOW_L1_ENABLED=true para encender. Por defecto esta APAGADA (no pasa nada al desplegar).
- Si falta python-stdnum, se desactiva sola. Si la tabla no existe (404), se desactiva hasta reiniciar.
- Tope por hora (SHADOW_L1_MAX_PER_HOUR, 2000 por defecto). Cualquier error se traga: la peticion no se afecta.
- Politica de contexto (medida en la prueba local): los tipos de numeros puros (tarjeta, My Number, NIT)
  exigen una palabra de contexto cerca; los demas no.
"""
import asyncio
import os
import re
import time

import httpx

_enabled_cache = {"mod": None}
_disabled = {"v": False}
_window = {"start": 0.0, "n": 0}
_tasks: set = set()
_MAX_PER_HOUR = int(os.getenv("SHADOW_L1_MAX_PER_HOUR", "2000"))
CONTEXT_REQUIRED = {"CARD", "JP_MY_NUMBER", "CO_NIT"}
CONTEXT = re.compile(
    r"(cpf|cnpj|cuit|cuil|rut|nit|curp|rfc|dni|c[eé]dula|my number|マイナンバー|documento|identifica|tarjeta|card)", re.I
)


def _load():
    """Carga perezosa de validadores. Devuelve dict de patrones o None si no hay stdnum."""
    if _enabled_cache["mod"] is not None:
        return _enabled_cache["mod"] or None
    try:
        from stdnum import luhn
        from stdnum.ar import cuit
        from stdnum.br import cnpj, cpf
        from stdnum.cl import rut
        from stdnum.co import nit
        from stdnum.mx import curp

        def my_number_ok(s: str) -> bool:
            s = re.sub(r"\s", "", s)
            if not re.fullmatch(r"\d{12}", s):
                return False
            tot = 0
            for n in range(1, 12):
                p = int(s[11 - n])
                q = n + 1 if n <= 6 else n - 5
                tot += p * q
            r = tot % 11
            return int(s[11]) == (0 if r <= 1 else 11 - r)

        pats = {
            "BR_CPF": (re.compile(r"(?<![\d.])\d{3}\.?\d{3}\.?\d{3}-?\d{2}(?![\d])"), cpf.is_valid),
            "BR_CNPJ": (re.compile(r"(?<![\d.])\d{2}\.?\d{3}\.?\d{3}/?\d{4}-?\d{2}(?![\d])"), cnpj.is_valid),
            "AR_CUIT": (re.compile(r"(?<!\d)\d{2}-?\d{8}-?\d(?!\d)"), cuit.is_valid),
            "CL_RUT": (re.compile(r"(?<![\d.])\d{1,2}\.?\d{3}\.?\d{3}-[\dkK](?![\d])"), rut.is_valid),
            "CO_NIT": (re.compile(r"(?<![\d.])\d{3}\.?\d{3}\.?\d{3}-\d(?![\d])"), nit.is_valid),
            "MX_CURP": (re.compile(r"\b[A-Z]{4}\d{6}[HM][A-Z]{5}[0-9A-Z]\d\b"), curp.is_valid),
            "CARD": (re.compile(r"(?<!\d)\d{13,19}(?!\d)"), luhn.is_valid),
            "JP_MY_NUMBER": (re.compile(r"(?<!\d)\d{4}\s?\d{4}\s?\d{4}(?!\d)"), my_number_ok),
        }
        _enabled_cache["mod"] = pats
        return pats
    except Exception:
        _enabled_cache["mod"] = False
        return None


def scan_spans(text: str, require_context: bool = True) -> list[tuple[str, str, int, int]]:
    """Devuelve [(tipo, valor, inicio, fin)] de identificadores con digito verificador valido.

    require_context=False (lo usa el modo local, que no tiene un LLM de respaldo) omite la palabra de contexto
    para los tipos de numeros puros; quien lo llame debe aplicar sus propios filtros."""
    pats = _load()
    if not pats:
        return []
    found = []
    for ent, (pat, ok) in pats.items():
        for m in pat.finditer(text):
            try:
                if not ok(m.group()):
                    continue
            except Exception:
                continue
            if require_context and ent in CONTEXT_REQUIRED and not CONTEXT.search(text[max(0, m.start() - 40): m.start()]):
                continue
            found.append((ent, m.group(), m.start(), m.end()))
    return found


def scan(text: str) -> list[tuple[str, str]]:
    """Devuelve [(tipo, valor)] de identificadores con digito verificador valido."""
    return [(ent, val) for ent, val, _s, _e in scan_spans(text)]


def _norm(s: str) -> str:
    return re.sub(r"[^0-9a-z]", "", (s or "").lower())


def compare(text: str, llm_entities: list, context: str = "general") -> dict:
    """Compara la capa 1 con las entidades del motor. El registro resultante NO contiene texto ni valores."""
    t0 = time.perf_counter()
    hits = scan(text)
    l1_us = int((time.perf_counter() - t0) * 1_000_000)
    ent_norms = [n for n in (_norm((e or {}).get("redacted_text", "")) for e in (llm_entities or [])) if len(n) >= 4]
    by_type: dict = {}
    covered = 0
    for ent, val in hits:
        v = _norm(val)
        cov = any(v in n or n in v for n in ent_norms)
        covered += int(cov)
        slot = by_type.setdefault(ent, {"found": 0, "covered": 0})
        slot["found"] += 1
        slot["covered"] += int(cov)
    return {
        "context": (context or "general")[:20],
        "text_len": len(text),
        "l1_count": len(hits),
        "l1_covered": covered,
        "l1_only": len(hits) - covered,
        "llm_count": len(llm_entities or []),
        "by_type": by_type,
        "l1_us": l1_us,
    }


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
            r = await client.post(f"{SUPABASE_URL}/rest/v1/engine_shadow", headers=SUPABASE_HEADERS, json=record)
        if r.status_code == 404:
            _disabled["v"] = True
            print("[shadow_l1] table not found: shadow disabled until restart")
        else:
            _warn_write_failure("engine_shadow", r)
    except Exception as e:  # nunca debe afectar al usuario
        print(f"[shadow_l1] insert error: {type(e).__name__}")


def observe(text: str, llm_entities: list, context: str = "general") -> None:
    """Punto de entrada desde /sanitize. Sincrono y barato; no lanza excepciones."""
    try:
        if _disabled["v"] or os.getenv("SHADOW_L1_ENABLED", "false").lower() != "true" or not text:
            return
        if not _allow():
            return
        record = compare(text, llm_entities, context)
        task = asyncio.get_running_loop().create_task(_insert(record))
        _tasks.add(task)
        task.add_done_callback(_tasks.discard)
    except Exception:
        pass
