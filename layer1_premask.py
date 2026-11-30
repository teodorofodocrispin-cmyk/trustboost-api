"""Pre-enmascarado de documentos ANTES de enviar el texto a OpenAI (ADITIVO, apagado por defecto).

Que hace: en /sanitize, detecta con reglas deterministas (forma + digito verificador, ver shadow_layer1)
tarjetas y documentos de identidad, los reemplaza por [REDACTED] en la copia del texto que se manda al
modelo, y agrega esas entidades a la lista final. Resultado: esos valores NUNCA salen hacia OpenAI.
Nombres, direcciones, correos, etc. siguen yendo al modelo (hasta que exista una capa local para ellos).

La redaccion final se sigue haciendo con enforce_redaction sobre el texto ORIGINAL, asi que la salida es
la misma que antes; lo unico que cambia es lo que ve el modelo.

Modos (variable PREMASK_L1_MODE):
  off     (por defecto) no hace nada.
  header  solo si la peticion trae la cabecera X-TB-Premask: 1 (para probar en produccion con datos falsos).
  all     en todas las peticiones a /sanitize.
Si falla cualquier cosa (falta python-stdnum, error), devuelve el texto original sin tocar: nunca empeora.
"""
import os
import re

import shadow_layer1

HEADER = "x-tb-premask"
TAG = "[REDACTED]"
# tipo de entidad y categoria de riesgo, alineados con el prompt del motor (tarjetas CRITICAL, ids PRIVATE)
_META = {
    "CARD": ("credit_card", "CRITICAL"),
    "BR_CPF": ("cpf", "PRIVATE"),
    "BR_CNPJ": ("cnpj", "PRIVATE"),
    "AR_CUIT": ("cuit", "PRIVATE"),
    "CL_RUT": ("rut", "PRIVATE"),
    "CO_NIT": ("nit", "PRIVATE"),
    "MX_CURP": ("curp", "PRIVATE"),
    "JP_MY_NUMBER": ("jp_my_number", "PRIVATE"),
}


def mode() -> str:
    m = os.getenv("PREMASK_L1_MODE", "off").strip().lower()
    return m if m in ("off", "header", "all") else "off"


def _active(headers) -> bool:
    m = mode()
    if m == "all":
        return True
    if m == "header":
        try:
            return (headers.get(HEADER) or "").strip() == "1"
        except Exception:
            return False
    return False


def prepare(text: str, headers) -> tuple[str, list]:
    """Devuelve (texto_para_el_modelo, entidades_de_capa1). Sin cambios si esta apagado o no hay nada."""
    try:
        if not text or not _active(headers):
            return text, []
        spans = sorted(shadow_layer1.scan_spans(text), key=lambda x: (x[2], -(x[3] - x[2])))
        chosen, last_end = [], -1
        for ent, val, st, en in spans:  # descarta solapados (se queda el que empieza antes / el mas largo)
            if st >= last_end:
                chosen.append((ent, val, st, en))
                last_end = en
        if not chosen:
            return text, []
        out, pos, entities, seen = [], 0, [], set()
        for ent, val, st, en in chosen:
            out.append(text[pos:st])
            out.append(TAG)
            pos = en
            if val not in seen:
                seen.add(val)
                etype, cat = _META.get(ent, (ent.lower(), "PRIVATE"))
                entities.append({"type": etype, "category": cat, "redacted_text": val})
        out.append(text[pos:])
        return "".join(out), entities
    except Exception:
        return text, []


def merge(layer1_entities: list, model_entities: list) -> list:
    """Une las entidades de la capa 1 con las del modelo, sin los ecos de nuestra propia etiqueta."""
    kept = []
    for e in model_entities or []:
        rt = str((e or {}).get("redacted_text") or "").strip()
        if rt.upper() in (TAG, "REDACTED"):
            continue  # el modelo "listo" nuestra etiqueta como si fuera una entidad
        kept.append(e)
    return list(layer1_entities) + kept
