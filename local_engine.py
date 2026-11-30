"""Modo local de /sanitize: detecta datos personales SIN enviar el texto a OpenAI (ADITIVO, opt-in).

Como se activa: cabecera `X-TB-Mode: local` (o `?mode=local`) en /sanitize. Sin eso, nada cambia: el motor
por defecto sigue siendo el de siempre.

Que cubre (reglas deterministas, sin red, ~milisegundos):
  - documentos con digito verificador valido: CPF, CNPJ, CUIT, RUT, NIT, CURP, My Number, tarjetas (Luhn + prefijo)
  - correos, telefonos (con +pais o con una palabra de contexto), IBAN, SSN de EE. UU. (con contexto)
  - claves y secretos: llaves API conocidas, JWT, llaves privadas PEM, "password: ..." / "contrasena: ..."
  - nombres de personas, SOLO si hay un modelo spaCy instalado (capa opcional; ver _ner). Sin el, no se detectan nombres.

Que NO cubre (medido, ver el PR): direcciones, nombres en escrituras no latinas, y cualquier cosa que no tenga
forma verificable. No usa el contexto legal/medico. El resultado declara esto en el campo `engine`.

Si algo falla (falta una libreria, error), esa capa se omite: nunca rompe la peticion.
"""
import os
import re

import shadow_layer1

HEADER = "x-tb-mode"
VALUE = "local"
TAG = "[REDACTED]"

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

_EMAIL = re.compile(r"[A-Za-z0-9._%+\-]+@[A-Za-z0-9\-]+(?:\.[A-Za-z0-9\-]+)*\.[A-Za-z]{2,}")
_CARD_GROUPED = re.compile(r"(?<![\d-])(?:\d[ -]?){12,18}\d(?![\d-])")
_CARD_IIN = re.compile(
    r"^(?:4\d{12}(?:\d{3}){0,2}|5[1-5]\d{14}|2(?:2[2-9]\d|[3-6]\d\d|7[01]\d|720)\d{12}|3[47]\d{13}|"
    r"6011\d{12}|65\d{14}|35\d{14}|3(?:0[0-5]|[68]\d)\d{11}|62\d{14,17})$"
)
_MY_NUMBER_SPACED = re.compile(r"^\d{4}\s\d{4}\s\d{4}$")
_PHONE_PLUS = re.compile(r"(?<![\w+])\+\d{1,3}[\s.\-]?(?:\(?\d{1,4}\)?[\s.\-]?){2,5}\d")
_PHONE_CTX = re.compile(
    r"(?i)(?:tel[eé]fono|tel\.?|celular|cel\.?|m[oó]vil|whatsapp|phone|mobile|fone|telefone|llamar al|llame al|ligar para)"
    r"[:\s]*(\+?\d[\d\s.\-()]{6,17}\d)"
)
_SSN = re.compile(r"(?i)(?:ssn|social security)[^\d]{0,15}(\d{3}-\d{2}-\d{4})")
_IBAN = re.compile(r"\b[A-Z]{2}\d{2}(?: ?[A-Z0-9]{4}){2,7}(?: ?[A-Z0-9]{1,4})?\b")
_PASSWORD = re.compile(
    r"(?i)(?:password|passwd|contrase[nñ]a|clave|senha|pwd)\s*(?:es|is|:|=)\s*[\"']?([^\s\"',;]{4,})"
)
_SECRETS = [
    ("api_key", re.compile(r"\bsk-(?:proj-|live-|ant-)?[A-Za-z0-9_\-]{20,}\b")),
    ("api_key", re.compile(r"\b(?:sk|rk|pk)_live_[A-Za-z0-9]{16,}\b")),
    ("api_key", re.compile(r"\bAKIA[0-9A-Z]{16}\b")),
    ("api_key", re.compile(r"\b(?:ghp|gho|ghu|ghs|ghr)_[A-Za-z0-9]{30,}\b|\bgithub_pat_[A-Za-z0-9_]{40,}\b")),
    ("api_key", re.compile(r"\bxox[baprs]-[A-Za-z0-9\-]{10,}\b")),
    ("jwt", re.compile(r"\beyJ[A-Za-z0-9_\-]{8,}\.eyJ[A-Za-z0-9_\-]{8,}\.[A-Za-z0-9_\-]{8,}\b")),
    ("private_key", re.compile(r"-----BEGIN [A-Z ]*PRIVATE KEY-----[\s\S]*?-----END [A-Z ]*PRIVATE KEY-----")),
]

_ner_state = {"nlp": None, "tried": False}

# Palabras que el modelo pequeno suele marcar como nombre por ir con mayuscula al inicio de la frase
# (saludos, cierres, tratamientos, palabras comunes). Se descartan, o se recortan del inicio de un nombre largo.
_NAME_STOP = {
    "hola", "buenas", "buenos", "buen", "buenas", "gracias", "saludos", "estimado", "estimada", "estimados",
    "senor", "señor", "senora", "señora", "sr", "sra", "srta", "don", "dona", "doña", "dr", "dra", "lic", "ing",
    "atentamente", "cordialmente", "cordial", "favor", "por", "para", "con", "sin", "ayer", "hoy", "manana",
    "mañana", "cliente", "usuario", "usuaria", "contacto", "titular", "nombre", "pedido", "factura", "ticket",
    "hello", "hi", "hey", "dear", "thanks", "regards", "mr", "mrs", "ms", "olá", "ola", "obrigado", "obrigada",
    "bom", "boa", "dia", "tarde", "noche", "noches", "dias", "días", "tardes",
}


def _clean_person(text: str, start: int, end: int):
    """Recorta saludos/tratamientos del inicio de un nombre y descarta lo que quede sin nombre.
    Devuelve (inicio, fin) o None."""
    raw = text[start:end]
    # quita palabras de la lista al comienzo (ej. "Hola Valentina Rojas" -> "Valentina Rojas")
    while True:
        m = re.match(r"\s*([^\s,.;:!?¡¿]+)[\s,.;:!?¡¿]*", raw)
        if not m or m.group(1).lower().strip(".") not in _NAME_STOP:
            break
        start += m.end()
        raw = text[start:end]
    raw = raw.strip()
    if len(raw) < 3 or raw.lower().strip(".") in _NAME_STOP:
        return None
    if raw[0].isalpha() and raw[0].islower():
        return None  # un nombre propio empieza con mayuscula; el modelo marca "your", "de", etc. por error
    lead = len(text[start:end]) - len(text[start:end].lstrip())
    return start + lead, start + lead + len(raw)


def requested(request) -> bool:
    """True si la peticion pide el modo local (cabecera o parametro). Nunca lanza."""
    try:
        if (request.headers.get(HEADER) or "").strip().lower() == VALUE:
            return True
        return (request.query_params.get("mode") or "").strip().lower() == VALUE
    except Exception:
        return False


def _luhn(digits: str) -> bool:
    total, alt = 0, False
    for ch in reversed(digits):
        d = int(ch)
        if alt:
            d *= 2
            if d > 9:
                d -= 9
        total += d
        alt = not alt
    return total % 10 == 0


def _ner():
    """Carga perezosa del modelo de nombres (spaCy). None si no esta instalado o esta apagado."""
    if _ner_state["tried"]:
        return _ner_state["nlp"]
    _ner_state["tried"] = True
    if os.getenv("LOCAL_NER_ENABLED", "true").strip().lower() in ("0", "false", "no", "off"):
        return None
    try:
        import spacy

        name = os.getenv("LOCAL_NER_MODEL", "es_core_news_sm").strip()
        _ner_state["nlp"] = spacy.load(
            name, exclude=["tagger", "morphologizer", "parser", "attribute_ruler", "lemmatizer", "senter"]
        )
    except Exception:
        _ner_state["nlp"] = None
    return _ner_state["nlp"]


def names_layer_available() -> bool:
    return _ner() is not None


def _spans(text: str) -> list:
    """[(inicio, fin, tipo, categoria)] de todas las capas, sin filtrar solapes."""
    out = []

    # documentos con digito verificador (sin exigir contexto: aqui no hay un LLM de respaldo)
    try:
        for ent, val, st, en in shadow_layer1.scan_spans(text, require_context=False):
            if ent == "CARD":
                continue  # las tarjetas las maneja el detector propio (prefijo + Luhn, con o sin separadores)
            if ent == "JP_MY_NUMBER" and not (
                _MY_NUMBER_SPACED.match(val) or shadow_layer1.CONTEXT.search(text[max(0, st - 40): st])
            ):
                continue  # 12 digitos sueltos dan demasiados falsos positivos
            etype, cat = _META.get(ent, (ent.lower(), "PRIVATE"))
            out.append((st, en, etype, cat))
    except Exception:
        pass

    for m in _CARD_GROUPED.finditer(text):
        digits = re.sub(r"\D", "", m.group())
        if 13 <= len(digits) <= 19 and _CARD_IIN.match(digits) and _luhn(digits):
            out.append((m.start(), m.end(), "credit_card", "CRITICAL"))

    for m in _EMAIL.finditer(text):
        out.append((m.start(), m.end(), "email", "PRIVATE"))

    for m in _PHONE_PLUS.finditer(text):
        n = len(re.sub(r"\D", "", m.group()))
        if 8 <= n <= 15:
            out.append((m.start(), m.end(), "phone", "PRIVATE"))
    for m in _PHONE_CTX.finditer(text):
        n = len(re.sub(r"\D", "", m.group(1)))
        if 7 <= n <= 15:
            out.append((m.start(1), m.end(1), "phone", "PRIVATE"))

    for m in _SSN.finditer(text):
        out.append((m.start(1), m.end(1), "ssn", "CRITICAL"))

    try:
        from stdnum import iban as _iban

        for m in _IBAN.finditer(text):
            if _iban.is_valid(m.group()):
                out.append((m.start(), m.end(), "iban", "CRITICAL"))
    except Exception:
        pass

    for etype, pat in _SECRETS:
        for m in pat.finditer(text):
            out.append((m.start(), m.end(), etype, "CRITICAL"))
    for m in _PASSWORD.finditer(text):
        out.append((m.start(1), m.end(1), "password", "CRITICAL"))

    nlp = _ner()
    if nlp is not None:
        try:
            for ent in nlp(text[:20000]).ents:
                if ent.label_ == "PER":
                    span = _clean_person(text, ent.start_char, ent.end_char)
                    if span:
                        out.append((span[0], span[1], "person_name", "PRIVATE"))
        except Exception:
            pass
    return out


def sanitize(text: str) -> dict:
    """Misma forma que gpt_sanitize: {"cleaned_text", "entities": [{type, category, redacted_text}]}."""
    spans = sorted(_spans(text), key=lambda x: (x[0], -(x[1] - x[0])))
    chosen, last_end = [], -1
    for st, en, etype, cat in spans:  # sin solapes: gana el que empieza antes / el mas largo
        if st >= last_end:
            chosen.append((st, en, etype, cat))
            last_end = en
    pieces, pos, entities, seen = [], 0, [], set()
    for st, en, etype, cat in chosen:
        pieces.append(text[pos:st])
        pieces.append(TAG)
        pos = en
        val = text[st:en]
        if val not in seen:
            seen.add(val)
            entities.append({"type": etype, "category": cat, "redacted_text": val})
    pieces.append(text[pos:])
    return {"cleaned_text": "".join(pieces), "entities": entities}


def info() -> dict:
    """Declaracion honesta de lo que el modo local cubre. Se agrega a la respuesta como `engine`."""
    return {
        "mode": "local",
        "llm_used": False,
        "text_sent_to_third_party": False,
        "covers": ["national_ids_with_check_digit", "credit_cards", "emails", "phones", "iban", "api_keys_and_secrets"]
        + (["person_names_latin_scripts"] if names_layer_available() else []),
        "does_not_cover": ["street_addresses", "dates_of_birth", "free_text_context_such_as_health_details"]
        + ([] if names_layer_available() else ["person_names"])
        + ["person_names_non_latin_scripts"],
        "note": "Detection is rule-based plus an optional small local name model. No detector is perfect: review "
                "what is not covered before relying on this mode for sensitive text.",
    }
