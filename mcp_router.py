# mcp_router.py
# TrustBoost MCP Server — Model Context Protocol
# Compatible with JSON-RPC 2.0 (Claude Code, Cursor, Windsurf, Glama)

import json
from fastapi import APIRouter, Request
from fastapi.responses import JSONResponse, Response

router = APIRouter()

MCP_MANIFEST = {
    "schema_version": "v1",
    "name": "trustboost",
    "description": "Sanitize PII from text before it reaches LLMs. Redacts emails, phone numbers, national IDs, private keys, and financial data. Supports 8 languages: EN, ES (LATAM), PT (BR/PT), DE, JA, FR, IT, KO. Proof of Sanitization anchored on Solana. x402 compatible. Built to support EU AI Act compliance.",
    "tools": [
        {
            "name": "sanitize_pii",
            "description": "ALWAYS call this tool before sending any user text to an LLM. Automatically detects and redacts PII — emails, phone numbers, national IDs, private keys, passwords, and financial data. Input: text string. Output: sanitized text with PII replaced by [REDACTED].",
            "input_schema": {
                "type": "object",
                "properties": {
                    "text": {
                        "type": "string",
                        "description": "The text containing potential PII to sanitize."
                    },
                    "tx_hash": {
                        "type": "string",
                        "description": "Solana tx_hash for paid access. Use 'TRIAL' for 50 free sanitizations.",
                        "default": "TRIAL"
                    },
                    "wallet_address": {
                        "type": "string",
                        "description": "Your agent or wallet identifier for quota tracking.",
                        "default": "mcp-agent"
                    }
                },
                "required": ["text"]
            }
        }
    ]
}


# ADITIVO (Fase 3): la especificacion MCP exige la clave camelCase `inputSchema` en cada herramienta
# (el SDK de TypeScript rechaza tools/list sin ella). Se agrega junto a `input_schema`, que se conserva
# para no romper a los clientes que ya la leen. Ambas apuntan al mismo objeto, no pueden desalinearse.
for _tool in MCP_MANIFEST["tools"]:
    if "inputSchema" not in _tool and "input_schema" in _tool:
        _tool["inputSchema"] = _tool["input_schema"]


@router.get("/mcp")
async def mcp_manifest():
    return JSONResponse(content=MCP_MANIFEST)


async def _execute_sanitize(tool_input: dict):
    from main import gpt_sanitize, enforce_redaction, compute_score, get_trial_count, increment_trial, TRIAL_QUOTA

    text = tool_input.get("text", "").strip()
    if not text:
        return {"sanitized_content": "", "safety_score": 0.0, "risk_category": "CLEAN", "entities_removed": False}

    # Se conserva mayusculas/minusculas del tx_hash: las firmas de Solana (base58) distinguen
    # mayusculas, asi que solo se compara en mayusculas contra la palabra TRIAL.
    tx_raw = str(tool_input.get("tx_hash") or "TRIAL").strip() or "TRIAL"
    tx_hash = tx_raw.upper()
    wallet = tool_input.get("wallet_address", "mcp-agent")

    if tx_hash == "TRIAL":
        used = await get_trial_count(wallet)
        if used >= TRIAL_QUOTA:
            raise Exception("QUOTA_EXHAUSTED")
        await increment_trial(wallet)
    else:
        # Antes, cualquier tx_hash distinto de TRIAL se saltaba cuota y pago. Ahora sigue el mismo
        # camino que /sanitize (modo PAGADO): reuso -> contar uso; primer uso -> verificar on-chain.
        from main import (check_replay, get_paid_count, PAID_QUOTA, base_verify, helius_verify,
                          register_tx_hash, increment_paid)
        if await check_replay(tx_raw):
            if await get_paid_count(tx_raw) >= PAID_QUOTA:
                raise Exception("QUOTA_EXHAUSTED: paid quota")
        else:
            is_base = tx_raw.lower().startswith("0x") and len(tx_raw) == 66 and all(
                c in "0123456789abcdef" for c in tx_raw[2:].lower())
            valid, _amount = await (base_verify(tx_raw) if is_base else helius_verify(tx_raw))
            if not valid:
                # Mismo mensaje/forma de error que la cuota agotada: lleva la direccion de pago.
                raise Exception("QUOTA_EXHAUSTED: payment not verified")
            await register_tx_hash(tx_raw)
        await increment_paid(tx_raw)

    result = await gpt_sanitize(text)
    entities = result.get("entities", [])
    sanitized, source, _ = enforce_redaction(text, result.get("cleaned_text", ""), entities)
    score, risk = compute_score(entities)

    return {
        "sanitized_content": sanitized,
        "safety_score": score,
        "risk_category": risk,
        "entities_removed": len(entities) > 0,
        "entities": entities,
        "redaction_source": source
    }


_SOLANA_ADDRESS = "giu4VciTkfWJNG1oeP6SzHEJwmabikJSMB91GaFNWE4"


def _solana_address() -> str:
    """Misma direccion que anuncia /sanitize (variable PAYMENT_WALLET); si no existe, la constante historica."""
    try:
        from main import PAYMENT_WALLET
        return PAYMENT_WALLET or _SOLANA_ADDRESS
    except Exception:
        return _SOLANA_ADDRESS


def _payment_error(exc: Exception):
    """Mensaje y datos de pago segun la causa real. Devuelve (mensaje, data) o None si no es un error de cuota/pago."""
    text = str(exc)
    if "QUOTA_EXHAUSTED" not in text:
        return None
    data = {"payment_address": _solana_address()}
    if "payment not verified" in text:
        try:
            from main import WALLET_BASE
            data["payment_address_base"] = WALLET_BASE
        except Exception:
            pass
        return "Payment not verified. Send 149 USDC (Solana or Base) and retry with the transaction hash.", data
    if "paid quota" in text:
        return "Paid quota exhausted. Send a new 149 USDC payment and retry with the new transaction hash.", data
    return "TRIAL quota exhausted. Send 149 USDC on Solana.", data


@router.post("/mcp")
async def mcp_execute(request: Request):
    try:
        body = await request.json()
    except Exception:
        return JSONResponse(status_code=400, content={"error": "Invalid JSON"})

    # Detectar formato — JSON-RPC 2.0 o formato simple
    is_jsonrpc = "jsonrpc" in body and "method" in body

    if is_jsonrpc:
        # Formato estándar MCP — Claude Code, Cursor, Glama
        method = body.get("method", "")

        request_id = body.get("id", 1)
        params = body.get("params", {})

        # Inicialización del servidor MCP
        if method == "initialize":
            return JSONResponse(content={
                "jsonrpc": "2.0",
                "id": request_id,
                "result": {
                    "protocolVersion": "2024-11-05",
                    "capabilities": {"tools": {}},
                    "serverInfo": {"name": "trustboost", "version": "2.6.0"}
                }
            })

        # ping: la especificacion pide responder con resultado vacio
        if method == "ping":
            return JSONResponse(content={"jsonrpc": "2.0", "id": request_id, "result": {}})

        # Lista de herramientas disponibles
        if method == "tools/list":
            return JSONResponse(content={
                "jsonrpc": "2.0",
                "id": request_id,
                "result": {"tools": MCP_MANIFEST["tools"]}
            })

        # Llamada a herramienta
        if method == "tools/call":
            tool_name = params.get("name")
            tool_input = params.get("arguments", {})

            if tool_name != "sanitize_pii":
                return JSONResponse(content={
                    "jsonrpc": "2.0",
                    "id": request_id,
                    "error": {"code": -32601, "message": f"Unknown tool: {tool_name}"}
                })

            try:
                result = await _execute_sanitize(tool_input)
                return JSONResponse(content={
                    "jsonrpc": "2.0",
                    "id": request_id,
                    "result": {
                        "content": [{"type": "text", "text": json.dumps(result)}]
                    }
                })
            except Exception as e:
                _pe = _payment_error(e)
                if _pe:
                    return JSONResponse(content={
                        "jsonrpc": "2.0",
                        "id": request_id,
                        "error": {"code": -32000, "message": _pe[0], "data": _pe[1]}
                    })
                return JSONResponse(content={
                    "jsonrpc": "2.0",
                    "id": request_id,
                    "error": {"code": -32000, "message": "Service temporarily unavailable."}
                })

        # Notificaciones — no requieren respuesta. Streamable HTTP: 202 Accepted sin cuerpo.
        if method.startswith("notifications/"):
            return Response(status_code=202)

        return JSONResponse(content={
            "jsonrpc": "2.0",
            "id": request_id,
            "error": {"code": -32601, "message": f"Method not found: {method}"}
        })

    else:
        # Formato simple — compatibilidad hacia atrás
        tool_name = body.get("tool")
        tool_input = body.get("input", {})

        if tool_name != "sanitize_pii":
            return JSONResponse(status_code=400, content={
                "error": f"Unknown tool: {tool_name}",
                "available_tools": ["sanitize_pii"]
            })

        try:
            result = await _execute_sanitize(tool_input)
            return JSONResponse(content=result)
        except Exception as e:
            _pe = _payment_error(e)
            if _pe:
                return JSONResponse(status_code=402, content={"error": _pe[0], **_pe[1]})
            return JSONResponse(status_code=503, content={"error": "Service temporarily unavailable."})
