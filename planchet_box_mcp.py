#!/usr/bin/env python3
"""Planchet Box — stdio MCP server. Standard library only.

Newline-delimited JSON-RPC 2.0 on stdio: initialize, ping,
tools/list, tools/call. All logic lives in planchet_box.py beside
this file; this wrapper only translates and owns the store.

Run:  python3 planchet_box_mcp.py
State: a JSON file store at $PLANCHET_BOX_STORE, defaulting to
planchet-box-store.json beside this script. The hosted Worker
(hosted/worker.js) is the same box over HTTP with KV storage.

The box holds no issuer keys and cannot sign planchets. It
dispenses stocked copies against signed receipts. A Darkstar
Distribution prototype under The Tally Institute's standards
work: not certified, not NOTCHED.
"""
import json
import os
import sys

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import planchet_box as bx  # noqa: E402

PROTOCOL_VERSION = "2025-06-18"
SERVER_INFO = {"name": "planchet-box", "version": bx.VERSION}

STORE_PATH = os.environ.get(
    "PLANCHET_BOX_STORE",
    os.path.join(os.path.dirname(os.path.abspath(__file__)),
                 "planchet-box-store.json"))
BOX = bx.PlanchetBox(bx.JsonFileStore(STORE_PATH))

DISPENSE_NOTE = ("No valid signed receipt, no distribution: a "
                 "dispense without one is recorded as an attempt "
                 "only, captures no value, and earns the host no "
                 "share.")

TOOLS = [
    {
        "name": "stock_box",
        "description": ("Stock a Planchet Box: load copies of a carriage contract's planchet into a self-serve vending box a place's owner hosts. The booking made physical: the box records the contract reference, the planchet (copies only, never the original; the box holds no issuer keys and cannot sign planchets), its computed SHA-256 hash, the quantity cap (death by exhaustion when reached), the expiry (death by time), and the tariff per distribution in chits. The host earns 10% of the value captured per completed distribution. A box is stocked once. " + DISPENSE_NOTE),
        "inputSchema": {"type": "object", "additionalProperties": False,
                        "required": ["box_id", "host_id", "contract_ref", "planchet", "quantity_cap", "tariff_chits", "expires_at"],
                        "properties": {
                            "box_id": {"type": "string", "description": "Unique id for this box."},
                            "host_id": {"type": "string", "description": "The place owner who hosts the box and earns the host share."},
                            "host_label": {"type": "string", "description": "Optional human-readable name of the place."},
                            "contract_ref": {"type": "string", "description": "The carriage contract this stock belongs to."},
                            "issuer_id": {"type": "string", "description": "Optional issuer reference for the stocked planchet."},
                            "planchet": {"type": "object", "description": "The planchet payload to dispense (copies). Its hash is computed at stocking."},
                            "planchet_hash": {"type": "string", "description": "Optional; if supplied it must equal the computed hash or stocking is refused."},
                            "quantity_cap": {"type": "integer", "minimum": 1, "description": "Maximum completed distributions; reaching it is death by exhaustion."},
                            "tariff_chits": {"type": "integer", "minimum": 0, "description": "Value captured per completed distribution, in chits."},
                            "expires_at": {"type": "string", "description": "ISO-8601 UTC timestamp (YYYY-MM-DDTHH:MM:SSZ), in the future; at it the stock dies by time."},
                        }},
        "annotations": {"title": "Stock a box", "readOnlyHint": False,
                        "destructiveHint": False, "idempotentHint": False,
                        "openWorldHint": False},
    },
    {
        "name": "register_key",
        "description": ("Register a recipient agent's Ed25519 public key in the box's self-registered key directory, under a recipient_id. Receipts are verified against the key of record registered here. Honest limit: the directory proves a key was registered under an id, not who the recipient is; full credential binding is the JV Passport system's job."),
        "inputSchema": {"type": "object", "additionalProperties": False,
                        "required": ["recipient_id", "public_key"],
                        "properties": {
                            "recipient_id": {"type": "string"},
                            "public_key": {"type": "string", "description": "Base64 Ed25519 public key (32 bytes). Public keys only — never send a private key."},
                        }},
        "annotations": {"title": "Register a recipient key", "readOnlyHint": False,
                        "destructiveHint": False, "idempotentHint": True,
                        "openWorldHint": False},
    },
    {
        "name": "request_dispense",
        "description": ("Step 1 of a dispense: a visiting agent asks a stocked box for a planchet. The box refuses when the stock is expired or exhausted, or when the recipient has no registered key. Otherwise it dispenses a copy of the planchet with a per-delivery nonce and the exact bytes to sign. Nothing is counted yet. " + DISPENSE_NOTE),
        "inputSchema": {"type": "object", "additionalProperties": False,
                        "required": ["box_id", "recipient_id"],
                        "properties": {
                            "box_id": {"type": "string"},
                            "recipient_id": {"type": "string", "description": "Must have a registered key (register_key)."},
                        }},
        "annotations": {"title": "Request a dispense", "readOnlyHint": False,
                        "destructiveHint": False, "idempotentHint": False,
                        "openWorldHint": False},
    },
    {
        "name": "submit_receipt",
        "description": ("Step 2 of a dispense: return the signed receipt — a base64 Ed25519 signature, under the recipient's registered key, over the exact bytes request_dispense supplied (domain line, box_id, planchet hash, nonce). A valid, fresh receipt completes the distribution: it is written to the box ledger, consumes one unit of stock, captures the tariff, and accrues the host's 10% share. An invalid, missing, or stale receipt records an ATTEMPT (process) instead: no value captured, no share, no stock consumed."),
        "inputSchema": {"type": "object", "additionalProperties": False,
                        "required": ["box_id", "dispense_id"],
                        "properties": {
                            "box_id": {"type": "string"},
                            "dispense_id": {"type": "string", "description": "From request_dispense."},
                            "signature": {"type": "string", "description": "Base64 Ed25519 signature (64 bytes) over the receipt bytes."},
                        }},
        "annotations": {"title": "Submit a signed receipt", "readOnlyHint": False,
                        "destructiveHint": False, "idempotentHint": False,
                        "openWorldHint": False},
    },
    {
        "name": "get_box_status",
        "description": ("Status of a stocked box: state (live / expired / exhausted), distributions and attempts counted from the box ledger, stock remaining (cap minus completed distributions), tariff, expiry, and the ledger head hash. Counts are derived from records on every read, never asserted. Read-only."),
        "inputSchema": {"type": "object", "additionalProperties": False,
                        "required": ["box_id"],
                        "properties": {"box_id": {"type": "string"}}},
        "annotations": {"title": "Box status", "readOnlyHint": True,
                        "destructiveHint": False, "idempotentHint": True,
                        "openWorldHint": False},
    },
    {
        "name": "get_host_statement",
        "description": ("The host's statement for a box, computed from the box ledger's distribution records: completed distributions, gross value captured in chits, and the host's share at 10% of value captured per distribution (exact in tenths of a chit). Attempts are listed as not billed and earn no share. Chits are the carriage unit of account; no money moves in this prototype. Read-only."),
        "inputSchema": {"type": "object", "additionalProperties": False,
                        "required": ["box_id"],
                        "properties": {"box_id": {"type": "string"}}},
        "annotations": {"title": "Host statement", "readOnlyHint": True,
                        "destructiveHint": False, "idempotentHint": True,
                        "openWorldHint": False},
    },
]

CALLERS = {
    "stock_box": BOX.stock_box,
    "register_key": BOX.register_key,
    "request_dispense": BOX.request_dispense,
    "submit_receipt": BOX.submit_receipt,
    "get_box_status": BOX.get_box_status,
    "get_host_statement": BOX.get_host_statement,
}


def handle(message):
    method = message.get("method")
    msg_id = message.get("id")
    if msg_id is None:
        return None
    try:
        if method == "initialize":
            params = message.get("params") or {}
            result = {
                "protocolVersion": params.get("protocolVersion",
                                              PROTOCOL_VERSION),
                "capabilities": {"tools": {"listChanged": False}},
                "serverInfo": SERVER_INFO,
            }
        elif method == "ping":
            result = {}
        elif method == "tools/list":
            result = {"tools": TOOLS}
        elif method == "tools/call":
            params = message.get("params") or {}
            name = params.get("name")
            if name not in CALLERS:
                raise ValueError(f"unknown tool: {name!r}")
            try:
                out = CALLERS[name](params.get("arguments") or {})
            except bx.BoxError as exc:
                out = {"error": exc.code, "message": exc.message}
                result = {
                    "content": [{"type": "text",
                                 "text": json.dumps(out, indent=2)}],
                    "structuredContent": out,
                    "isError": True,
                }
                return {"jsonrpc": "2.0", "id": msg_id,
                        "result": result}
            result = {
                "content": [{"type": "text",
                             "text": json.dumps(out, indent=2)}],
                "structuredContent": out,
                "isError": False,
            }
        else:
            return {"jsonrpc": "2.0", "id": msg_id,
                    "error": {"code": -32601,
                              "message": f"method not found: {method}"}}
    except Exception as exc:
        if method == "tools/call":
            result = {"content": [{"type": "text", "text": str(exc)}],
                      "isError": True}
        else:
            return {"jsonrpc": "2.0", "id": msg_id,
                    "error": {"code": -32603, "message": str(exc)}}
    return {"jsonrpc": "2.0", "id": msg_id, "result": result}


def main():
    for line in sys.stdin:
        line = line.strip()
        if not line:
            continue
        try:
            message = json.loads(line)
        except json.JSONDecodeError:
            continue
        response = handle(message)
        if response is not None:
            sys.stdout.write(json.dumps(response) + "\n")
            sys.stdout.flush()


if __name__ == "__main__":
    main()
