#!/usr/bin/env python3
"""Planchet Box — core logic. Standard library only.

A Planchet Box is a self-serve vending machine for planchets: a
Darkstar Distribution prototype built under The Tally Institute's
standards work (TAP v1, draft). A place's owner stocks a box with
copies of a carriage contract's planchet (never originals; the box
holds no issuer keys and cannot sign planchets). A visiting agent
requests a dispense; the box issues a per-delivery nonce and
dispenses the planchet; the distribution counts only when the
recipient returns a SIGNED RECEIPT — an Ed25519 signature under
the recipient's registered key, bound to the planchet hash,
answering the nonce (the signed-receipt rule, ruled Dec 20,
2026: no receipt, no notch, no bill). A dispense without a valid
receipt is recorded as an ATTEMPT (process), never as a
distribution.

Every completed distribution is written to the box's own ledger:
an append-only, hash-chained record list in the Tally pattern.
All counts (distributions, stock remaining, host statement) are
DERIVED from the ledger records on every read, never asserted.
The host (place owner) earns a tenth — HOST_SHARE_PERCENT — of
the value captured per completed distribution, accounted from
the same records.

Amounts: tariffs are stated in whole chits; all internal
accounting is in integer TENTHS of a chit, so the host's tenth
is always exact (a tariff of T chits carries a host share of
exactly T tenths).

Honest limits of v1, stated here and in the README:
- Credential-of-record verification is signature validity +
  nonce freshness + a self-registered key directory kept by the
  box. Anyone can register a key; the directory proves a key was
  registered under a recipient id, not who the recipient is.
  Full credential binding is the JV Passport system's job.
- The box ledger is the box's own chain, NOT the Tally register.
  Anchoring box chain heads into Tally is a v2 item; prototype
  traffic does not belong on the production register.
- Expired stock (death by time) and exhausted stock (death by
  exhaustion, TAP MUST 23) refuse to dispense.
- Nothing dispensed or recorded here is certified, and nothing
  is NOTCHED. The box cuts box-ledger records, not Notches.
"""
import base64
import hashlib
import json
import secrets
from datetime import datetime, timezone

VERSION = "0.1.0"
HOST_SHARE_PERCENT = 10
NONCE_TTL_SECONDS = 600
RECEIPT_DOMAIN = "planchet-box-receipt/v1"
ENDORSEMENT = ("A Darkstar Distribution prototype built under The "
               "Tally Institute's standards work (TAP v1, draft). "
               "Not certified, not NOTCHED; nothing this box "
               "dispenses or records is a Notch.")

# ------------------------------------------------------------ Ed25519
# Pure-Python Ed25519 (RFC 8032), standard library only. Verify is
# the hot path; sign exists so issuers' agents and the test suite
# can produce receipts without third-party packages.

_q = 2 ** 255 - 19
_l = 2 ** 252 + 27742317777372353535851937790883648493


def _inv(x):
    return pow(x, _q - 2, _q)


_d = (-121665 * _inv(121666)) % _q
_I = pow(2, (_q - 1) // 4, _q)


def _xrecover(y):
    xx = (y * y - 1) * _inv(_d * y * y + 1) % _q
    x = pow(xx, (_q + 3) // 8, _q)
    if (x * x - xx) % _q != 0:
        x = (x * _I) % _q
    if x % 2 != 0:
        x = _q - x
    return x


_By = (4 * _inv(5)) % _q
_Bx = _xrecover(_By)
_B = (_Bx % _q, _By)


def _edwards(P, Q):
    x1, y1 = P
    x2, y2 = Q
    denom = _inv(1 + _d * x1 * x2 * y1 * y2 % _q)
    x3 = (x1 * y2 + x2 * y1) * denom % _q
    denom2 = _inv(1 - _d * x1 * x2 * y1 * y2 % _q)
    y3 = (y1 * y2 + x1 * x2) * denom2 % _q
    return x3, y3


def _scalarmult(P, e):
    if e == 0:
        return (0, 1)
    Q = _scalarmult(P, e // 2)
    Q = _edwards(Q, Q)
    if e & 1:
        Q = _edwards(Q, P)
    return Q


def _encodeint(y):
    return y.to_bytes(32, "little")


def _encodepoint(P):
    x, y = P
    bits = [(y >> i) & 1 for i in range(255)] + [x & 1]
    out = bytearray(32)
    for i in range(256):
        if bits[i]:
            out[i // 8] |= 1 << (i % 8)
    return bytes(out)


def _decodeint(s):
    return int.from_bytes(s, "little")


def _decodepoint(s):
    if len(s) != 32:
        raise ValueError("bad point length")
    y = sum(2 ** i * ((s[i // 8] >> (i % 8)) & 1) for i in range(255))
    sign = (s[31] >> 7) & 1
    x = _xrecover(y)
    if x & 1 != sign:
        x = _q - x
    return (x, y)


def _hint(m):
    return int.from_bytes(hashlib.sha512(m).digest(), "little")


def _secret_expand(seed32):
    h = hashlib.sha512(seed32).digest()
    a = 2 ** 254 + sum(2 ** i * ((h[i // 8] >> (i % 8)) & 1)
                       for i in range(3, 254))
    return a, h[32:]


def ed25519_publickey(seed32):
    """Derive the 32-byte public key from a 32-byte seed."""
    a, _ = _secret_expand(seed32)
    return _encodepoint(_scalarmult(_B, a))


def ed25519_sign(seed32, msg):
    """Sign msg (bytes) with the key derived from seed32. Returns
    the 64-byte signature. Provided for agents and tests; the box
    itself never signs."""
    a, prefix = _secret_expand(seed32)
    A = _encodepoint(_scalarmult(_B, a))
    r = _hint(prefix + msg) % _l
    R = _encodepoint(_scalarmult(_B, r))
    S = (r + _hint(R + A + msg) * a) % _l
    return R + _encodeint(S)


def ed25519_verify(publickey32, msg, sig64):
    """True iff sig64 is a valid Ed25519 signature of msg under
    publickey32. Never raises on malformed input — returns False."""
    try:
        if len(publickey32) != 32 or len(sig64) != 64:
            return False
        A = _decodepoint(publickey32)
        R = _decodepoint(sig64[:32])
        S = _decodeint(sig64[32:])
        if S >= _l:
            return False
        h = _hint(sig64[:32] + publickey32 + msg) % _l
        return _scalarmult(_B, S) == _edwards(R, _scalarmult(A, h))
    except Exception:
        return False


# ------------------------------------------------------------ helpers

def canonical_json(obj):
    return json.dumps(obj, sort_keys=True, separators=(",", ":"))


def sha256_hex(text):
    return hashlib.sha256(text.encode("utf-8")).hexdigest()


def planchet_hash_of(planchet):
    return sha256_hex(canonical_json(planchet))


def receipt_message(box_id, planchet_hash, nonce):
    """The exact bytes a recipient signs to receipt a delivery."""
    return ("%s\n%s\n%s\n%s" % (RECEIPT_DOMAIN, box_id,
                                planchet_hash, nonce)).encode("utf-8")


def now_iso():
    return datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def parse_iso(ts):
    return datetime.strptime(ts, "%Y-%m-%dT%H:%M:%SZ").replace(
        tzinfo=timezone.utc)


def b64e(raw):
    return base64.b64encode(raw).decode("ascii")


def b64d(text):
    return base64.b64decode(text.encode("ascii"), validate=True)


class BoxError(Exception):
    def __init__(self, code, message):
        super().__init__(message)
        self.code = code
        self.message = message


def _require(args, field):
    v = args.get(field)
    if v is None or (isinstance(v, str) and not v.strip()):
        raise BoxError("missing_field", "missing required field: %s"
                       % field)
    return v


# ------------------------------------------------------------ stores

class MemoryStore:
    """In-process store (tests, ephemeral boxes)."""

    def __init__(self):
        self.data = {}

    def get(self, key):
        v = self.data.get(key)
        return json.loads(v) if v is not None else None

    def put(self, key, value):
        self.data[key] = canonical_json(value)


class JsonFileStore:
    """Whole-store JSON file persistence for the stdio server.
    Single-process; the hosted Worker uses KV instead (see
    hosted/worker.js)."""

    def __init__(self, path):
        self.path = path
        try:
            with open(path, "r", encoding="utf-8") as fh:
                self.data = json.load(fh)
        except (OSError, ValueError):
            self.data = {}

    def get(self, key):
        return self.data.get(key)

    def put(self, key, value):
        self.data[key] = value
        tmp = self.path + ".tmp"
        with open(tmp, "w", encoding="utf-8") as fh:
            fh.write(canonical_json(self.data))
        import os
        os.replace(tmp, self.path)


# ------------------------------------------------------------ the box

class PlanchetBox:
    def __init__(self, store, clock=None):
        self.store = store
        self.clock = clock or (lambda: datetime.now(timezone.utc))

    # -- internal key layout
    def _cfg_key(self, box_id):
        return "box:%s:config" % box_id

    def _chain_key(self, box_id):
        return "box:%s:chain" % box_id

    def _nonce_key(self, dispense_id):
        return "nonce:%s" % dispense_id

    def _dir_key(self, recipient_id):
        return "dir:%s" % recipient_id

    def _now(self):
        return self.clock()

    def _now_iso(self):
        return self._now().strftime("%Y-%m-%dT%H:%M:%SZ")

    def _config(self, box_id):
        cfg = self.store.get(self._cfg_key(box_id))
        if cfg is None:
            raise BoxError("unknown_box", "no box stocked as %r"
                           % box_id)
        return cfg

    def _chain(self, box_id):
        return self.store.get(self._chain_key(box_id)) or []

    def _append(self, box_id, record):
        chain = self._chain(box_id)
        record = dict(record)
        record["index"] = len(chain)
        record["prev_hash"] = (chain[-1]["hash"] if chain
                               else "GENESIS")
        body = {k: v for k, v in record.items() if k != "hash"}
        record["hash"] = sha256_hex(canonical_json(body))
        chain.append(record)
        self.store.put(self._chain_key(box_id), chain)
        return record

    def _counts(self, box_id):
        chain = self._chain(box_id)
        dist = [r for r in chain if r["kind"] == "distribution"]
        att = [r for r in chain if r["kind"] == "attempt"]
        return chain, dist, att

    def _state(self, cfg, distributions):
        if self._now() > parse_iso(cfg["expires_at"]):
            return "expired"
        if distributions >= cfg["quantity_cap"]:
            return "exhausted"
        return "live"

    # -- STOCK
    def stock_box(self, args):
        box_id = _require(args, "box_id")
        host_id = _require(args, "host_id")
        contract_ref = _require(args, "contract_ref")
        planchet = _require(args, "planchet")
        if not isinstance(planchet, dict):
            raise BoxError("bad_planchet", "planchet must be a JSON "
                                           "object")
        cap = _require(args, "quantity_cap")
        tariff = _require(args, "tariff_chits")
        expires_at = _require(args, "expires_at")
        if not isinstance(cap, int) or isinstance(cap, bool) or cap < 1:
            raise BoxError("bad_cap", "quantity_cap must be a "
                                      "positive integer")
        if (not isinstance(tariff, int) or isinstance(tariff, bool)
                or tariff < 0):
            raise BoxError("bad_tariff", "tariff_chits must be a "
                                         "non-negative integer")
        try:
            exp = parse_iso(expires_at)
        except (ValueError, TypeError):
            raise BoxError("bad_expiry", "expires_at must be "
                                         "YYYY-MM-DDTHH:MM:SSZ")
        if exp <= self._now():
            raise BoxError("bad_expiry", "expires_at is in the past; "
                                         "dead stock is not stocked")
        computed = planchet_hash_of(planchet)
        supplied = args.get("planchet_hash")
        if supplied is not None and supplied != computed:
            raise BoxError("hash_mismatch",
                           "supplied planchet_hash does not match "
                           "the stocked planchet's computed hash")
        if self.store.get(self._cfg_key(box_id)) is not None:
            raise BoxError("box_exists", "box %r is already stocked; "
                                         "a box is stocked once"
                           % box_id)
        cfg = {
            "box_id": box_id,
            "host_id": host_id,
            "host_label": args.get("host_label"),
            "contract_ref": contract_ref,
            "issuer_id": args.get("issuer_id"),
            "planchet": planchet,
            "planchet_hash": computed,
            "quantity_cap": cap,
            "tariff_chits": tariff,
            "tariff_tenths": tariff * 10,
            "host_share_percent": HOST_SHARE_PERCENT,
            "expires_at": expires_at,
            "stocked_at": self._now_iso(),
            "note": ("The box holds copies, never originals. It "
                     "holds no issuer keys and cannot sign "
                     "planchets."),
        }
        self.store.put(self._cfg_key(box_id), cfg)
        self.store.put(self._chain_key(box_id), [])
        return {"stocked": True, "box_id": box_id,
                "planchet_hash": computed, "quantity_cap": cap,
                "tariff_chits": tariff,
                "host_share_percent": HOST_SHARE_PERCENT,
                "expires_at": expires_at,
                "endorsement": ENDORSEMENT}

    # -- key directory (self-registered; see module docstring)
    def register_key(self, args):
        recipient_id = _require(args, "recipient_id")
        pk_b64 = _require(args, "public_key")
        try:
            raw = b64d(pk_b64)
        except Exception:
            raise BoxError("bad_key", "public_key must be base64")
        if len(raw) != 32:
            raise BoxError("bad_key", "public_key must decode to "
                                      "32 bytes (Ed25519)")
        existing = self.store.get(self._dir_key(recipient_id))
        if existing is not None and existing["public_key"] != pk_b64:
            raise BoxError("key_conflict",
                           "recipient_id %r already has a different "
                           "key of record in this directory"
                           % recipient_id)
        self.store.put(self._dir_key(recipient_id), {
            "recipient_id": recipient_id, "public_key": pk_b64,
            "registered_at": self._now_iso(),
            "directory_note": ("Self-registered key directory: this "
                               "proves a key was registered under "
                               "this id, not who holds it."),
        })
        return {"registered": True, "recipient_id": recipient_id}

    # -- DISPENSE, step 1: nonce + planchet copy
    def request_dispense(self, args):
        box_id = _require(args, "box_id")
        recipient_id = _require(args, "recipient_id")
        cfg = self._config(box_id)
        _, dist, _ = self._counts(box_id)
        state = self._state(cfg, len(dist))
        if state == "expired":
            raise BoxError("stock_expired",
                           "this box's stock died by time at %s; "
                           "dead stock does not dispense"
                           % cfg["expires_at"])
        if state == "exhausted":
            raise BoxError("stock_exhausted",
                           "this box's stock died by exhaustion at "
                           "%d distributions (its cap); performances "
                           "beyond the cap are outside the claim"
                           % cfg["quantity_cap"])
        if self.store.get(self._dir_key(recipient_id)) is None:
            raise BoxError("unregistered_recipient",
                           "recipient_id %r has no key of record in "
                           "this box's directory; register_key first"
                           % recipient_id)
        dispense_id = "dsp_" + secrets.token_hex(12)
        nonce = secrets.token_hex(16)
        self.store.put(self._nonce_key(dispense_id), {
            "dispense_id": dispense_id, "box_id": box_id,
            "recipient_id": recipient_id, "nonce": nonce,
            "issued_at": self._now_iso(), "state": "issued",
        })
        return {
            "dispense_id": dispense_id,
            "box_id": box_id,
            "planchet": cfg["planchet"],
            "planchet_hash": cfg["planchet_hash"],
            "nonce": nonce,
            "nonce_ttl_seconds": NONCE_TTL_SECONDS,
            "sign_these_bytes_utf8": receipt_message(
                box_id, cfg["planchet_hash"], nonce).decode("utf-8"),
            "instructions": ("Sign the sign_these_bytes_utf8 string "
                             "(UTF-8) with your Ed25519 key of "
                             "record and return the base64 signature "
                             "via submit_receipt. No valid signed "
                             "receipt, no distribution: the dispense "
                             "is then recorded as an attempt only."),
        }

    # -- DISPENSE, step 2: the signed receipt
    def submit_receipt(self, args):
        box_id = _require(args, "box_id")
        dispense_id = _require(args, "dispense_id")
        sig_b64 = args.get("signature")
        cfg = self._config(box_id)
        pend = self.store.get(self._nonce_key(dispense_id))

        def attempt(reason, recipient_id=None):
            rec = self._append(box_id, {
                "kind": "attempt",
                "box_id": box_id,
                "dispense_id": dispense_id,
                "recipient_id": recipient_id,
                "planchet_hash": cfg["planchet_hash"],
                "reason": reason,
                "recorded_at": self._now_iso(),
                "note": ("Process, not a distribution: no value "
                         "captured, no host share, no stock "
                         "consumed."),
            })
            return {"recorded": "attempt", "reason": reason,
                    "record_index": rec["index"],
                    "record_hash": rec["hash"],
                    "distribution": False}

        if pend is None or pend["box_id"] != box_id:
            return attempt("unknown_dispense")
        if pend["state"] != "issued":
            return attempt("nonce_already_spent",
                           pend["recipient_id"])
        age = (self._now()
               - parse_iso(pend["issued_at"])).total_seconds()
        if age > NONCE_TTL_SECONDS:
            pend["state"] = "attempted"
            self.store.put(self._nonce_key(dispense_id), pend)
            return attempt("stale_nonce", pend["recipient_id"])
        recipient_id = pend["recipient_id"]
        entry = self.store.get(self._dir_key(recipient_id))
        ok = False
        if entry is not None and sig_b64:
            try:
                ok = ed25519_verify(
                    b64d(entry["public_key"]),
                    receipt_message(box_id, cfg["planchet_hash"],
                                    pend["nonce"]),
                    b64d(sig_b64))
            except Exception:
                ok = False
        if not ok:
            pend["state"] = "attempted"
            self.store.put(self._nonce_key(dispense_id), pend)
            return attempt("invalid_or_missing_signature",
                           recipient_id)
        _, dist, _ = self._counts(box_id)
        if len(dist) >= cfg["quantity_cap"]:
            pend["state"] = "attempted"
            self.store.put(self._nonce_key(dispense_id), pend)
            return attempt("exhausted_at_completion", recipient_id)
        if self._now() > parse_iso(cfg["expires_at"]):
            pend["state"] = "attempted"
            self.store.put(self._nonce_key(dispense_id), pend)
            return attempt("expired_at_completion", recipient_id)
        pend["state"] = "completed"
        self.store.put(self._nonce_key(dispense_id), pend)
        share_tenths = (cfg["tariff_tenths"] * HOST_SHARE_PERCENT
                        // 100)
        rec = self._append(box_id, {
            "kind": "distribution",
            "box_id": box_id,
            "dispense_id": dispense_id,
            "recipient_id": recipient_id,
            "planchet_hash": cfg["planchet_hash"],
            "tariff_tenths": cfg["tariff_tenths"],
            "host_share_tenths": share_tenths,
            "host_id": cfg["host_id"],
            "recorded_at": self._now_iso(),
            "receipt": ("signed receipt verified: Ed25519 under "
                        "the recipient's registered key, bound to "
                        "the planchet hash, answering the nonce"),
        })
        return {"recorded": "distribution", "distribution": True,
                "record_index": rec["index"],
                "record_hash": rec["hash"],
                "tariff_chits": cfg["tariff_chits"],
                "host_share_chits": share_tenths / 10.0,
                "host_share_tenths": share_tenths}

    # -- STATUS
    def get_box_status(self, args):
        box_id = _require(args, "box_id")
        cfg = self._config(box_id)
        chain, dist, att = self._counts(box_id)
        state = self._state(cfg, len(dist))
        return {
            "box_id": box_id,
            "host_id": cfg["host_id"],
            "contract_ref": cfg["contract_ref"],
            "planchet_hash": cfg["planchet_hash"],
            "state": state,
            "quantity_cap": cfg["quantity_cap"],
            "distributions": len(dist),
            "attempts": len(att),
            "stock_remaining": cfg["quantity_cap"] - len(dist),
            "tariff_chits": cfg["tariff_chits"],
            "host_share_percent": HOST_SHARE_PERCENT,
            "expires_at": cfg["expires_at"],
            "ledger_records": len(chain),
            "ledger_head_hash": (chain[-1]["hash"] if chain
                                 else None),
            "counts_note": ("Counts are derived from the box "
                            "ledger's records on every read, never "
                            "asserted."),
            "endorsement": ENDORSEMENT,
        }

    # -- HOST STATEMENT
    def get_host_statement(self, args):
        box_id = _require(args, "box_id")
        cfg = self._config(box_id)
        chain, dist, att = self._counts(box_id)
        gross_tenths = sum(r["tariff_tenths"] for r in dist)
        share_tenths = sum(r["host_share_tenths"] for r in dist)
        return {
            "box_id": box_id,
            "host_id": cfg["host_id"],
            "host_label": cfg["host_label"],
            "distributions": len(dist),
            "attempts_not_billed": len(att),
            "gross_chits": gross_tenths / 10.0,
            "gross_tenths": gross_tenths,
            "host_share_percent": HOST_SHARE_PERCENT,
            "host_share_chits": share_tenths / 10.0,
            "host_share_tenths": share_tenths,
            "statement_note": ("Computed from the box ledger's "
                               "distribution records on every "
                               "read. Attempts capture no value "
                               "and earn no share. Chits are the "
                               "carriage unit of account; no money "
                               "moves in this prototype."),
            "ledger_records": len(chain),
            "ledger_head_hash": (chain[-1]["hash"] if chain
                                 else None),
            "endorsement": ENDORSEMENT,
        }


TOOLS_IMPL = {
    "stock_box": PlanchetBox.stock_box,
    "register_key": PlanchetBox.register_key,
    "request_dispense": PlanchetBox.request_dispense,
    "submit_receipt": PlanchetBox.submit_receipt,
    "get_box_status": PlanchetBox.get_box_status,
    "get_host_statement": PlanchetBox.get_host_statement,
}
