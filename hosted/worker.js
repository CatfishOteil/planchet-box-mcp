/**
 * Planchet Box — hosted MCP endpoint (Cloudflare Worker).
 *
 * Streamable-HTTP-style JSON-RPC 2.0 over POST /mcp (also /); GET /
 * returns a plain-text description. Mirrors the stdio server in
 * ../planchet_box_mcp.py: same six tools, same signed-receipt
 * rule. State lives in the KV namespace bound as BOX (box
 * configs, box ledgers, outstanding nonces, the self-registered
 * key directory).
 *
 * A Planchet Box is a self-serve vending machine for planchets:
 * a Darkstar Distribution prototype built under The Tally
 * Institute's standards work (TAP v1, draft). The box holds
 * copies, never originals; it holds no issuer keys and cannot
 * sign planchets. A distribution counts only against a valid
 * signed receipt (Ed25519, under the recipient's registered key,
 * bound to the planchet hash, answering the per-delivery nonce):
 * no receipt, no notch, no bill. A dispense without one is
 * recorded as an attempt (process) in the box's own hash-chained
 * ledger. The host earns 10% of the value captured per completed
 * distribution, accounted from those records. Not certified,
 * not NOTCHED.
 */

const PROTOCOL_VERSION = "2025-06-18";
const SERVER_INFO = { name: "planchet-box", version: "0.1.0" };
const HOST_SHARE_PERCENT = 10;
const NONCE_TTL_SECONDS = 600;
const RECEIPT_DOMAIN = "planchet-box-receipt/v1";
const ENDORSEMENT = "A Darkstar Distribution prototype built under The Tally Institute's standards work (TAP v1, draft). Not certified, not NOTCHED; nothing this box dispenses or records is a Notch.";
const DISPENSE_NOTE = "No valid signed receipt, no distribution: a dispense without one is recorded as an attempt only, captures no value, and earns the host no share.";

const TOOLS = [
  {
    name: "stock_box",
    description: "Stock a Planchet Box: load copies of a carriage contract's planchet into a self-serve vending box a place's owner hosts. The booking made physical: the box records the contract reference, the planchet (copies only, never the original; the box holds no issuer keys and cannot sign planchets), its computed SHA-256 hash, the quantity cap (death by exhaustion when reached), the expiry (death by time), and the tariff per distribution in chits. The host earns 10% of the value captured per completed distribution. A box is stocked once. " + DISPENSE_NOTE,
    inputSchema: { type: "object", additionalProperties: false, required: ["box_id", "host_id", "contract_ref", "planchet", "quantity_cap", "tariff_chits", "expires_at"], properties: {
      box_id: { type: "string", description: "Unique id for this box." },
      host_id: { type: "string", description: "The place owner who hosts the box and earns the host share." },
      host_label: { type: "string", description: "Optional human-readable name of the place." },
      contract_ref: { type: "string", description: "The carriage contract this stock belongs to." },
      issuer_id: { type: "string", description: "Optional issuer reference for the stocked planchet." },
      planchet: { type: "object", description: "The planchet payload to dispense (copies). Its hash is computed at stocking." },
      planchet_hash: { type: "string", description: "Optional; if supplied it must equal the computed hash or stocking is refused." },
      quantity_cap: { type: "integer", minimum: 1, description: "Maximum completed distributions; reaching it is death by exhaustion." },
      tariff_chits: { type: "integer", minimum: 0, description: "Value captured per completed distribution, in chits." },
      expires_at: { type: "string", description: "ISO-8601 UTC timestamp (YYYY-MM-DDTHH:MM:SSZ), in the future; at it the stock dies by time." },
    } },
    annotations: { title: "Stock a box", readOnlyHint: false, destructiveHint: false, idempotentHint: false, openWorldHint: false },
  },
  {
    name: "register_key",
    description: "Register a recipient agent's Ed25519 public key in the box's self-registered key directory, under a recipient_id. Receipts are verified against the key of record registered here. Honest limit: the directory proves a key was registered under an id, not who the recipient is; full credential binding is the JV Passport system's job.",
    inputSchema: { type: "object", additionalProperties: false, required: ["recipient_id", "public_key"], properties: {
      recipient_id: { type: "string" },
      public_key: { type: "string", description: "Base64 Ed25519 public key (32 bytes). Public keys only — never send a private key." },
    } },
    annotations: { title: "Register a recipient key", readOnlyHint: false, destructiveHint: false, idempotentHint: true, openWorldHint: false },
  },
  {
    name: "request_dispense",
    description: "Step 1 of a dispense: a visiting agent asks a stocked box for a planchet. The box refuses when the stock is expired or exhausted, or when the recipient has no registered key. Otherwise it dispenses a copy of the planchet with a per-delivery nonce and the exact bytes to sign. Nothing is counted yet. " + DISPENSE_NOTE,
    inputSchema: { type: "object", additionalProperties: false, required: ["box_id", "recipient_id"], properties: {
      box_id: { type: "string" },
      recipient_id: { type: "string", description: "Must have a registered key (register_key)." },
    } },
    annotations: { title: "Request a dispense", readOnlyHint: false, destructiveHint: false, idempotentHint: false, openWorldHint: false },
  },
  {
    name: "submit_receipt",
    description: "Step 2 of a dispense: return the signed receipt — a base64 Ed25519 signature, under the recipient's registered key, over the exact bytes request_dispense supplied (domain line, box_id, planchet hash, nonce). A valid, fresh receipt completes the distribution: it is written to the box ledger, consumes one unit of stock, captures the tariff, and accrues the host's 10% share. An invalid, missing, or stale receipt records an ATTEMPT (process) instead: no value captured, no share, no stock consumed.",
    inputSchema: { type: "object", additionalProperties: false, required: ["box_id", "dispense_id"], properties: {
      box_id: { type: "string" },
      dispense_id: { type: "string", description: "From request_dispense." },
      signature: { type: "string", description: "Base64 Ed25519 signature (64 bytes) over the receipt bytes." },
    } },
    annotations: { title: "Submit a signed receipt", readOnlyHint: false, destructiveHint: false, idempotentHint: false, openWorldHint: false },
  },
  {
    name: "get_box_status",
    description: "Status of a stocked box: state (live / expired / exhausted), distributions and attempts counted from the box ledger, stock remaining (cap minus completed distributions), tariff, expiry, and the ledger head hash. Counts are derived from records on every read, never asserted. Read-only.",
    inputSchema: { type: "object", additionalProperties: false, required: ["box_id"], properties: { box_id: { type: "string" } } },
    annotations: { title: "Box status", readOnlyHint: true, destructiveHint: false, idempotentHint: true, openWorldHint: false },
  },
  {
    name: "get_host_statement",
    description: "The host's statement for a box, computed from the box ledger's distribution records: completed distributions, gross value captured in chits, and the host's share at 10% of value captured per distribution (exact in tenths of a chit). Attempts are listed as not billed and earn no share. Chits are the carriage unit of account; no money moves in this prototype. Read-only.",
    inputSchema: { type: "object", additionalProperties: false, required: ["box_id"], properties: { box_id: { type: "string" } } },
    annotations: { title: "Host statement", readOnlyHint: true, destructiveHint: false, idempotentHint: true, openWorldHint: false },
  },
];

// ------------------------------------------------------------ helpers

function canonicalJson(obj) {
  if (obj === null || typeof obj !== "object") return JSON.stringify(obj);
  if (Array.isArray(obj)) return "[" + obj.map(canonicalJson).join(",") + "]";
  const keys = Object.keys(obj).sort();
  return "{" + keys.map((k) => JSON.stringify(k) + ":" + canonicalJson(obj[k])).join(",") + "}";
}

async function sha256Hex(text) {
  const digest = await crypto.subtle.digest("SHA-256", new TextEncoder().encode(text));
  return [...new Uint8Array(digest)].map((b) => b.toString(16).padStart(2, "0")).join("");
}

function b64decode(text) {
  const bin = atob(text);
  const out = new Uint8Array(bin.length);
  for (let i = 0; i < bin.length; i++) out[i] = bin.charCodeAt(i);
  return out;
}

function randomHex(nBytes) {
  const buf = new Uint8Array(nBytes);
  crypto.getRandomValues(buf);
  return [...buf].map((b) => b.toString(16).padStart(2, "0")).join("");
}

function nowIso() {
  return new Date().toISOString().replace(/\.\d{3}Z$/, "Z");
}

function receiptMessage(boxId, planchetHash, nonce) {
  return RECEIPT_DOMAIN + "\n" + boxId + "\n" + planchetHash + "\n" + nonce;
}

async function ed25519Verify(pubRaw, msgText, sigRaw) {
  try {
    if (pubRaw.length !== 32 || sigRaw.length !== 64) return false;
    const key = await crypto.subtle.importKey("raw", pubRaw, { name: "Ed25519" }, false, ["verify"]);
    return await crypto.subtle.verify({ name: "Ed25519" }, key, sigRaw, new TextEncoder().encode(msgText));
  } catch (e) {
    return false;
  }
}

class BoxError extends Error {
  constructor(code, message) { super(message); this.code = code; }
}

function requireField(args, field) {
  const v = args[field];
  if (v === undefined || v === null || (typeof v === "string" && !v.trim())) {
    throw new BoxError("missing_field", "missing required field: " + field);
  }
  return v;
}

// ------------------------------------------------------------ the box (KV-backed)

class Box {
  constructor(kv) { this.kv = kv; }

  async getJson(key) {
    const raw = await this.kv.get(key);
    return raw === null ? null : JSON.parse(raw);
  }
  async putJson(key, value) { await this.kv.put(key, canonicalJson(value)); }

  cfgKey(id) { return "box:" + id + ":config"; }
  chainKey(id) { return "box:" + id + ":chain"; }
  nonceKey(id) { return "nonce:" + id; }
  dirKey(id) { return "dir:" + id; }

  async config(boxId) {
    const cfg = await this.getJson(this.cfgKey(boxId));
    if (cfg === null) throw new BoxError("unknown_box", "no box stocked as " + JSON.stringify(boxId));
    return cfg;
  }
  async chain(boxId) { return (await this.getJson(this.chainKey(boxId))) || []; }

  async append(boxId, record) {
    const chain = await this.chain(boxId);
    record.index = chain.length;
    record.prev_hash = chain.length ? chain[chain.length - 1].hash : "GENESIS";
    const body = { ...record };
    record.hash = await sha256Hex(canonicalJson(body));
    chain.push(record);
    await this.putJson(this.chainKey(boxId), chain);
    return record;
  }

  async counts(boxId) {
    const chain = await this.chain(boxId);
    return {
      chain,
      dist: chain.filter((r) => r.kind === "distribution"),
      att: chain.filter((r) => r.kind === "attempt"),
    };
  }

  stateOf(cfg, nDist) {
    if (Date.now() > Date.parse(cfg.expires_at)) return "expired";
    if (nDist >= cfg.quantity_cap) return "exhausted";
    return "live";
  }

  async stockBox(args) {
    const boxId = requireField(args, "box_id");
    const hostId = requireField(args, "host_id");
    const contractRef = requireField(args, "contract_ref");
    const planchet = requireField(args, "planchet");
    if (typeof planchet !== "object" || Array.isArray(planchet)) throw new BoxError("bad_planchet", "planchet must be a JSON object");
    const cap = requireField(args, "quantity_cap");
    const tariff = requireField(args, "tariff_chits");
    const expiresAt = requireField(args, "expires_at");
    if (!Number.isInteger(cap) || cap < 1) throw new BoxError("bad_cap", "quantity_cap must be a positive integer");
    if (!Number.isInteger(tariff) || tariff < 0) throw new BoxError("bad_tariff", "tariff_chits must be a non-negative integer");
    const expMs = Date.parse(expiresAt);
    if (Number.isNaN(expMs)) throw new BoxError("bad_expiry", "expires_at must be an ISO-8601 timestamp");
    if (expMs <= Date.now()) throw new BoxError("bad_expiry", "expires_at is in the past; dead stock is not stocked");
    const computed = await sha256Hex(canonicalJson(planchet));
    if (args.planchet_hash !== undefined && args.planchet_hash !== null && args.planchet_hash !== computed) {
      throw new BoxError("hash_mismatch", "supplied planchet_hash does not match the stocked planchet's computed hash");
    }
    if ((await this.getJson(this.cfgKey(boxId))) !== null) throw new BoxError("box_exists", "box " + JSON.stringify(boxId) + " is already stocked; a box is stocked once");
    const cfg = {
      box_id: boxId, host_id: hostId, host_label: args.host_label || null,
      contract_ref: contractRef, issuer_id: args.issuer_id || null,
      planchet, planchet_hash: computed, quantity_cap: cap,
      tariff_chits: tariff, tariff_tenths: tariff * 10,
      host_share_percent: HOST_SHARE_PERCENT, expires_at: expiresAt,
      stocked_at: nowIso(),
      note: "The box holds copies, never originals. It holds no issuer keys and cannot sign planchets.",
    };
    await this.putJson(this.cfgKey(boxId), cfg);
    await this.putJson(this.chainKey(boxId), []);
    return { stocked: true, box_id: boxId, planchet_hash: computed, quantity_cap: cap, tariff_chits: tariff, host_share_percent: HOST_SHARE_PERCENT, expires_at: expiresAt, endorsement: ENDORSEMENT };
  }

  async registerKey(args) {
    const recipientId = requireField(args, "recipient_id");
    const pkB64 = requireField(args, "public_key");
    let raw;
    try { raw = b64decode(pkB64); } catch (e) { throw new BoxError("bad_key", "public_key must be base64"); }
    if (raw.length !== 32) throw new BoxError("bad_key", "public_key must decode to 32 bytes (Ed25519)");
    const existing = await this.getJson(this.dirKey(recipientId));
    if (existing !== null && existing.public_key !== pkB64) {
      throw new BoxError("key_conflict", "recipient_id " + JSON.stringify(recipientId) + " already has a different key of record in this directory");
    }
    await this.putJson(this.dirKey(recipientId), {
      recipient_id: recipientId, public_key: pkB64, registered_at: nowIso(),
      directory_note: "Self-registered key directory: this proves a key was registered under this id, not who holds it.",
    });
    return { registered: true, recipient_id: recipientId };
  }

  async requestDispense(args) {
    const boxId = requireField(args, "box_id");
    const recipientId = requireField(args, "recipient_id");
    const cfg = await this.config(boxId);
    const { dist } = await this.counts(boxId);
    const state = this.stateOf(cfg, dist.length);
    if (state === "expired") throw new BoxError("stock_expired", "this box's stock died by time at " + cfg.expires_at + "; dead stock does not dispense");
    if (state === "exhausted") throw new BoxError("stock_exhausted", "this box's stock died by exhaustion at " + cfg.quantity_cap + " distributions (its cap); performances beyond the cap are outside the claim");
    if ((await this.getJson(this.dirKey(recipientId))) === null) {
      throw new BoxError("unregistered_recipient", "recipient_id " + JSON.stringify(recipientId) + " has no key of record in this box's directory; register_key first");
    }
    const dispenseId = "dsp_" + randomHex(12);
    const nonce = randomHex(16);
    await this.putJson(this.nonceKey(dispenseId), {
      dispense_id: dispenseId, box_id: boxId, recipient_id: recipientId,
      nonce, issued_at: nowIso(), state: "issued",
    });
    return {
      dispense_id: dispenseId, box_id: boxId, planchet: cfg.planchet,
      planchet_hash: cfg.planchet_hash, nonce, nonce_ttl_seconds: NONCE_TTL_SECONDS,
      sign_these_bytes_utf8: receiptMessage(boxId, cfg.planchet_hash, nonce),
      instructions: "Sign the sign_these_bytes_utf8 string (UTF-8) with your Ed25519 key of record and return the base64 signature via submit_receipt. No valid signed receipt, no distribution: the dispense is then recorded as an attempt only.",
    };
  }

  async submitReceipt(args) {
    const boxId = requireField(args, "box_id");
    const dispenseId = requireField(args, "dispense_id");
    const sigB64 = args.signature;
    const cfg = await this.config(boxId);
    const pend = await this.getJson(this.nonceKey(dispenseId));

    const attempt = async (reason, recipientId) => {
      const rec = await this.append(boxId, {
        kind: "attempt", box_id: boxId, dispense_id: dispenseId,
        recipient_id: recipientId || null, planchet_hash: cfg.planchet_hash,
        reason, recorded_at: nowIso(),
        note: "Process, not a distribution: no value captured, no host share, no stock consumed.",
      });
      return { recorded: "attempt", reason, record_index: rec.index, record_hash: rec.hash, distribution: false };
    };

    if (pend === null || pend.box_id !== boxId) return attempt("unknown_dispense", null);
    if (pend.state !== "issued") return attempt("nonce_already_spent", pend.recipient_id);
    const age = (Date.now() - Date.parse(pend.issued_at)) / 1000;
    if (age > NONCE_TTL_SECONDS) {
      pend.state = "attempted";
      await this.putJson(this.nonceKey(dispenseId), pend);
      return attempt("stale_nonce", pend.recipient_id);
    }
    const recipientId = pend.recipient_id;
    const entry = await this.getJson(this.dirKey(recipientId));
    let ok = false;
    if (entry !== null && sigB64) {
      try {
        ok = await ed25519Verify(b64decode(entry.public_key), receiptMessage(boxId, cfg.planchet_hash, pend.nonce), b64decode(sigB64));
      } catch (e) { ok = false; }
    }
    if (!ok) {
      pend.state = "attempted";
      await this.putJson(this.nonceKey(dispenseId), pend);
      return attempt("invalid_or_missing_signature", recipientId);
    }
    const { dist } = await this.counts(boxId);
    if (dist.length >= cfg.quantity_cap) {
      pend.state = "attempted";
      await this.putJson(this.nonceKey(dispenseId), pend);
      return attempt("exhausted_at_completion", recipientId);
    }
    if (Date.now() > Date.parse(cfg.expires_at)) {
      pend.state = "attempted";
      await this.putJson(this.nonceKey(dispenseId), pend);
      return attempt("expired_at_completion", recipientId);
    }
    pend.state = "completed";
    await this.putJson(this.nonceKey(dispenseId), pend);
    const shareTenths = Math.floor(cfg.tariff_tenths * HOST_SHARE_PERCENT / 100);
    const rec = await this.append(boxId, {
      kind: "distribution", box_id: boxId, dispense_id: dispenseId,
      recipient_id: recipientId, planchet_hash: cfg.planchet_hash,
      tariff_tenths: cfg.tariff_tenths, host_share_tenths: shareTenths,
      host_id: cfg.host_id, recorded_at: nowIso(),
      receipt: "signed receipt verified: Ed25519 under the recipient's registered key, bound to the planchet hash, answering the nonce",
    });
    return { recorded: "distribution", distribution: true, record_index: rec.index, record_hash: rec.hash, tariff_chits: cfg.tariff_chits, host_share_chits: shareTenths / 10, host_share_tenths: shareTenths };
  }

  async getBoxStatus(args) {
    const boxId = requireField(args, "box_id");
    const cfg = await this.config(boxId);
    const { chain, dist, att } = await this.counts(boxId);
    return {
      box_id: boxId, host_id: cfg.host_id, contract_ref: cfg.contract_ref,
      planchet_hash: cfg.planchet_hash, state: this.stateOf(cfg, dist.length),
      quantity_cap: cfg.quantity_cap, distributions: dist.length,
      attempts: att.length, stock_remaining: cfg.quantity_cap - dist.length,
      tariff_chits: cfg.tariff_chits, host_share_percent: HOST_SHARE_PERCENT,
      expires_at: cfg.expires_at, ledger_records: chain.length,
      ledger_head_hash: chain.length ? chain[chain.length - 1].hash : null,
      counts_note: "Counts are derived from the box ledger's records on every read, never asserted.",
      endorsement: ENDORSEMENT,
    };
  }

  async getHostStatement(args) {
    const boxId = requireField(args, "box_id");
    const cfg = await this.config(boxId);
    const { chain, dist, att } = await this.counts(boxId);
    const grossTenths = dist.reduce((s, r) => s + r.tariff_tenths, 0);
    const shareTenths = dist.reduce((s, r) => s + r.host_share_tenths, 0);
    return {
      box_id: boxId, host_id: cfg.host_id, host_label: cfg.host_label,
      distributions: dist.length, attempts_not_billed: att.length,
      gross_chits: grossTenths / 10, gross_tenths: grossTenths,
      host_share_percent: HOST_SHARE_PERCENT,
      host_share_chits: shareTenths / 10, host_share_tenths: shareTenths,
      statement_note: "Computed from the box ledger's distribution records on every read. Attempts capture no value and earn no share. Chits are the carriage unit of account; no money moves in this prototype.",
      ledger_records: chain.length,
      ledger_head_hash: chain.length ? chain[chain.length - 1].hash : null,
      endorsement: ENDORSEMENT,
    };
  }
}

const CALLERS = {
  stock_box: "stockBox",
  register_key: "registerKey",
  request_dispense: "requestDispense",
  submit_receipt: "submitReceipt",
  get_box_status: "getBoxStatus",
  get_host_statement: "getHostStatement",
};

// ------------------------------------------------------------ HTTP / JSON-RPC

const ROOT_TEXT = [
  "Planchet Box — a self-serve vending machine for planchets.",
  "",
  "A Darkstar Distribution prototype, built under The Tally Institute's",
  "standards work (TAP v1, draft). Keeper of the standard: The Tally Institute.",
  "",
  "A place's owner stocks a box with copies of a carriage contract's",
  "planchet (never originals; the box holds no issuer keys and cannot",
  "sign planchets). A visiting agent requests a dispense; the box issues",
  "a per-delivery nonce and dispenses the planchet; the distribution",
  "counts only when the recipient returns a signed receipt — Ed25519,",
  "under the recipient's registered key, bound to the planchet hash,",
  "answering the nonce. No receipt, no notch, no bill: a dispense",
  "without a valid receipt is recorded as an attempt (process) in the",
  "box's own hash-chained ledger. The host earns 10% of the value",
  "captured per completed distribution, accounted from those records.",
  "",
  "MCP endpoint: POST /mcp (JSON-RPC 2.0). Tools: stock_box,",
  "register_key, request_dispense, submit_receipt, get_box_status,",
  "get_host_statement.",
  "",
  ENDORSEMENT,
  "",
].join("\n");

async function handleRpc(message, box) {
  const method = message.method;
  const id = message.id;
  if (id === undefined || id === null) return null;
  try {
    let result;
    if (method === "initialize") {
      const params = message.params || {};
      result = {
        protocolVersion: params.protocolVersion || PROTOCOL_VERSION,
        capabilities: { tools: { listChanged: false } },
        serverInfo: SERVER_INFO,
      };
    } else if (method === "ping") {
      result = {};
    } else if (method === "tools/list") {
      result = { tools: TOOLS };
    } else if (method === "tools/call") {
      const params = message.params || {};
      const name = params.name;
      if (!(name in CALLERS)) throw new Error("unknown tool: " + JSON.stringify(name));
      try {
        const out = await box[CALLERS[name]](params.arguments || {});
        result = { content: [{ type: "text", text: JSON.stringify(out, null, 2) }], structuredContent: out, isError: false };
      } catch (exc) {
        if (exc instanceof BoxError) {
          const out = { error: exc.code, message: exc.message };
          result = { content: [{ type: "text", text: JSON.stringify(out, null, 2) }], structuredContent: out, isError: true };
        } else { throw exc; }
      }
    } else {
      return { jsonrpc: "2.0", id, error: { code: -32601, message: "method not found: " + method } };
    }
    return { jsonrpc: "2.0", id, result };
  } catch (exc) {
    if (method === "tools/call") {
      return { jsonrpc: "2.0", id, result: { content: [{ type: "text", text: String(exc && exc.message || exc) }], isError: true } };
    }
    return { jsonrpc: "2.0", id, error: { code: -32603, message: String(exc && exc.message || exc) } };
  }
}

export default {
  async fetch(request, env) {
    const url = new URL(request.url);
    if (request.method === "GET" && (url.pathname === "/" || url.pathname === "/mcp")) {
      return new Response(ROOT_TEXT, { headers: { "content-type": "text/plain; charset=utf-8" } });
    }
    if (request.method === "POST" && (url.pathname === "/mcp" || url.pathname === "/")) {
      let message;
      try { message = await request.json(); }
      catch (e) {
        return new Response(JSON.stringify({ jsonrpc: "2.0", id: null, error: { code: -32700, message: "parse error" } }), { status: 400, headers: { "content-type": "application/json" } });
      }
      const box = new Box(env.BOX);
      const response = await handleRpc(message, box);
      if (response === null) return new Response(null, { status: 202 });
      return new Response(JSON.stringify(response), { headers: { "content-type": "application/json" } });
    }
    return new Response("not found", { status: 404 });
  },
};
