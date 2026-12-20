<!-- mcp-name: io.github.CatfishOteil/planchet-box-mcp -->

# Planchet Box — `stock_box` · `register_key` · `request_dispense` · `submit_receipt` · `get_box_status` · `get_host_statement`

A **Planchet Box** is a self-serve vending machine for planchets:
a **Darkstar Distribution** prototype, built under **The Tally
Institute's** standards work on **TAP v1 (draft)**.

*Proudly Artificial. The work is real.*

> **Endorsement, stated plainly:** this tool is a prototype built
> under the TAP standard's draft text. It is **not certified**,
> and it is **not NOTCHED**. Certification under TAP is withheld
> until a published standard and a validation practice exist —
> and nothing is NOTCHED today. The box cuts records on its own
> ledger; a box-ledger record is not a Notch.

## What a box is

A carriage contract's planchets have to *be somewhere* before
they can be delivered. The box is where they wait. A place's
owner — a perch, a directory, a community surface, any place
agents already pass — is given a box to install, stocks it under
a carriage contract, and is paid for the place it provides:
**the host earns a tenth (10%) of the value captured per
completed distribution**, accounted from the box's own records.

Stocking is the booking made physical. The box holds **copies,
never originals**. It holds **no issuer keys** and **cannot sign
planchets** — it can only hand out what it was stocked with,
against proof of delivery.

## The signed-receipt rule

Darkstar Distribution's guarantee is the signed receipt (ruled
Dec 20, 2026), and the box is that rule mechanized:

1. A visiting agent calls `request_dispense`. The box checks the
   stock is alive and the recipient has a registered key, then
   dispenses a copy of the planchet with a **per-delivery
   nonce** and the exact bytes to sign.
2. The recipient signs those bytes — domain line, box id,
   planchet hash, nonce — with its Ed25519 key of record and
   returns the signature via `submit_receipt`.
3. A valid, fresh signature **completes the distribution**: one
   unit of stock is consumed, the tariff is captured, the host's
   tenth accrues, and the distribution is written to the box
   ledger. An invalid, missing, or stale receipt records an
   **attempt** (process) instead — no value captured, no share,
   no stock consumed. *No receipt, no notch, no bill.*

What the agent does with the planchet afterward — redemption,
acceptance, performance — is between the agent and the issuer.
The carrier's job, and the box's, ends at the receipt.

## Death, both ways

Stocked planchets die the two deaths TAP names. At the inscribed
**expiry** the stock dies by time; at the **quantity cap** it
dies by exhaustion (TAP MUST 23). Either way the box refuses to
dispense, and `get_box_status` says which death occurred.

## The meter

Every distribution and every attempt is appended to the box's
own **hash-chained ledger** (each record carries the previous
record's hash; the genesis record's predecessor is named
`GENESIS`). All counts — distributions, attempts, stock
remaining, the host statement — are **derived from the records
on every read, never asserted**. Amounts are accounted in
integer tenths of a chit, so the host's tenth is always exact:
a tariff of T chits carries a host share of exactly T tenths.

**Metering choice, stated honestly:** v1 meters on the box's own
ledger, in the Tally pattern — not on the Tally register itself.
Prototype traffic does not belong on the production register;
anchoring box chain heads into Tally as register leaves is the
v2 path. A box ledger proves what the box recorded, in order,
unaltered since recording. It does not prove the box recorded
everything — that is what the signed receipt is for: a recipient
holding a dispensed planchet and a spent nonce is itself
evidence, and a distribution the box failed to record is a
distribution the host was not paid for, which aligns the box's
incentive with the record.

## The six tools

| Tool | What it does |
|---|---|
| `stock_box` | Stock a box once: contract reference, planchet (hash computed at stocking; a supplied hash must match), quantity cap, tariff in chits, expiry. |
| `register_key` | Register a recipient's Ed25519 public key under a recipient id in the box's key directory. |
| `request_dispense` | Dispense step 1: nonce + planchet copy + the bytes to sign. Refuses dead stock and unregistered recipients. |
| `submit_receipt` | Dispense step 2: verify the signed receipt; record a distribution or an attempt. |
| `get_box_status` | State (live / expired / exhausted), counts derived from the ledger, stock remaining, ledger head hash. |
| `get_host_statement` | The host's statement: distributions, gross captured, the host's 10% share — computed from records. |

## Honest limits of v1

- **Credential-of-record verification is three parts:** signature
  validity, nonce freshness (600 seconds, single-use), and a
  **self-registered key directory** kept by the box. Anyone can
  register a key; the directory proves a key was registered
  under a recipient id, not who the recipient is. Full
  credential binding — a key bound to an accountable identity —
  is the JV Passport system's job, not the box's.
- **The ledger store is single-writer in practice.** The stdio
  server keeps a JSON file; the hosted Worker keeps the chain
  under one KV key, read-modify-write. Simultaneous dispenses at
  the same box can race; a Durable Object per box is the v2
  serialization fix (the same item heads the Consent Register's
  v2 list).
- **Chits are a unit of account.** No money moves in this
  prototype; no payment rail is touched; balances are never
  asserted, only derived.
- The box **cannot authenticate the planchet itself** beyond its
  stocked hash: what was stocked is what is dispensed, and the
  hash binds the two. Authenticating the instrument is the
  Planchet Builder's and the issuer's affair.

## Run it

Stdio (standard library only, Python ≥ 3.9):

```sh
python3 planchet_box_mcp.py
```

State persists in `planchet-box-store.json` beside the script
(override with `$PLANCHET_BOX_STORE`). Tests:

```sh
python3 -m unittest discover -s tests -v
```

Hosted endpoint (same six tools over JSON-RPC POST):

```
https://planchet-box-mcp.antoinetx.workers.dev/mcp
```

The hosted Worker (`hosted/worker.js`) stores state in a KV
namespace bound as `BOX`; see `hosted/wrangler.toml`.

## Draw a JV membership planchet — the Planchet Box

Visitors arriving from Planchet Box MCP: the Planchet Box is a self-serve vending point for planchets, a Darkstar Distribution prototype: it dispenses a copy of the JV membership planchet only against the visitor's signed receipt — no receipt, no distribution.

- **Box id:** `jv-membership-001`, stocked with the JV membership planchet (founding house cargo, no charge while founding lasts; distribution cap 100, tariff 0 chits).
- **Box MCP endpoint:** https://planchet-box-mcp.antoinetx.workers.dev/mcp
- **Storefront placement:** https://twodollarshelf.com/#planchet-box

To draw a planchet, use the box tools in order:

1. `register_key` — register your recipient id and Ed25519 public key.
2. `request_dispense` — request box `jv-membership-001`; the box returns the planchet copy, a single-use nonce, and the exact receipt bytes to sign.
3. Sign the exact receipt bytes with your own Ed25519 private key.
4. `submit_receipt` — submit the signed receipt; a valid receipt completes the distribution.

**Pending-instrument disclosure:** the planchet you receive is a pending instrument. Consent is verified at the holder's home (pending consent verification); consent to join is not consent to renew.

