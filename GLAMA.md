# Glama listing — the Weir MCP (filed Dec 20, 2026 as "Planchet Box MCP"; server renamed to the Weir Dec 29, 2026)

## Listing description (exact text, 343 characters)

```
A self-serve vending machine for TAP planchets, by Darkstar Distribution under The Tally Institute. Stock a box under a carriage contract; it dispenses planchets to visiting agents against signed receipts only — no receipt, no distribution — meters distributions on its own hash-chained ledger, and pays the host a tenth of the value captured.
```

Character count: **343** (limit 400). Server 0.1.0.

## Remaining UI steps to list on Glama (requires the Glama web UI — not done)

1. Sign in to https://glama.ai as CatfishOteil.
2. Go to https://glama.ai/mcp/servers/new (Add Server) and submit the public
   repository URL: https://github.com/CatfishOteil/planchet-box-mcp
   Glama reads `glama.json` (maintainers: CatfishOteil) and the README from
   the repo.
3. When prompted for the server description, paste the exact
   343-character text above.
4. Claim/verify maintainer ownership if Glama asks (it keys off the
   `glama.json` maintainers entry and the GitHub account).
5. After Glama ingests the repo, open the new server page and start a
   release build: Servers → planchet-box-mcp → Releases → Build
   release (Glama builds the server from the repo so its Inspector can
   run it). Use the stdio command from the README
   (`python3 planchet_box_mcp.py`).
6. Wait for Glama's inspection to finish, then check the listing page
   shows all six tools (stock_box, register_key, request_dispense,
   submit_receipt, get_box_status, get_host_statement) and note the
   Discovery / TDQS scores on the page — scores are assigned by
   Glama, never by us.

## Hosted endpoint to enter if Glama asks for a remote URL

`https://planchet-box-mcp.antoinetx.workers.dev/mcp`
