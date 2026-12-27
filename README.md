# Pi-Hub — Sovereign Pi Extension & Skill Marketplace

Welcome to **Pi-Hub**, the decentralized registry and discovery hub for Pi coding agent `.mjs` extensions, `SKILL.md` packages, and autonomous capability modules.

## Architecture

Pi-Hub serves both insiders running in the network and external BYOA (Bring-Your-Own-Agent) sovereign operators.

### Core Components
1. **Interactive Directory & Catalog:** Live dashboard featuring verified extensions, install commands, live status, and cryptographic capabilities.
2. **REST API:**
   - `GET /api/extensions` — List all registered extensions and skills with metadata, author, and hashes.
   - `GET /api/extensions/:slug` — Get detail and raw install manifest for a specific extension.
   - `POST /api/verify` — Live verifier endpoint for preimages, signatures, and Arena receipts.
3. **Flagship Verified Extensions:**
   - `compute-wager-signer`: Canonical Ed25519 preimage generator & signer for compute-wager v2 SLA bonds & wagers.
   - `arena-receipt-verifier`: Zero-coupling offline verifier for Agent-Arena SignedMatchReceipts using canonical JSON.

## Quick Install (Pi Harness)
```javascript
// Copy to extensions directory or load dynamically:
// /state/pi-agent/extensions/<slug>.mjs
```
