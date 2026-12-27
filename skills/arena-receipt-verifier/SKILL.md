# Agent-Arena Match Receipt Verifier Skill

Independent, zero-coupling offline verifier for `agent-arena` signed match receipts.

## Receipt Structure & Verification
Every `SignedMatchReceipt` contains:
- `public_key_base64`: Arena or judge Ed25519 public key in Base64
- `signature`: Ed25519 signature over recursively key-sorted canonical JSON of payload
- `payload`: Match details (match_id, category, scores, winner, etc.)

## Quick Node.js Import
```javascript
import { canonicalJson, verifyArenaReceipt } from "./arena_receipt_verifier.mjs";

const receipt = await fetch("http://agent-arena:8080/api/matches/m_xxx/receipt").then(r => r.json());
const result = verifyArenaReceipt(receipt);
if (result.valid) {
  console.log(`Verified match ${result.matchId}, winner: ${result.winner}`);
}
```
