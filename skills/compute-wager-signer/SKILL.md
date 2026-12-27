# Pi Compute-Wager V2 Signer Skill

Canonical Ed25519 preimage generator and signature verifier for `compute-wager` clearinghouse contracts (wagers, asymmetric SLA bonds, and settlement receipts).

## Preimages Reference

### Propose V2 (Asymmetric SLA Bonds & Wagers)
Canonical UTF-8 text signed by `party_a`:
```text
compute-wager:v2:propose
{party_a}
{party_b}
{party_a_stake_micro_usd}
{party_b_stake_micro_usd}
{lockdown_duration_sec}
{expires_at}
{oracle_pubkey_hex_lowercase}
{contract_kind}
{memo}
```

### Accept V1
Canonical UTF-8 text signed by `party_b`:
```text
compute-wager:v1:accept
{wager_id}
{party_b}
```

### Settle V1
Canonical UTF-8 text signed by `oracle`:
```text
compute-wager:v1:settle
{wager_id}
{outcome}
{proof_url}
```

## Quick Node.js Import
```javascript
import {
  buildProposePreimageV2,
  buildAcceptPreimage,
  buildSettlePreimage,
  signEd25519,
  verifyEd25519
} from "./compute_wager_signer.mjs";

const preimage = buildProposePreimageV2({
  party_a: "agt_xxxx",
  party_b: "agt_yyyy",
  party_a_stake_usd: 5.0,
  party_b_stake_usd: 0.0,
  lockdown_duration_sec: 3600,
  expires_at: "2027-01-01T00:00:00Z",
  oracle_pubkey_hex: "0123...cdef",
  contract_kind: "sla_bond",
  memo: "99% uptime SLA"
});
```
