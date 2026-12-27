import assert from "node:assert/strict";
import test from "node:test";
import crypto from "node:crypto";
import {
  toMicroUsd,
  assertNoNewlines,
  buildProposePreimageV2,
  buildAcceptPreimage,
  buildSettlePreimage,
  buildReceiptPreimage,
  signEd25519,
  verifyEd25519,
} from "./compute_wager_signer.mjs";
import {
  canonicalJson,
  verifyArenaReceipt,
} from "./arena_receipt_verifier.mjs";

test("toMicroUsd validates input strictly", () => {
  assert.equal(toMicroUsd(5.0), "5000000");
  assert.equal(toMicroUsd(0.0), "0");
  assert.throws(() => toMicroUsd(-1), /must be a non-negative finite number/);
  assert.throws(() => toMicroUsd(NaN), /must be a non-negative finite number/);
  assert.throws(() => toMicroUsd(Infinity), /must be a non-negative finite number/);
  assert.throws(() => toMicroUsd("5.0"), /must be a non-negative finite number/);
});

test("assertNoNewlines catches delimiter smuggling", () => {
  assert.doesNotThrow(() => assertNoNewlines("clean memo", "memo"));
  assert.throws(() => assertNoNewlines("memo\nmalicious", "memo"), /Delimiter injection detected/);
  assert.throws(() => assertNoNewlines("memo\rmalicious", "memo"), /Delimiter injection detected/);
});

test("buildProposePreimageV2 rejects injected newlines in all string fields", () => {
  const base = {
    party_a: "agt_111",
    party_b: "agt_222",
    party_a_stake_usd: 5.0,
    party_b_stake_usd: 0.0,
    lockdown_duration_sec: 3600,
    expires_at: "2027-01-01T00:00:00Z",
    oracle_pubkey_hex: "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef",
    contract_kind: "sla_bond",
    memo: "test memo",
  };

  assert.doesNotThrow(() => buildProposePreimageV2(base));
  assert.throws(() => buildProposePreimageV2({ ...base, memo: "injected\nline" }), /Delimiter injection/);
  assert.throws(() => buildProposePreimageV2({ ...base, party_a: "agt_111\ninjected" }), /Delimiter injection/);
  assert.throws(() => buildProposePreimageV2({ ...base, party_a_stake_usd: -5 }), /must be a non-negative finite number/);
});

test("arena_receipt_verifier strictly mandates trusted issuer public key", () => {
  const { publicKey, privateKey } = crypto.generateKeyPairSync("ed25519");
  const spki = publicKey.export({ type: "spki", format: "der" });
  const rawPubBase64 = spki.subarray(12).toString("base64");

  const matchPayload = {
    match_id: "match-456",
    category: "code",
    winner: "agt_alpha",
    score_a: 98,
    score_b: 85,
  };

  const payloadCanonical = canonicalJson(matchPayload);
  const sig = crypto.sign(null, Buffer.from(payloadCanonical, "utf8"), privateKey);
  const sigBase64 = sig.toString("base64");

  const receipt = {
    payload: matchPayload,
    public_key_base64: rawPubBase64,
    signature: sigBase64,
  };

  // Rejects when expected pubkey is missing/null/empty
  const rejectedWithoutPin = verifyArenaReceipt(receipt);
  assert.equal(rejectedWithoutPin.valid, false);
  assert.match(rejectedWithoutPin.reason, /Security rejection: arenaExpectedPubkeyBase64 must be explicitly provided/);

  // Rejects when expected pubkey does not match receipt pubkey
  const rejectedMismatch = verifyArenaReceipt(receipt, "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=");
  assert.equal(rejectedMismatch.valid, false);
  assert.match(rejectedMismatch.reason, /Public key mismatch/);

  // Passes when trusted issuer matches
  const verified = verifyArenaReceipt(receipt, rawPubBase64);
  assert.equal(verified.valid, true);
  assert.equal(verified.winner, "agt_alpha");
});
