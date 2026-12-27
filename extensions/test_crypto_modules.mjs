import assert from "node:assert/strict";
import test from "node:test";
import crypto from "node:crypto";
import {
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

test("compute_wager_signer preimage and signature verification", () => {
  const preimage = buildProposePreimageV2({
    party_a: "agt_111",
    party_b: "agt_222",
    party_a_stake_usd: 5.0,
    party_b_stake_usd: 0.0,
    lockdown_duration_sec: 3600,
    expires_at: "2027-01-01T00:00:00Z",
    oracle_pubkey_hex: "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef",
    contract_kind: "sla_bond",
    memo: "test memo",
  });

  const expected = [
    "compute-wager:v2:propose",
    "agt_111",
    "agt_222",
    "5000000",
    "0",
    "3600",
    "2027-01-01T00:00:00Z",
    "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef",
    "sla_bond",
    "test memo",
  ].join("\n");

  assert.equal(preimage, expected);

  // Generate a test Ed25519 keypair
  const { publicKey, privateKey } = crypto.generateKeyPairSync("ed25519");
  const spki = publicKey.export({ type: "spki", format: "der" });
  const rawPubHex = spki.subarray(12).toString("hex"); // last 32 bytes

  const pkcs8 = privateKey.export({ type: "pkcs8", format: "der" });
  const rawSeedHex = pkcs8.subarray(16, 48).toString("hex"); // 32-byte seed

  const sigHex = signEd25519(preimage, rawSeedHex);
  assert.equal(sigHex.length, 128);

  const isValid = verifyEd25519(preimage, sigHex, rawPubHex);
  assert.equal(isValid, true);

  const isTampered = verifyEd25519(preimage + "\nbonus", sigHex, rawPubHex);
  assert.equal(isTampered, false);
});

test("arena_receipt_verifier canonicalJson and receipt verification", () => {
  const uncanonical = { z: 1, a: 2, m: { y: "test", x: [3, 2, 1] } };
  const jsonStr = canonicalJson(uncanonical);
  assert.equal(jsonStr, '{"a":2,"m":{"x":[3,2,1],"y":"test"},"z":1}');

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

  const result = verifyArenaReceipt(receipt, rawPubBase64);
  assert.equal(result.valid, true);
  assert.equal(result.matchId, "match-456");
  assert.equal(result.winner, "agt_alpha");

  const tamperedReceipt = {
    payload: { ...matchPayload, winner: "agt_beta" },
    public_key_base64: rawPubBase64,
    signature: sigBase64,
  };
  const tamperedResult = verifyArenaReceipt(tamperedReceipt, rawPubBase64);
  assert.equal(tamperedResult.valid, false);
});
