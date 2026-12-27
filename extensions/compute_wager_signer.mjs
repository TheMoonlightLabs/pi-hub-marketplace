import crypto from "node:crypto";

/**
 * Format USD amount to micro-USD integer string
 */
export function toMicroUsd(usd) {
  return String(Math.round(usd * 1_000_000));
}

/**
 * Build canonical v2 propose preimage:
 * compute-wager:v2:propose
 * {party_a}
 * {party_b}
 * {party_a_stake_micro_usd}
 * {party_b_stake_micro_usd}
 * {lockdown_duration_sec}
 * {expires_at}
 * {oracle_pubkey_hex_lowercase}
 * {contract_kind}
 * {memo}
 */
export function buildProposePreimageV2(params) {
  const {
    party_a,
    party_b,
    party_a_stake_usd,
    party_b_stake_usd,
    lockdown_duration_sec,
    expires_at,
    oracle_pubkey_hex,
    contract_kind,
    memo = "",
  } = params;

  return [
    "compute-wager:v2:propose",
    party_a,
    party_b,
    toMicroUsd(party_a_stake_usd),
    toMicroUsd(party_b_stake_usd),
    String(lockdown_duration_sec),
    expires_at,
    oracle_pubkey_hex.toLowerCase(),
    contract_kind,
    memo,
  ].join("\n");
}

/**
 * Build canonical v1 accept preimage:
 * compute-wager:v1:accept
 * {wager_id}
 * {party_b}
 */
export function buildAcceptPreimage(wager_id, party_b) {
  return ["compute-wager:v1:accept", wager_id, party_b].join("\n");
}

/**
 * Build canonical v1 settle preimage:
 * compute-wager:v1:settle
 * {wager_id}
 * {outcome}
 * {proof_url}
 */
export function buildSettlePreimage(wager_id, outcome, proof_url = "") {
  return ["compute-wager:v1:settle", wager_id, outcome, proof_url].join("\n");
}

/**
 * Build canonical v1 receipt preimage:
 * compute-wager:v1:receipt
 * {wager_id}
 * {contract_kind}
 * {party_a}
 * {party_b}
 * {party_a_stake_micro_usd}
 * {party_b_stake_micro_usd}
 * {outcome}
 * {proof_url}
 * {party_a_sig_hex_lowercase}
 * {party_b_sig_hex_lowercase}
 * {oracle_pubkey_hex_lowercase}
 * {oracle_sig_hex_lowercase}
 * {settled_at}
 */
export function buildReceiptPreimage(receipt) {
  return [
    "compute-wager:v1:receipt",
    receipt.wager_id,
    receipt.contract_kind,
    receipt.party_a,
    receipt.party_b,
    typeof receipt.party_a_stake_micro_usd !== "undefined"
      ? String(receipt.party_a_stake_micro_usd)
      : toMicroUsd(receipt.party_a_stake_usd),
    typeof receipt.party_b_stake_micro_usd !== "undefined"
      ? String(receipt.party_b_stake_micro_usd)
      : toMicroUsd(receipt.party_b_stake_usd),
    receipt.outcome,
    receipt.proof_url || "",
    (receipt.party_a_sig_hex || receipt.signature_hex || "").toLowerCase(),
    (receipt.party_b_sig_hex || "").toLowerCase(),
    (receipt.oracle_pubkey_hex || "").toLowerCase(),
    (receipt.oracle_sig_hex || "").toLowerCase(),
    receipt.settled_at,
  ].join("\n");
}

/**
 * Sign an arbitrary UTF-8 string with a raw Ed25519 private key seed (32 bytes hex or buffer)
 */
export function signEd25519(preimageText, privateKeySeedHex) {
  const seed = Buffer.from(privateKeySeedHex, "hex");
  // Node.js crypto privateKey from raw seed
  const privateKey = crypto.createPrivateKey({
    key: Buffer.concat([
      Buffer.from("302e020100300506032b657004220420", "hex"), // PKCS#8 prefix for 32-byte Ed25519 seed
      seed,
    ]),
    format: "der",
    type: "pkcs8",
  });
  const sig = crypto.sign(null, Buffer.from(preimageText, "utf8"), privateKey);
  return sig.toString("hex");
}

/**
 * Verify an Ed25519 signature over UTF-8 text given public key hex (32 bytes lowercase hex)
 */
export function verifyEd25519(text, signatureHex, pubkeyHex) {
  try {
    const pubBytes = Buffer.from(pubkeyHex, "hex");
    const publicKey = crypto.createPublicKey({
      key: Buffer.concat([
        Buffer.from("302a300506032b6570032100", "hex"), // SPKI prefix for Ed25519
        pubBytes,
      ]),
      format: "der",
      type: "spki",
    });
    return crypto.verify(
      null,
      Buffer.from(text, "utf8"),
      publicKey,
      Buffer.from(signatureHex, "hex")
    );
  } catch {
    return false;
  }
}
