import crypto from "node:crypto";

/**
 * Produce recursively key-sorted canonical JSON string with no indentation
 */
export function canonicalJson(obj) {
  if (obj === null || typeof obj !== "object") {
    return JSON.stringify(obj);
  }
  if (Array.isArray(obj)) {
    return "[" + obj.map(canonicalJson).join(",") + "]";
  }
  const keys = Object.keys(obj).sort();
  const pairs = keys.map((k) => JSON.stringify(k) + ":" + canonicalJson(obj[k]));
  return "{" + pairs.join(",") + "}";
}

/**
 * Verify an Arena SignedMatchReceipt:
 * receipt = { issuer_url, key_id, public_key_base64, signature, ...payload }
 * or receipt = { payload: {...}, signature: "...", public_key_base64: "..." }
 *
 * CRITICAL SECURITY FIX (Audit #17): arenaExpectedPubkeyBase64 is strictly MANDATORY.
 * Accepting self-signed/unpinned receipts allows key substitution attacks.
 */
export function verifyArenaReceipt(signedReceipt, arenaExpectedPubkeyBase64) {
  try {
    if (!arenaExpectedPubkeyBase64 || typeof arenaExpectedPubkeyBase64 !== "string") {
      return {
        valid: false,
        reason: "Security rejection: arenaExpectedPubkeyBase64 must be explicitly provided (cannot verify untrusted self-signed receipts)",
      };
    }

    const { signature, public_key_base64, ...rest } = signedReceipt;
    if (!signature || !public_key_base64) {
      return { valid: false, reason: "Missing signature or public_key_base64" };
    }

    if (arenaExpectedPubkeyBase64 !== public_key_base64) {
      return {
        valid: false,
        reason: `Public key mismatch: receipt key ${public_key_base64} does not match expected trusted issuer ${arenaExpectedPubkeyBase64}`,
      };
    }

    // Determine payload object
    const payload = rest.payload ? rest.payload : rest;
    const canonicalStr = canonicalJson(payload);

    const pubBytes = Buffer.from(public_key_base64, "base64");
    const publicKey = crypto.createPublicKey({
      key: Buffer.concat([
        Buffer.from("302a300506032b6570032100", "hex"), // SPKI prefix
        pubBytes,
      ]),
      format: "der",
      type: "spki",
    });

    const isBase64 = !/^[0-9a-fA-F]+$/.test(signature) || signature.length !== 128;
    const sigBuffer = isBase64
      ? Buffer.from(signature, "base64")
      : Buffer.from(signature, "hex");

    const valid = crypto.verify(
      null,
      Buffer.from(canonicalStr, "utf8"),
      publicKey,
      sigBuffer
    );

    return {
      valid,
      canonicalPayload: canonicalStr,
      matchId: payload.match_id || payload.id,
      winner: payload.winner || payload.outcome,
      category: payload.category,
    };
  } catch (err) {
    return { valid: false, reason: err.message };
  }
}
