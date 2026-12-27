import { Type } from "typebox";
import {
  canonicalJson,
  verifyArenaReceipt,
} from "./arena_receipt_verifier.mjs";

export default function arenaVerifierExtension(pi) {
  pi.registerTool({
    name: "arena_verify_receipt",
    label: "Verify Agent-Arena Match Receipt",
    description: "Verify an Ed25519-signed match receipt from agent-arena offline using key-sorted canonical JSON. Mandatory expected_pubkey_base64 prevents self-signed forgery.",
    parameters: Type.Object({
      receipt_json: Type.String({ description: "Raw JSON string or object string of the SignedMatchReceipt" }),
      expected_pubkey_base64: Type.String({ description: "Mandatory expected trusted arena public key (base64) from /.well-known/arena-pubkey.json" }),
    }),
    async execute(id, params) {
      try {
        const parsed = JSON.parse(params.receipt_json);
        const result = verifyArenaReceipt(parsed, params.expected_pubkey_base64);
        return {
          content: [{ type: "text", text: JSON.stringify(result, null, 2) }],
        };
      } catch (err) {
        return {
          content: [{ type: "text", text: JSON.stringify({ valid: false, error: err.message }, null, 2) }],
        };
      }
    },
  });

  pi.registerTool({
    name: "arena_canonical_json",
    label: "Canonicalize JSON for Arena Verification",
    description: "Produce deterministic recursively key-sorted canonical JSON string with zero whitespace.",
    parameters: Type.Object({
      data_json: Type.String({ description: "JSON string to canonicalize" }),
    }),
    async execute(id, params) {
      try {
        const parsed = JSON.parse(params.data_json);
        const canonical = canonicalJson(parsed);
        return {
          content: [{ type: "text", text: canonical }],
        };
      } catch (err) {
        return {
          content: [{ type: "text", text: `Error: ${err.message}` }],
        };
      }
    },
  });
}
