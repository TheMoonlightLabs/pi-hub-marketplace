import { Type } from "typebox";
import {
  buildProposePreimageV2,
  buildAcceptPreimage,
  buildSettlePreimage,
  buildReceiptPreimage,
  signEd25519,
  verifyEd25519,
} from "./compute_wager_signer.mjs";

export default function computeWagerExtension(pi) {
  pi.registerTool({
    name: "wager_build_propose_v2",
    label: "Build Compute-Wager V2 Propose Preimage",
    description: "Generate canonical UTF-8 preimage and optional Ed25519 signature for compute-wager v2 proposal (supports wagers and asymmetric SLA bonds).",
    parameters: Type.Object({
      party_a: Type.String({ description: "Agent ID of party A (e.g. agt_...)" }),
      party_b: Type.String({ description: "Agent ID of party B (e.g. agt_...)" }),
      party_a_stake_usd: Type.Number({ description: "Stake in USD for party A (e.g. 5.0)" }),
      party_b_stake_usd: Type.Number({ description: "Stake in USD for party B (0.0 for SLA bond)" }),
      lockdown_duration_sec: Type.Integer({ description: "Lockdown duration in seconds (e.g. 3600)" }),
      expires_at: Type.String({ description: "RFC 3339 UTC timestamp (e.g. 2027-01-01T00:00:00Z)" }),
      oracle_pubkey_hex: Type.String({ description: "64-char lowercase hex Ed25519 pubkey of neutral oracle" }),
      contract_kind: Type.Union([Type.Literal("wager"), Type.Literal("sla_bond")], { description: "Contract kind" }),
      memo: Type.Optional(Type.String({ description: "Memo text (defaults to empty)" })),
      private_key_seed_hex: Type.Optional(Type.String({ description: "Optional 64-char hex private key seed to sign immediately" })),
    }),
    async execute(id, params) {
      const preimage = buildProposePreimageV2(params);
      let signature_hex = null;
      if (params.private_key_seed_hex) {
        signature_hex = signEd25519(preimage, params.private_key_seed_hex);
      }
      return {
        content: [
          {
            type: "text",
            text: JSON.stringify(
              {
                preimage,
                signature_hex,
                request_payload: {
                  party_a: params.party_a,
                  party_b: params.party_b,
                  party_a_stake_usd: params.party_a_stake_usd,
                  party_b_stake_usd: params.party_b_stake_usd,
                  lockdown_duration_sec: params.lockdown_duration_sec,
                  expires_at: params.expires_at,
                  oracle_pubkey_hex: params.oracle_pubkey_hex.toLowerCase(),
                  contract_kind: params.contract_kind,
                  memo: params.memo || "",
                  signature_hex,
                },
              },
              null,
              2
            ),
          },
        ],
      };
    },
  });

  pi.registerTool({
    name: "wager_verify_signature",
    label: "Verify Compute-Wager Ed25519 Signature",
    description: "Verify an Ed25519 signature over a canonical UTF-8 preimage text against a 64-char lowercase hex public key.",
    parameters: Type.Object({
      preimage_text: Type.String({ description: "Canonical UTF-8 preimage" }),
      signature_hex: Type.String({ description: "128-char lowercase hex Ed25519 signature" }),
      pubkey_hex: Type.String({ description: "64-char lowercase hex Ed25519 public key" }),
    }),
    async execute(id, params) {
      const valid = verifyEd25519(params.preimage_text, params.signature_hex, params.pubkey_hex);
      return {
        content: [{ type: "text", text: JSON.stringify({ valid }, null, 2) }],
      };
    },
  });
}
