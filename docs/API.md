# ShieldLens Pay Address module — developer API

`pay-address.js` is a zero-dependency browser/Node module for AnomaPay
Pay Addresses (135 bytes, base58, CRC32), matching
`@anomaorg/anoma-app-sdk` 2.0.1 key derivation. Drop it into any page:

```html
<script src="pay-address.js"></script>
<script>
  const addr = await ShieldLensPay.generatePayAddress(); // demo-only keys!
  ShieldLensPay.isValidPayAddress(addr);          // SDK-parity: length + CRC32
  ShieldLensPay.isStrictlyValidPayAddress(addr);  // + real secp256k1 points
  const parts = ShieldLensPay.decodePayAddress(addr); // 33/33/33/32 segments
</script>
```

In Node: `const pay = require('./pay-address.js')`.

## Functions

| Function | Returns | Notes |
|---|---|---|
| `generatePayAddress()` | `Promise<string>` | Fresh ephemeral address. Private keys are overwritten, never returned — **demo only, never receive real funds**. |
| `isValidPayAddress(str)` | `boolean` | Same integrity check as SDK `isValidPayAddress` (length + CRC32). No trim (SDK parity). |
| `isStrictlyValidPayAddress(str)` | `boolean` | Format-valid **and** all three public keys are real secp256k1 points. Use this before paying an address a user pasted. |
| `decodePayAddress(str)` | object \| `null` | `{authorityPublicKey, discoveryPublicKey, encryptionPublicKey, nullifierKeyCommitment, crc32}` as `Uint8Array`s. |
| `encodePayAddress(keys)` | `string` | Validates each segment length (33/33/33/32), appends CRC32, base58-encodes. |
| `isOnCurvePublicKey(pub)` | `boolean` | Compressed-point check (prefix, x < p, quadratic residue). |
| `secp256k1PublicKey(priv32)` | `Uint8Array(33)` | Compressed public key. Not constant-time, not audited — demo keys only. |
| `crc32(bytes)` / `base58Encode` / `base58Decode` | — | Primitives, exported for reuse/testing. |

## Embedding the explainer

Deep links pre-drive the demo (screenshots, onboarding, support answers):
`?scenario=payroll|gift|agent`, `?shield=1&view=obs|rec|aud`,
`?pay=sample|generate`. Example:
`https://wwh001217.github.io/shieldlens-anomapay/?shield=1&view=aud`

## Extending toward real payments

The commitment views are a local simulation. Real mint → transfer → burn
needs the official SDK plus AnomaPay backend/indexer endpoints (currently
gated behind contacting Heliax, per docs). `sdk/pay-address-demo.mjs`
shows the official-SDK side; `tests/pay-address.test.mjs` cross-validates
this module against it. When endpoints open, the integration point is the
"Shield it" action: replace local commitments with
`TransferBuilder` mint/transfer calls and keep the three views as the UX.

## Tests

```bash
npm test                    # 14 tests; SDK cross-check needs sdk/ deps
cd sdk && npm ci --ignore-scripts && cd .. && npm test
```
