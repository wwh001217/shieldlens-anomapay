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

## Signed disclosure receipts (`signed-receipt.js`)

```js
const issuer = await ShieldLensReceipt.generateIssuerKey(); // Ed25519, non-extractable private key
const receipt = await ShieldLensReceipt.signReceipt(
  { recipient, amount, memo, salt, commitment }, issuer, 'Acme Finance');
const v = await ShieldLensReceipt.verifyReceipt(receipt);
// v: { ok, commitmentOk, signatureOk, fingerprint, issuerName, alg, errors }
```

v2 receipts are signed over a domain-separated, array-encoded payload
(Ed25519; ECDSA P-256 fallback, labelled in `issuer.alg`). Unknown
fields and altered `verify` notes are rejected. Unsigned v1 receipts
report `consistencyOk: true` but `ok: false` — consistency is not
authenticity, and a stripped/downgraded v2 receipt never returns
`ok: true`. `v` also carries `consistencyOk`.
Trust an issuer only if `v.fingerprint` matches a fingerprint obtained
out of band — a signature proves who issued the receipt, not delivery.

## Payment request links (`payment-link.js`)

```js
const link = ShieldLensPayLink.buildPaymentLink(
  { baseUrl, payAddress, amount: '100 USDT', memo: 'rent' });
// https://…/#pay=<addr>&amount=100%20USDT&memo=rent  (fragment: never sent to a server)
const req = ShieldLensPayLink.parsePaymentLink(link); // { payAddress, amount, memo, addressStrict }
```

Building refuses non-strict addresses; parsing a crafted-address link
returns `addressStrict: false` so UIs can warn instead of paying.
Amounts accept proper thousands grouping only (`2,500` yes, `2,50`
no — never a silent 100x misread). In the browser, load
`pay-address.js` before `payment-link.js` (it uses the strict
validator); in Node it requires the sibling module itself.

## Payroll batch checks (`payroll-check.js`)

```js
const s = ShieldLensPayroll.summarizeBatch([
  ['alice.pay', '2,500 USDT', 'December salary'],
  ['bob.pay', '1,800 USDT', 'December salary']
]);
// s: { count, totals, duplicates, repeatRecipients, invalid, totalText }
// totalText uses exact BigInt decimal arithmetic (no float rounding).
ShieldLensPayroll.parseAmount('2,50 USDT'); // null — bad grouping
```

Types: `pay-address.d.ts` covers the Pay Address module; the other
modules are plain JS with the shapes documented above.

## Embedding the explainer

Deep links pre-drive the demo (screenshots, onboarding, support answers):
`?scenario=payroll|gift|agent`, `?shield=1&view=obs|rec|aud`,
`?pay=sample|generate`, and payment-request fragments
`#pay=<PayAddress>&amount=…&memo=…`. Example:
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
npm test                    # 61 tests; SDK cross-check needs sdk/ deps
cd sdk && npm ci --ignore-scripts && cd .. && npm test
```
