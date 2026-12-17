# ShieldLens — See what a private payment hides

![ShieldLens](assets/og-1200x630.png)

**BNB Chain Privacy Hackathon · AnomaPay track ("Onchain Privacy Made Easy")**

Paying onchain shouldn't publish your payroll. ShieldLens is an interactive
explainer + onboarding tool that lets anyone *see* what an
[AnomaPay](https://docs.anoma.net/anoma-pay-introduction) shielded payment
hides, what it doesn't, and how selective disclosure keeps it auditable —
with a <1-minute guided tour, no wallet and no funds at risk.

**Live demo:** https://wwh001217.github.io/shieldlens-anomapay/ · **Code:** https://github.com/wwh001217/shieldlens-anomapay · Video / X thread: coming before submission

<!-- After deployment: ./scripts/capture-screenshots.sh, then embed
     docs/screenshots/1-landing-payroll.png, 2-observer-view.png,
     4-auditor-view.png here. See docs/SCREENSHOTS.md. -->

## Why this exists (real user value)

- **Teams / DAOs paying contributors:** on a public chain every salary is
  visible to colleagues and competitors, forever.
- **People sending gifts:** the amount becomes a public signal to anyone
  watching the wallet.
- **AI agents paying for data/compute:** public payouts leak strategy,
  suppliers and spend to competitors.

AnomaPay's shielded pool solves this — but most users can't picture *what*
is hidden and *who can still see what*. ShieldLens makes that tangible,
which is the first step to adoption.

## What you can do in the demo

1. **▶ Guided tour (<1 min)**, or pick a scenario yourself — team payroll,
   private gift, AI-agent payout. Rows are editable; add people or
   **import a payroll CSV** (`recipient,amount,memo` per line).
2. **Flip between three views of the same payment:**
   - 👁️ *Public observer* — only SHA-256 commitments; no names, amounts, memos.
   - 📩 *Recipient* — each person sees only their own payment, never a
     colleague's salary.
   - 🧾 *Auditor* — selective disclosure: reveal one payment's salt, verify
     it against the commitment, export an **Ed25519-signed** JSON disclosure
     receipt (WebCrypto; ECDSA P-256 fallback, labelled) — and **verify
     receipts others send you**, signature and issuer fingerprint included.
     Edit the amount and verification fails; the commitment catches
     tampering, the signature catches re-issuing. A signature proves who
     issued a receipt only if the fingerprint was checked out of band.
3. **Create a payment request link** from a strictly validated Pay
   Address. Amount/memo/address ride in the URL *fragment* (`#…`), which
   browsers never send to a server — request details stay out of server
   logs. Opening a link pre-fills and re-validates the address (a crafted
   off-curve address gets a "do not pay" warning); it never moves funds.
4. **Generate a real AnomaPay Pay Address in your browser** — 135 bytes
   (authority / discovery / encryption public keys + nullifier-key
   commitment + CRC32), base58-encoded to 184 characters. Validate or
   dissect any Pay Address segment-by-segment; tamper one character and
   the checksum rejects it.
5. **Read the honest trust boundaries** — shield/unshield boundary addresses
   are visible; the proving service sees submitted witness metadata but
   cannot steal funds; the indexer trade-off (your discovery *private* key is registered with
   it, per AnomaPay docs) and the leaks
   shielded payments *can't* hide (timing/amount correlation, address
   reuse, counterparty, network metadata) are stated, not buried.

Depth beyond the basics, each labelled simulation vs real:

- **Conservation (ARM delta):** the observer view explains the public
  trio — nullifiers, commitments, and a delta proving inputs − outputs
  = 0 per asset without revealing amounts (schematic here; Pedersen
  commitments in the real resource machine) — plus why the *effective*
  anonymity set grows with pool size and time shielded.
- **Witness data flow:** proving is zero-knowledge to the verifier, but
  the prover holds the witness. The trust section traces
  browser → transaction/proving service (sees metadata, cannot steal)
  → chain (nullifiers/commitments/proof only).
- **Disclosure tiers:** single-payment receipt vs incoming/full viewing
  keys (permanent, irrevocable) vs spending key (never) — disclose
  narrowly, in the spirit of Zcash ZIP 311. AnomaPay has no native
  viewing-key disclosure surface today; receipts fill that gap.
- **Enterprise payroll checks** (`payroll-check.js`, unit-tested):
  live duplicate-row double-pay warnings and exact per-asset batch
  totals for budget reconciliation. The page also explains role
  separation (preparer ≠ approver) and "privacy ≠ tax exemption"
  (guidance text, not code).
- **Quantified behaviour leaks:** Railgun pool measurements
  (arXiv:2606.25926) linked 17.65% of withdrawals to deposits via
  timing/amount/graph heuristics — behaviour breaks before cryptography.

## Real AnomaPay integration

Two layers, both real, both tested:

**In-browser generation (`pay-address.js`, zero dependencies).** The page
runs the same key derivation as the official SDK's `createUserKeyring()`
with no seed — `HMAC-SHA256(random32, "")` per key, compressed secp256k1
public keys (own Jacobian-coordinate implementation), `SHA-256` nullifier
commitment, CRC32, base58. Private keys exist only in memory, are
overwritten after use (best-effort — JS cannot guarantee erasure), and
are never stored or sent; the secp256k1 code is not constant-time and
not audited. Generated addresses are **demo-only and must not receive real
funds** (no backup exists, by design).

**Official SDK (`sdk/pay-address-demo.mjs`).** Uses
[`@anomaorg/anoma-app-sdk`](https://www.npmjs.com/package/@anomaorg/anoma-app-sdk)
**2.0.1** to generate a real Pay Address from an ephemeral keyring and
validate it with the SDK's own `isValidPayAddress`:

```bash
cd sdk && npm install --ignore-scripts && npm run demo
```

**Automated cross-validation** (`tests/pay-address.test.mjs`, run in CI):
addresses generated by the browser module must be accepted by the official
SDK's `isValidPayAddress`, decode to *identical* public keys, and
re-encode byte-for-byte — and vice versa. Plus known-vector secp256k1,
tamper, garbage-input, and uniqueness tests, and seeded property/fuzz
tests (`tests/fuzz-properties.test.mjs`: round-trips, mutation rejection,
parser agreement, batch permutation invariance, hostile-input safety —
99.64% line coverage across the four modules):

```bash
npm test        # 61 tests; SDK cross-check activates once sdk/ deps install
```

Validation goes one step beyond the SDK: `isStrictlyValidPayAddress`
also requires all three public keys to be real secp256k1 points, so a
crafted address with garbage keys and a correct CRC32 — which the SDK's
length+CRC check accepts — is flagged "do not pay". Developer API and
embedding guide: [docs/API.md](docs/API.md) (types in `pay-address.d.ts`).

Keyring / Pay Address derivation is pure JS and runs offline; `initSdk()`
(WASM proving bindings) is only needed for resource/proving operations.
Zero funds, nothing signed, no backend contacted.

## Honest scope

- The commitment views are a **local simulation** of the shielded-pool idea
  (WebCrypto SHA-256, domain-separated as `shieldlens/v1|` + JSON array). They teach
  the privacy model; they do not move funds.
- Pay Address generation/validation is **real format and real derivation**,
  proven against the official SDK.
- Full mint → transfer → burn needs AnomaPay backend/indexer endpoints,
  which the docs currently gate behind contacting Heliax for credentials.
  That's the roadmap, stated plainly rather than faked.

## Quality notes

- Accessibility: skip link, landmarks, labelled controls, `aria-pressed`
  toggles, `aria-live` verdicts, visible focus, ≥44px targets,
  `prefers-reduced-motion` respected.
- Security hygiene: all user input is HTML-escaped before rendering;
  nothing leaves the browser; no analytics, no external requests.
- Performance: five static files (~82 KB total), no build step, works from
  `file://` or any static host; deep-link states (`?shield=1&view=aud`,
  `?pay=generate`) for sharing and screenshots.

## Roadmap

1. Backend/indexer access → Sepolia mint → transfer → burn, then BSC.
2. Payroll CSV → batch shielded payouts with per-recipient signed
   disclosure receipts for finance/audit (import, signed receipts and
   payment links already prototyped).

## Run locally

Open `index.html` in any browser, or serve it: `python3 -m http.server 8000`.

## License

MIT
